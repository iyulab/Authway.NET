using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using Authway.Data;
using Authway.Server.Mail;
using Authway.Server.Passkeys;
using Microsoft.EntityFrameworkCore;
using static Authway.Server.AdminRequest;

namespace Authway.Server;

/// <summary>How often the settings page may have the server talk to a mail server, so that it is no way to look around the network.</summary>
internal sealed class MailTries(IConfiguration configuration) : IDisposable
{
    private const int DefaultPer15Minutes = 10;

    private readonly FixedWindowRateLimiter _tries = new(new FixedWindowRateLimiterOptions
    {
        PermitLimit = configuration.GetValue("Authway:Limits:MailTriesPer15Minutes", DefaultPer15Minutes),
        Window = TimeSpan.FromMinutes(15),
        QueueLimit = 0,
    });

    public RateLimitLease Try() => _tries.AttemptAcquire();

    public void Dispose() => _tries.Dispose();
}

/// <summary>
/// The settings page (<c>/api/v1/installation</c>): an administrator decides the organization's name, where its mail
/// goes out and how new people get in, with the account screen's token and no other. Each part is saved by itself and
/// carries the version it was read at: a save over someone else's is refused.
/// </summary>
internal static class InstallationEndpoints
{
    private const int NameMinLength = 2;
    private const int NameMaxLength = 255;
    private const int MostDomains = 200;
    private const int MostText = 320;

    private static readonly Dictionary<string, MailEncryption> Encryptions = new()
    {
        ["none"] = MailEncryption.None,
        ["starttls"] = MailEncryption.StartTls,
        ["tls"] = MailEncryption.Tls,
    };

    /// <summary>Domains where anyone can have an address: one of them as the company's would let everybody in.</summary>
    private static readonly HashSet<string> OpenDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "gmail.com", "googlemail.com", "outlook.com", "outlook.kr", "hotmail.com", "hotmail.co.kr", "live.com", "msn.com",
        "yahoo.com", "yahoo.co.kr", "yahoo.co.jp", "ymail.com", "icloud.com", "me.com", "mac.com", "aol.com",
        "naver.com", "hanmail.net", "daum.net", "kakao.com", "nate.com", "korea.com", "empas.com", "dreamwiz.com", "hanmir.com", "chol.com",
        "proton.me", "protonmail.com", "pm.me", "gmx.com", "gmx.net", "gmx.de", "web.de", "t-online.de", "orange.fr", "free.fr", "laposte.net", "libero.it",
        "mail.com", "mail.ru", "yandex.com", "yandex.ru", "qq.com", "163.com", "126.com", "sina.com", "foxmail.com",
        "zoho.com", "fastmail.com", "tutanota.com", "tuta.io", "hey.com",
    };

    public static void Map(IEndpointRouteBuilder app)
    {
        var installation = app.MapGroup("/api/v1/installation").AddEndpointFilter(PeopleEndpoints.LetAdministratorsInAsync);
        installation.MapGet(string.Empty, (Delegate)GetAsync);
        installation.MapPut("/name", SetNameAsync);
        installation.MapPut("/mail", SetMailAsync);
        installation.MapPut("/signup", SetSignupAsync);
    }

    private static async Task<IResult> GetAsync(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";
        return Results.Json(await ViewAsync(context));
    }

    // ---- the name -------------------------------------------------------------------------

    private static async Task<IResult> SetNameAsync(HttpContext context, InstallationSettings settings, AuditTrail audit)
    {
        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        var name = String(body!.Value, "name")?.Trim();
        if (name is null || name.Length is < NameMinLength or > NameMaxLength || name.Any(char.IsControl))
        {
            return Refuse("invalid_request", $"name is text of {NameMinLength} to {NameMaxLength} characters.", "name");
        }

        return await SaveAsync(context, audit, body.Value, async () => VersionOfName(await settings.GivenNameAsync()), AuditActions.InstallationNameChanged, ["name"], () => settings.SetNameAsync(name));
    }

    // ---- mail -----------------------------------------------------------------------------

    private static async Task<IResult> SetMailAsync(HttpContext context, MailConnections mail, InstallationSettings settings, AuthwayDbContext db, MailTries tries, AuditTrail audit)
    {
        // Whoever decides where mail goes out can read a password reset on its way.
        if (!PeopleEndpoints.SignedInRecently(context))
        {
            return PasskeyEndpoints.StaleSignIn(context, "Sign in again to change where mail goes out.");
        }

        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        var mode = String(body!.Value, "mode");
        var (chosen, kept) = await mail.ChosenAsync(context.RequestAborted);
        MailConnection? connection;
        switch (mode)
        {
            case MailConnections.None:
                connection = null;
                break;
            case MailConnections.Installed when mail.InstalledSender is { Length: > 0 }:
                try
                {
                    connection = mail.InstalledConnection();
                }
                catch (InvalidOperationException misconfigured)
                {
                    return Refuse("invalid_request", misconfigured.Message, "mode");
                }

                break;
            case MailConnections.Installed:
                return Refuse("invalid_request", "The server is configured with no mail connection.", "mode");
            case MailConnections.Own:
                (connection, var refusal) = OwnOf(body.Value, chosen, mail);
                if (refusal is not null)
                {
                    return refusal;
                }

                break;
            default:
                return Refuse("invalid_request", "mode is one of: installed, own, none.", "mode");
        }

        // Before a message goes out for nothing; what counts is the same question when it is saved.
        if (VersionOf(mail, kept) != String(body.Value, "version"))
        {
            return Changed();
        }

        var me = PeopleEndpoints.ManagerOf(context)!;
        if (connection is not null)
        {
            using var turn = tries.Try();
            if (!turn.IsAcquired)
            {
                return SignInLimit.Refusal(context, turn);
            }

            try
            {
                var locale = Messages.Negotiate(context.Request.Headers.AcceptLanguage.ToString());
                await SmtpDelivery.SendAsync(connection, me.Email!,
                    Messages.Render("mailtest", locale, new Dictionary<string, object?> { ["organization"] = await settings.NameAsync() }), MailPatience.Trying, context.RequestAborted);
            }
            catch (MailNotAcceptedException refused)
            {
                await RecordAsync(audit, context, AuditActions.InstallationMailChanged, [], refused.Reason);
                var extra = new Dictionary<string, object> { ["reason"] = refused.Reason };
                if (refused.Said is { } said)
                {
                    extra["server_said"] = said;
                }

                return Problems.Refuse(StatusCodes.Status409Conflict, "mail_not_accepted", "The mail server did not take the test message. Nothing was changed.", extra: extra);
            }
        }

        // Nobody can prove an address without mail, and connecting it again does not open sign-up by itself.
        var closes = connection is null || mail.ModeOf(chosen) == MailConnections.None;
        return await SaveAsync(context, audit, body.Value, async () => VersionOf(mail, (await mail.ChosenAsync()).Kept), AuditActions.InstallationMailChanged, ChangedIn(body.Value, mode!, chosen), async () =>
        {
            await settings.SetMailAsync(mode switch
            {
                MailConnections.Own => mail.Sealed(connection!),
                MailConnections.None => JsonSerializer.Serialize(new ChosenMail(MailConnections.None)),
                _ => null,
            });
            if (closes)
            {
                var policy = await settings.SignupAsync();
                await settings.SetSignupAsync(policy.Domains, SignupPolicy.Closed, policy.ScopeSet, policy.ApprovalSet, policy.ContactSet);
            }

            if (connection is not null)
            {
                // From now on a reset goes to the person's own address: the links administrators handed over are done.
                await EmailEndpoints.EndAsync(db.EmailTokens.Where(t => t.Purpose == EmailToken.Recovery));
            }
        });
    }

    /// <summary>The connection the body names, or what is wrong with it.</summary>
    private static (MailConnection? Connection, IResult? Refusal) OwnOf(JsonElement body, ChosenMail? kept, MailConnections mail)
    {
        var host = String(body, "host")?.Trim().ToLowerInvariant() ?? string.Empty;
        if (host.Length > 253 || Uri.CheckHostName(host) == UriHostNameType.Unknown)
        {
            return (null, Refuse("invalid_request", "host is the name or the address of a mail server.", "host"));
        }

        if (!body.TryGetProperty("port", out var named) || named.ValueKind != JsonValueKind.Number || !named.TryGetInt32(out var port) || port is < 1 or > 65535)
        {
            return (null, Refuse("invalid_request", "port is a number from 1 to 65535.", "port"));
        }

        if (String(body, "encryption") is not { } way || !Encryptions.TryGetValue(way, out var encryption))
        {
            return (null, Refuse("invalid_request", "encryption is one of: starttls, tls, none.", "encryption"));
        }

        var user = String(body, "user")?.Trim() ?? string.Empty;
        if (user.Length > MostText || user.Any(char.IsControl))
        {
            return (null, Refuse("invalid_request", $"user is text of up to {MostText} characters.", "user"));
        }

        var from = String(body, "from")?.Trim();
        if (!InvitationEndpoints.IsAddress(from) || !System.Net.Mail.MailAddress.TryCreate(from, out var sender) || sender.Address != from)
        {
            return (null, Refuse("invalid_request", "from is an email address.", "from"));
        }

        if (user.Length == 0)
        {
            return (new MailConnection(host, port, encryption, null, null, sender), null);
        }

        if (encryption == MailEncryption.None)
        {
            return (null, Refuse("encryption_required", "A user name and password are not sent without encryption.", "encryption"));
        }

        var password = String(body, "password");
        if (string.IsNullOrEmpty(password))
        {
            // Kept for the server and the user it was entered for: another server would be handed it.
            password = kept is { Mode: MailConnections.Own } && kept.Host == host && kept.Port == port && kept.Encryption == encryption && kept.User == user
                ? mail.PasswordOf(kept)
                : null;
            if (password is null)
            {
                return (null, Refuse("password_required", "Enter the password for this server and user.", "password"));
            }
        }

        return password.Length > MostText || password.Contains('\0', StringComparison.Ordinal)
            ? (null, Refuse("invalid_request", $"password is text of up to {MostText} characters.", "password"))
            : (new MailConnection(host, port, encryption, user, password, sender), null);
    }

    /// <summary>The settings a save changed, by name: what they are is not in the audit log, least of all a password.</summary>
    private static List<string> ChangedIn(JsonElement body, string mode, ChosenMail? before)
    {
        var changed = new List<string>();
        if (mode != (before?.Mode ?? MailConnections.Installed))
        {
            changed.Add("mode");
        }

        if (mode != MailConnections.Own)
        {
            return changed;
        }

        void Compare(string name, string? now, string? was)
        {
            if ((now ?? string.Empty) != (was ?? string.Empty))
            {
                changed.Add(name);
            }
        }

        Compare("host", String(body, "host")?.Trim().ToLowerInvariant(), before?.Host);
        Compare("port", body.GetProperty("port").GetRawText(), before?.Port.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Compare("encryption", String(body, "encryption"), before?.Host is null ? null : NameOf(before.Encryption));
        Compare("user", String(body, "user")?.Trim(), before?.User);
        Compare("from", String(body, "from")?.Trim(), before?.From);
        if (!string.IsNullOrEmpty(String(body, "password")))
        {
            changed.Add("password");
        }

        return changed;
    }

    private static string NameOf(MailEncryption encryption) => Encryptions.First(e => e.Value == encryption).Key;

    // ---- how people get in ----------------------------------------------------------------

    private static async Task<IResult> SetSignupAsync(HttpContext context, IMailSender sender, InstallationSettings settings, AuditTrail audit)
    {
        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        var mode = String(body!.Value, SignupPolicy.SignupMode);
        if (mode is not (SignupPolicy.Closed or SignupPolicy.OfDomains))
        {
            return Refuse("invalid_request", $"{SignupPolicy.SignupMode} is one of: closed, domains.", SignupPolicy.SignupMode);
        }

        var approval = String(body.Value, SignupPolicy.SignupApproval);
        if (approval is not (SignupPolicy.Auto or SignupPolicy.ByAdmin))
        {
            return Refuse("invalid_request", $"{SignupPolicy.SignupApproval} is one of: auto, admin.", SignupPolicy.SignupApproval);
        }

        var scope = String(body.Value, SignupPolicy.InviteScope);
        if (scope is not (SignupPolicy.Any or SignupPolicy.OfDomains))
        {
            return Refuse("invalid_request", $"{SignupPolicy.InviteScope} is one of: any, domains.", SignupPolicy.InviteScope);
        }

        var contact = String(body.Value, SignupPolicy.SignupContact)?.Trim() ?? string.Empty;
        if (contact.EnumerateRunes().Count() > SignupPolicy.ContactMaxLength || contact.Any(char.IsControl))
        {
            return Refuse("invalid_request", $"{SignupPolicy.SignupContact} is one line of text of up to {SignupPolicy.ContactMaxLength} characters.", SignupPolicy.SignupContact);
        }

        if (!body.Value.TryGetProperty(SignupPolicy.AllowedDomains, out var named) || named.ValueKind != JsonValueKind.Array || named.GetArrayLength() > MostDomains
            || named.EnumerateArray().Any(d => d.ValueKind != JsonValueKind.String || !SignupPolicy.IsDomain(d.GetString()!)))
        {
            return Refuse("invalid_request", $"{SignupPolicy.AllowedDomains} is a list of at most {MostDomains} email domains, like example.com.", SignupPolicy.AllowedDomains);
        }

        List<string> domains = [.. named.EnumerateArray().Select(d => d.GetString()!.ToLowerInvariant()).Distinct()];
        if (domains.Find(OpenDomains.Contains) is { } open)
        {
            return Problems.Refuse(StatusCodes.Status400BadRequest, "public_mail_domain", $"Anyone can have an address at {open}.",
                field: SignupPolicy.AllowedDomains, extra: new Dictionary<string, object> { ["domain"] = open });
        }

        if (domains.Count == 0 && (mode == SignupPolicy.OfDomains || scope == SignupPolicy.OfDomains))
        {
            return Refuse("domain_required", "Name at least one domain.", SignupPolicy.AllowedDomains);
        }

        if (mode == SignupPolicy.OfDomains && !await sender.SendsAsync(context.RequestAborted))
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "mail_required", "Without mail nobody can prove an address, so nobody can sign up.", field: SignupPolicy.SignupMode);
        }

        var before = await settings.SignupAsync();
        List<string> changed =
        [
            .. new[]
            {
                (SignupPolicy.SignupMode, mode != before.Mode),
                (SignupPolicy.SignupApproval, approval != before.Approval),
                (SignupPolicy.InviteScope, scope != before.Scope),
                (SignupPolicy.AllowedDomains, !domains.ToHashSet().SetEquals(before.Domains)),
                (SignupPolicy.SignupContact, contact != (before.ContactSet ?? string.Empty)),
            }.Where(c => c.Item2).Select(c => c.Item1),
        ];
        return await SaveAsync(context, audit, body.Value, async () => VersionOf(await settings.SignupAsync()), AuditActions.InstallationSignupChanged, changed,
            () => settings.SetSignupAsync(domains, mode, scope, approval, contact.Length == 0 ? null : contact));
    }

    // ---- saving and showing ---------------------------------------------------------------

    /// <summary>
    /// Saves one part when nobody saved it since the version the body carries and who asks is an administrator still, one
    /// save at a time, and answers all of the settings as they are then. Talking to a mail server can take a while, in
    /// which another administrator may have taken the mark away.
    /// </summary>
    private static async Task<IResult> SaveAsync(
        HttpContext context, AuditTrail audit, JsonElement body, Func<Task<string>> version, string action, List<string> changed, Func<Task> save)
    {
        var services = context.RequestServices;
        var (_, refusal) = await services.GetRequiredService<Groups>().ChangeAsync<bool>(async () =>
        {
            if (!await services.GetRequiredService<People>().AdministersNowAsync(PeopleEndpoints.ManagerOf(context)!.Id))
            {
                return (false, PeopleEndpoints.AdministratorRequired());
            }

            if (await version() != String(body, "version"))
            {
                return (false, Changed());
            }

            await save();
            return (true, null);
        });
        if (refusal is not null)
        {
            return refusal;
        }

        await RecordAsync(audit, context, action, changed, error: null);
        return await GetAsync(context);
    }

    private static Task RecordAsync(AuditTrail audit, HttpContext context, string action, List<string> changed, string? error)
    {
        var me = PeopleEndpoints.ManagerOf(context)!;
        return audit.RecordAsync(context, action, "installation", null, success: error is null, severity: AuditTrail.Warning, error: error, actorId: me.Id, actorEmail: me.Email,
            details: new Dictionary<string, object?> { ["changed"] = changed });
    }

    private static IResult Changed() =>
        Problems.Refuse(StatusCodes.Status409Conflict, "settings_changed", "Someone else changed this meanwhile. Read the settings again.");

    /// <summary>What tells one state of a part from another, and nothing else about it.</summary>
    private static string Version(params string[] parts) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(parts))))[..32];

    private static string VersionOfName(string? given) => given is null ? Version() : Version(given);

    private static string VersionOf(MailConnections mail, string kept) => Version(kept, mail.InstalledSender ?? "-");

    private static string VersionOf(SignupPolicy policy) =>
        Version([policy.Mode, policy.Approval, policy.Scope, policy.ContactSet ?? string.Empty, .. policy.Domains]);

    private static async Task<Dictionary<string, object?>> ViewAsync(HttpContext context)
    {
        var services = context.RequestServices;
        var settings = services.GetRequiredService<InstallationSettings>();
        var mail = services.GetRequiredService<MailConnections>();
        var name = await settings.GivenNameAsync();
        var (chosen, kept) = await mail.ChosenAsync(context.RequestAborted);
        var sends = await services.GetRequiredService<IMailSender>().SendsAsync(context.RequestAborted);
        var policy = await settings.SignupAsync();
        var me = PeopleEndpoints.ManagerOf(context)!;
        var administrators = await services.GetRequiredService<AuthwayDbContext>().Users.AsNoTracking()
            .Where(u => u.Administrator).OrderBy(u => u.DisplayName ?? u.Email).ThenBy(u => u.Id).ToListAsync();
        var active = administrators.Where(a => !a.Suspended).ToList();
        return new()
        {
            ["name"] = new { version = VersionOfName(name), name, shown = name ?? InstallationSettings.DefaultName },
            ["mail"] = new
            {
                version = VersionOf(mail, kept),
                mode = mail.ModeOf(chosen),
                installed = mail.InstalledSender is { Length: > 0 } sender ? new { from = sender } : null,
                own = chosen is not { Mode: MailConnections.Own } ? null : new
                {
                    host = chosen.Host,
                    port = chosen.Port,
                    encryption = NameOf(chosen.Encryption),
                    user = chosen.User ?? string.Empty,
                    has_password = mail.PasswordOf(chosen) is not null,
                    from = chosen.From,
                },
            },
            ["signup"] = new
            {
                version = VersionOf(policy),
                // Without mail nobody can prove an address, whatever was chosen.
                available = sends,
                signup_mode = sends ? policy.Mode : SignupPolicy.Closed,
                signup_approval = policy.Approval,
                invite_scope = policy.Scope,
                allowed_domains = policy.Domains,
                signup_contact = policy.ContactSet ?? string.Empty,
            },
            ["administrators"] = administrators.Select(a => new
            {
                id = a.Id.ToString(),
                name = a.DisplayName ?? string.Empty,
                email = a.Email,
                active = !a.Suspended,
                last = active is [var only] && only.Id == a.Id,
            }),
            ["me"] = new { id = me.Id.ToString(), email = me.Email },
        };
    }
}
