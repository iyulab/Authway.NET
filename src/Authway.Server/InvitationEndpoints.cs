using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Authway.Data;
using Authway.Server.Mail;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using OpenIddict.Abstractions;
using static Authway.Server.AdminRequest;

namespace Authway.Server;

/// <summary>
/// Invitations (<c>/api/v1/invitations</c>): an administrator
/// invites an address and the person follows the mailed link to choose a password. Only the hash of the
/// link's token is kept. An invitation that is pending past its expiry reads as expired.
/// </summary>
internal static partial class InvitationEndpoints
{
    private const int MostPerPage = 100;
    private const int DefaultPerPage = 20;
    private const int MessageLimit = 1000;

    /// <summary>How long a link works.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(7);

    private static readonly string[] Statuses = ["pending", "accepted", "expired", "revoked"];

    public static void Map(RouteGroupBuilder admin)
    {
        admin.MapGet("/invitations", ListAsync);
        admin.MapPost("/invitations", CreateAsync);
        admin.MapGet("/invitations/{id}", GetAsync);
        admin.MapDelete("/invitations/{id}", RevokeAsync);
        admin.MapPost("/invitations/{id}/resend", ResendAsync);
    }

    // ---- the calls ------------------------------------------------------------------------

    private static async Task<IResult> ListAsync(HttpContext context, AuthwayDbContext db, IOpenIddictApplicationManager applications, InstallationSettings settings, TimeProvider time)
    {
        if (TenantRefusal(context, null) is { } wrongTenant)
        {
            return wrongTenant;
        }

        var query = context.Request.Query;
        var status = query["status"].ToString();
        if (status.Length > 0 && !Statuses.Contains(status))
        {
            return Refuse("invalid_request", "status must be one of pending, accepted, expired, revoked.", "status");
        }

        var limit = Math.Clamp(int.TryParse(query["limit"], CultureInfo.InvariantCulture, out var l) ? l : DefaultPerPage, 1, MostPerPage);
        var offset = Math.Max(int.TryParse(query["offset"], CultureInfo.InvariantCulture, out var o) ? o : 0, 0);

        // The set is read and filtered here: whether one is expired depends on the time of the question.
        var now = time.GetUtcNow();
        var all = (await db.Invitations.AsNoTracking().Where(i => !i.SelfRequested).ToListAsync()).Where(i => status.Length == 0 || StatusOf(i, now) == status).ToList();
        var page = all.OrderByDescending(i => i.CreatedAt).Skip(offset).Take(limit).ToList();

        var name = await settings.NameAsync();
        var invitations = new List<Dictionary<string, object?>>();
        foreach (var invitation in page)
        {
            invitations.Add(await ToJsonAsync(applications, invitation, name, now));
        }

        return Results.Json(new Dictionary<string, object> { ["invitations"] = invitations, ["total"] = all.Count, ["limit"] = limit, ["offset"] = offset });
    }

    private static async Task<IResult> GetAsync(string id, AuthwayDbContext db, IOpenIddictApplicationManager applications, InstallationSettings settings, TimeProvider time)
    {
        var (invitation, refusal) = await FindAsync(db, id, track: false);
        return refusal ?? Results.Json(new { invitation = await ToJsonAsync(applications, invitation!, await settings.NameAsync(), time.GetUtcNow()) });
    }

    internal static async Task<IResult> CreateAsync(
        HttpContext context,
        AuthwayDbContext db,
        UserManager<ApplicationUser> users,
        IOpenIddictApplicationManager applications,
        SignupRequests requests,
        TimeProvider time)
    {
        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        if (TenantRefusal(context, body!.Value) is { } wrongTenant)
        {
            return wrongTenant;
        }

        var email = String(body.Value, "email")?.Trim();
        if (!IsAddress(email))
        {
            return Refuse("invalid_request", "A valid email address is required.", "email");
        }

        var (locale, badLocale) = MailLocale(context, body.Value);
        if (badLocale is not null)
        {
            return badLocale;
        }

        // The inviter's own words go into a mail sent in the deployment's name.
        if (String(body.Value, "message") is { Length: > MessageLimit })
        {
            return Refuse("invalid_request", $"message must be at most {MessageLimit} characters", "message");
        }

        var clientId = String(body.Value, "client_id");
        if (!string.IsNullOrEmpty(clientId) && await applications.FindByClientIdAsync(clientId) is null)
        {
            return Refuse("unknown_client", "That application is not one of this tenant's clients.", "client_id");
        }

        // A caller that is no person says who invites by the account's id. The name is the account's own.
        var inviter = PeopleEndpoints.ManagerOf(context);
        if (body.Value.TryGetProperty("inviter_id", out var named) && named.ValueKind is not (JsonValueKind.Null or JsonValueKind.String))
        {
            return Refuse("invalid_request", "inviter_id is an account's id.", "inviter_id");
        }

        if (String(body.Value, "inviter_id") is { Length: > 0 } inviterId)
        {
            if (inviter is not null)
            {
                return Refuse("invalid_request", "inviter_id is for a caller that is no person; a signed-in person is the inviter.", "inviter_id");
            }

            inviter = Guid.TryParse(inviterId, out _) ? await users.FindByIdAsync(inviterId) : null;
            if (inviter is null or { Suspended: true })
            {
                return Refuse("invalid_request", "inviter_id names no active account of this organization.", "inviter_id");
            }
        }

        if (await users.FindByEmailAsync(email!) is not null)
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "user_already_member", "That address already has an account.", field: "email");
        }

        if (await context.RequestServices.GetRequiredService<Addresses>().HolderAsync(email!) is not null)
        {
            return Addresses.HeldRefusal();
        }

        if (!(await context.RequestServices.GetRequiredService<InstallationSettings>().SignupAsync()).AllowsInviting(email!))
        {
            return Refuse("email_domain_not_allowed", "That address is not in a domain this installation allows inviting.", "email");
        }

        var normalized = Normalize(email!);
        var now = time.GetUtcNow();
        var open = await db.Invitations.Where(i => i.NormalizedEmail == normalized && !i.SelfRequested && i.Status == Invitation.Pending && i.ExpiresAt > now).AnyAsync();
        if (open)
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "invitation_already_pending", "That address has already been invited.", field: "email");
        }

        // Inviting someone who waits for an approval is the answer.
        await using var transaction = await db.Database.BeginTransactionAsync();
        await requests.InvitedAsync(normalized);
        return await IssueAsync(context, email!, String(body.Value, "message"), clientId, locale, inviter, answers: null, transaction);
    }

    /// <summary>
    /// Answers a sign-up request yes, with an invitation: the same as inviting, for the one who does it and in the audit log.
    /// </summary>
    internal static async Task<IResult> ApproveAsync(
        string id, HttpContext context, AuthwayDbContext db, UserManager<ApplicationUser> users, IOpenIddictApplicationManager applications, SignupRequests requests, InstallationSettings settings, TimeProvider time)
    {
        var (body, bad) = await ReadOptionalBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        var message = body is { } sent ? String(sent, "message") : null;
        if (message is { Length: > MessageLimit })
        {
            return Refuse("invalid_request", $"message must be at most {MessageLimit} characters", "message");
        }

        var (request, refusal) = await SignupRequestEndpoints.FindAsync(id, context, requests);
        if (refusal is not null)
        {
            return refusal;
        }

        // The mail is in the language the person read, unless the one who approves names another.
        var locale = request!.Locale;
        if (body is { } json && String(json, "locale") is { Length: > 0 } || body is { } odd && odd.TryGetProperty("locale", out var named) && named.ValueKind is not (JsonValueKind.Null or JsonValueKind.String))
        {
            (locale, var badLocale) = MailLocale(context, body);
            if (badLocale is not null)
            {
                return badLocale;
            }
        }

        if (SignupRequests.StatusOf(request, time.GetUtcNow()) != SignupRequest.Waiting)
        {
            return SignupRequestEndpoints.Answered();
        }

        if (await users.FindByEmailAsync(request.Email) is not null)
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "user_already_member", "That address already has an account.");
        }

        if (await context.RequestServices.GetRequiredService<Addresses>().HolderAsync(request.Email) is not null)
        {
            return Addresses.HeldRefusal();
        }

        if (!(await settings.SignupAsync()).AllowsSignup(request.Email))
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "signup_not_allowed", "This installation no longer lets that address sign up.");
        }

        // The answer and the invitation it is stand or fall together.
        await using var transaction = await db.Database.BeginTransactionAsync();
        if (!await requests.AnswerAsync(request.Id, SignupRequest.Approved))
        {
            return SignupRequestEndpoints.Answered();
        }

        // One open invitation is enough.
        var now = time.GetUtcNow();
        await db.Invitations.Where(i => i.NormalizedEmail == request.NormalizedEmail && !i.SelfRequested && i.Status == Invitation.Pending)
            .ExecuteUpdateAsync(set => set.SetProperty(i => i.Status, Invitation.Revoked).SetProperty(i => i.UpdatedAt, now));
        var clientId = request.ClientId is { } from && await applications.FindByClientIdAsync(from) is not null ? from : null;
        return await IssueAsync(context, request.Email, message, clientId, locale, PeopleEndpoints.ManagerOf(context), request.Id, transaction);
    }

    /// <summary>Makes an invitation, records and mails it. The caller has checked who may be invited.</summary>
    private static async Task<IResult> IssueAsync(HttpContext context, string email, string? message, string? clientId, string locale, ApplicationUser? inviter, Guid? answers, IDbContextTransaction transaction)
    {
        var services = context.RequestServices;
        var db = services.GetRequiredService<AuthwayDbContext>();
        var mail = services.GetRequiredService<IMailSender>();
        var configuration = services.GetRequiredService<IConfiguration>();
        var now = services.GetRequiredService<TimeProvider>().GetUtcNow();
        var sends = await mail.SendsAsync(context.RequestAborted);
        var token = NewToken();
        var invitation = new Invitation
        {
            Id = Guid.NewGuid(),
            Email = email,
            NormalizedEmail = Normalize(email),
            Message = NullIfEmpty(message),
            SignupRequestId = answers,
            // A person is named by their name or address; the administration key is no one.
            InviterId = inviter?.Id,
            InviterName = inviter is null ? Invitation.Nobody : string.IsNullOrWhiteSpace(inviter.DisplayName) ? inviter.Email! : inviter.DisplayName,
            ClientId = NullIfEmpty(clientId),
            TokenHash = Hash(token),
            HandedOver = !sends,
            Status = Invitation.Pending,
            ExpiresAt = now + Lifetime,
            CreatedAt = now,
            UpdatedAt = now,
        };
        db.Invitations.Add(invitation);
        await db.SaveChangesAsync();
        await transaction.CommitAsync();
        await RecordAsync(services.GetRequiredService<AuditTrail>(), context, AuditActions.InvitationCreated, invitation);

        var applications = services.GetRequiredService<IOpenIddictApplicationManager>();
        var created = new Dictionary<string, object>
        {
            ["invitation"] = await ToJsonAsync(applications, invitation, await services.GetRequiredService<InstallationSettings>().NameAsync(), now),
        };
        if (!sends)
        {
            HandOver(created, AcceptLink(context, configuration, token), "Invitation created.");
        }
        else
        {
            var mailed = await TryMailAsync(mail, invitation, token, locale, context, configuration, services.GetRequiredService<ILoggerFactory>());
            created["message"] = mailed ? "Invitation created and emailed." : "Invitation created, but the email could not be sent; resend it once mail works.";
        }

        return Results.Json(created, statusCode: StatusCodes.Status201Created);
    }

    internal static async Task<IResult> RevokeAsync(string id, HttpContext context, AuthwayDbContext db, TimeProvider time, AuditTrail audit)
    {
        var (invitation, refusal) = await FindAsync(db, id, track: true);
        if (refusal is not null)
        {
            return refusal;
        }

        var now = time.GetUtcNow();
        if (StatusOf(invitation!, now) != Invitation.Pending)
        {
            return NotPending();
        }

        invitation!.Status = Invitation.Revoked;
        invitation.UpdatedAt = now;
        await db.SaveChangesAsync();
        await RecordAsync(audit, context, AuditActions.InvitationRevoked, invitation);
        return Results.Json(new { message = "Invitation revoked." });
    }

    internal static async Task<IResult> ResendAsync(string id, HttpContext context, AuthwayDbContext db, IMailSender mail, IConfiguration configuration, ILoggerFactory logs, TimeProvider time, AuditTrail audit)
    {
        var (invitation, refusal) = await FindAsync(db, id, track: true);
        if (refusal is not null)
        {
            return refusal;
        }

        var (body, bad) = await ReadOptionalBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        var (locale, badLocale) = MailLocale(context, body);
        if (badLocale is not null)
        {
            return badLocale;
        }

        var now = time.GetUtcNow();
        if (StatusOf(invitation!, now) != Invitation.Pending)
        {
            return NotPending();
        }

        // A new link, which replaces the old one, and the time starts again.
        var token = NewToken();
        invitation!.TokenHash = Hash(token);
        invitation.ExpiresAt = now + Lifetime;
        invitation.UpdatedAt = now;
        var sends = await mail.SendsAsync(context.RequestAborted);
        invitation.HandedOver = !sends;
        await db.SaveChangesAsync();
        await RecordAsync(audit, context, AuditActions.InvitationResent, invitation);

        if (!sends)
        {
            var resent = new Dictionary<string, object>();
            HandOver(resent, AcceptLink(context, configuration, token), "A new link was made.");
            return Results.Json(resent);
        }

        var mailed = await TryMailAsync(mail, invitation, token, locale, context, configuration, logs);
        return Results.Json(new { message = mailed ? "Invitation emailed again." : "A new link was made, but the email could not be sent." });
    }

    private static Task RecordAsync(AuditTrail audit, HttpContext context, string action, Invitation invitation)
    {
        var manager = PeopleEndpoints.ManagerOf(context);
        return audit.RecordAsync(context, action, "invitation", invitation.Id.ToString(), actorId: manager?.Id, actorEmail: manager?.Email,
            details: invitation.InviterId is { } inviter
                ? new Dictionary<string, object?> { ["email"] = invitation.Email, ["inviter_id"] = inviter.ToString() }
                : new Dictionary<string, object?> { ["email"] = invitation.Email });
    }

    // ---- what an invitation is ------------------------------------------------------------

    /// <summary>What an invitation is at <paramref name="now"/>: pending, accepted, revoked, or expired.</summary>
    internal static string StatusOf(Invitation invitation, DateTimeOffset now) =>
        invitation.Status == Invitation.Pending && invitation.ExpiresAt <= now ? "expired" : invitation.Status;

    internal static string NewToken() => WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));

    /// <summary>The form a link's token is kept in: its SHA-256, in hexadecimal.</summary>
    internal static string Hash(string token) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    internal static string Normalize(string email) => email.Trim().ToLowerInvariant();

    private static string? NullIfEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    private static string Iso(DateTimeOffset at) => at.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    internal static bool IsAddress(string? email) => email is { Length: <= 320 } && Address().IsMatch(email);

    /// <summary>Something before an at sign, and after it a name with a dot in it: what can be mailed, not a proof it can.</summary>
    [GeneratedRegex(@"^[^@\s]+@[^@\s.]+(\.[^@\s.]+)+$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex Address();

    private static IResult NotPending() =>
        Problems.Refuse(StatusCodes.Status409Conflict, "invitation_not_pending", "That invitation is not pending any more.");

    private static async Task<(Invitation? Invitation, IResult? Refusal)> FindAsync(AuthwayDbContext db, string id, bool track)
    {
        if (!Guid.TryParse(id, out var key))
        {
            return (null, Refuse("invalid_request", "The invitation id is not valid."));
        }

        var invitation = await (track ? db.Invitations : db.Invitations.AsNoTracking()).FirstOrDefaultAsync(i => i.Id == key && !i.SelfRequested);
        return invitation is null
            ? (null, Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "There is no such invitation."))
            : (invitation, null);
    }

    /// <summary>
    /// Mails the link, in the language the request asked for. A mail that cannot be sent does not undo
    /// the invitation — it can be sent again — but the answer says so.
    /// </summary>
    /// <summary>
    /// The language an invitation email is written in: the one the call names (<c>locale</c> in its body),
    /// else the one its Accept-Language asks for, else English. The one who invites knows the language of the
    /// one invited; a server calling for an application sends no Accept-Language. A language there are no
    /// strings for is refused, never answered in another.
    /// </summary>
    private static (string Locale, IResult? Refusal) MailLocale(HttpContext context, JsonElement? body)
    {
        var named = body is { } json && json.TryGetProperty("locale", out var value) ? value : default;
        switch (named.ValueKind)
        {
            case JsonValueKind.Undefined or JsonValueKind.Null:
                break;
            case JsonValueKind.String when string.IsNullOrWhiteSpace(named.GetString()):
                break;
            case JsonValueKind.String:
                return Messages.Pick(named.GetString()) is { } picked ? (picked, null) : (string.Empty, NotALanguage());
            default:
                return (string.Empty, NotALanguage());
        }

        return (Messages.Negotiate(context.Request.Headers.AcceptLanguage.ToString()), null);
    }

    private static IResult NotALanguage() =>
        Refuse("invalid_request", $"locale must be one of: {string.Join(", ", Messages.Locales())}", "locale");

    /// <summary>The address of the screen that accepts the invitation with this token; none where no link can be made (EmailEndpoints.LinkBase).</summary>
    private static string? AcceptLink(HttpContext context, IConfiguration configuration, string token) =>
        EmailEndpoints.LinkBase(context, configuration, context.RequestServices.GetRequiredService<IHostEnvironment>()) is { } baseUrl
            ? AcceptLinkAt(baseUrl, token)
            : null;

    internal static string AcceptLinkAt(string baseUrl, string token) => $"{baseUrl}/invitation/accept?token={Uri.EscapeDataString(token)}";

    /// <summary>
    /// For an installation that sends no mail: the link goes to the administrator, this once — the token is kept only as a
    /// hash. Without an address for the screens (Authway:Ui:BaseUrl) there is no link to give, and the answer says so.
    /// </summary>
    private static void HandOver(Dictionary<string, object> answer, string? link, string done)
    {
        if (link is null)
        {
            answer["message"] = $"{done} This installation sends no mail, and has no address for its screens (Authway:Ui:BaseUrl) to make a link with.";
            return;
        }

        answer["accept_url"] = link;
        answer["message"] = $"{done} This installation sends no mail: give the person the link in accept_url. It is shown only now.";
    }

    private static async Task<bool> TryMailAsync(IMailSender mail, Invitation invitation, string token, string locale, HttpContext context, IConfiguration configuration, ILoggerFactory logs)
    {
        try
        {
            if (AcceptLink(context, configuration, token) is not { } link)
            {
                EmailEndpoints.NoLinkBase(logs.CreateLogger("Authway.Mail"));
                return false;
            }

            var message = Messages.Render(
                "invitation",
                locale,
                new Dictionary<string, object?>
                {
                    ["link"] = link,
                    // An invitation from before the id was kept has a name only.
                    ["inviterName"] = invitation.InviterId is null && invitation.InviterName == Invitation.Nobody ? null : invitation.InviterName,
                    ["tenantName"] = await context.RequestServices.GetRequiredService<InstallationSettings>().NameAsync(),
                    ["message"] = invitation.Message,
                    // The person asked for the account: the mail says how to finish.
                    ["signUp"] = invitation.SignupRequestId is not null,
                    ["approved"] = invitation.SignupRequestId is not null,
                });
            await mail.SendAsync(invitation.Email, message, context.RequestAborted);
            return true;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            MailFailed(logs.CreateLogger("Authway.Invitations"), exception, invitation.Id);
            return false;
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "The invitation {Invitation} could not be mailed")]
    private static partial void MailFailed(ILogger logger, Exception exception, Guid invitation);

    private static async Task<Dictionary<string, object?>> ToJsonAsync(IOpenIddictApplicationManager applications, Invitation invitation, string tenantName, DateTimeOffset now)
    {
        var json = new Dictionary<string, object?>
        {
            ["id"] = invitation.Id.ToString(),
            ["tenant_id"] = AdminEndpoints.DefaultTenantId.ToString(),
            ["email"] = invitation.Email,
            ["status"] = StatusOf(invitation, now),
            ["inviter_id"] = invitation.InviterId?.ToString(),
            ["inviter_name"] = invitation.InviterName,
            ["tenant_name"] = tenantName,
            ["accepted_at"] = invitation.AcceptedAt is { } at ? Iso(at) : null,
            ["accepted_by"] = invitation.AcceptedBy?.ToString(),
            ["expires_at"] = Iso(invitation.ExpiresAt),
            ["created_at"] = Iso(invitation.CreatedAt),
            ["updated_at"] = Iso(invitation.UpdatedAt),
        };
        if (invitation.SignupRequestId is { } request)
        {
            json["signup_request_id"] = request.ToString();
        }

        if (invitation.Message is not null)
        {
            json["message"] = invitation.Message;
        }

        if (invitation.ClientId is not null && await applications.FindByClientIdAsync(invitation.ClientId) is { } application)
        {
            json["client"] = await InvitationApp(applications, application, invitation.ClientId);
        }

        return json;
    }

    /// <summary>The application an invitation is for: what a screen needs to send the person on once they have an account.</summary>
    internal static async Task<Dictionary<string, object?>> InvitationApp(IOpenIddictApplicationManager applications, object application, string clientId)
    {
        var descriptor = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(descriptor, application);
        string Text(string key) => descriptor.Properties.TryGetValue(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : string.Empty;

        var app = new Dictionary<string, object?> { ["client_id"] = clientId, ["name"] = descriptor.DisplayName ?? clientId };
        if (Text("initiate_login_uri") is { Length: > 0 } login)
        {
            app["initiate_login_uri"] = login;
        }

        if (Text("client_uri") is { Length: > 0 } home)
        {
            app["client_uri"] = home;
        }

        return app;
    }
}
