using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Authway.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;

namespace Authway.Server;

/// <summary>
/// Single-use tickets an administrator asks for to sign an account in to one application, where the account has
/// no other way in yet (a person's first sign-in with no mailbox) or never will (an account a program operates).
/// A ticket is good for <see cref="Lifetime"/>, once, and only in a sign-in of the application it was issued for.
/// </summary>
internal sealed class SignInTickets(AuthwayDbContext db, TimeProvider time)
{
    /// <summary>How long a ticket is good for once it is issued.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(2);

    /// <summary>Issues a ticket for the account and the application, and returns it with when it runs out. Only its hash is kept.</summary>
    public async Task<(string Ticket, DateTimeOffset ExpiresAt)> IssueAsync(Guid userId, string clientId)
    {
        var ticket = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var now = time.GetUtcNow();
        var row = new SignInTicket
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            ClientId = clientId,
            TokenHash = Hash(ticket),
            CreatedAt = now,
            ExpiresAt = now.Add(Lifetime),
        };
        db.SignInTickets.Add(row);
        await db.SaveChangesAsync();
        return (ticket, row.ExpiresAt);
    }

    /// <summary>
    /// Spends the ticket in a sign-in of the application and returns the account it was issued for; null for a
    /// ticket that is not one, is another application's, ran out or was spent. Of two sign-ins presenting the same
    /// ticket at once, one gets the account.
    /// </summary>
    public async Task<Guid?> RedeemAsync(string ticket, string clientId)
    {
        if (string.IsNullOrEmpty(ticket))
        {
            return null;
        }

        var hash = Hash(ticket);
        var now = time.GetUtcNow();
        var found = await db.SignInTickets.AsNoTracking()
            .Where(t => t.TokenHash == hash && t.ClientId == clientId && t.UsedAt == null && t.ExpiresAt > now)
            .Select(t => new { t.Id, t.UserId })
            .FirstOrDefaultAsync();
        if (found is null)
        {
            return null;
        }

        // Spent only if nobody spent it in between: the update is the decision.
        var spent = await db.SignInTickets
            .Where(t => t.Id == found.Id && t.UsedAt == null)
            .ExecuteUpdateAsync(t => t.SetProperty(x => x.UsedAt, now));
        return spent == 1 ? found.UserId : null;
    }

    /// <summary>Forgets the tickets of an account that is being deleted.</summary>
    public Task ForgetAsync(Guid userId) => db.SignInTickets.Where(t => t.UserId == userId).ExecuteDeleteAsync();

    private static string Hash(string ticket) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(ticket)));
}

/// <summary>
/// A sign-in a ticket answered, waiting for the browser that follows the answer. The ticket is presented from
/// outside the browser, with none of its cookies, so the account is handed over by a single-use id the answer
/// carries back to the authorization endpoint: whichever browser follows it is the one signed in.
/// </summary>
internal sealed record TicketSignIn(string UserId, string ClientId, string Browser, DateTimeOffset ExpiresAt);

/// <summary>
/// The sign-ins tickets answered, kept in the memory of the process until a browser takes them, briefly. Only the
/// browser that opened the flow can take one: the authorization endpoint gives that browser a secret in a cookie
/// (<see cref="BrowserSecret"/>) and the flow keeps its hash, so a link with the id sent to someone else signs
/// nobody in.
/// </summary>
internal sealed class TicketSignIns(TimeProvider time)
{
    /// <summary>The parameter of the authorization request the answer carries the id in.</summary>
    public const string Parameter = "authway_ticket_sign_in";

    /// <summary>The cookie the browser that opens a sign-in holds its secret in.</summary>
    public const string BrowserCookie = "authway_browser";

    /// <summary>
    /// The hash of the secret this browser holds, giving it one (in an HttpOnly cookie seen only by the
    /// authorization endpoint) if it has none yet.
    /// </summary>
    public static string BrowserSecret(HttpContext context)
    {
        if (context.Request.Cookies[BrowserCookie] is not { Length: >= 32 } secret)
        {
            secret = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
            context.Response.Cookies.Append(BrowserCookie, secret, new CookieOptions
            {
                HttpOnly = true,
                Secure = context.Request.IsHttps,
                SameSite = SameSiteMode.Lax,
                Path = "/connect/authorize",
            });
        }

        return HashOf(secret);
    }

    /// <summary>The hash of the secret the browser of this request holds; null when it holds none.</summary>
    private static string? BrowserOf(HttpContext context) =>
        context.Request.Cookies[BrowserCookie] is { Length: > 0 } secret ? HashOf(secret) : null;

    private static string HashOf(string secret) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));

    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(2);

    private readonly ConcurrentDictionary<string, TicketSignIn> _waiting = new();

    /// <summary>Keeps the sign-in for the browser to take, and returns the id to hand it over by.</summary>
    public string Keep(string userId, string clientId, string browser)
    {
        var now = time.GetUtcNow();
        foreach (var (id, waiting) in _waiting)
        {
            if (waiting.ExpiresAt <= now)
            {
                _waiting.TryRemove(id, out _);
            }
        }

        var key = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        _waiting[key] = new TicketSignIn(userId, clientId, browser, now.Add(Lifetime));
        return key;
    }

    /// <summary>
    /// Takes the sign-in, once, for a request of the same application from the browser that opened the flow; null
    /// when there is none to take.
    /// </summary>
    public TicketSignIn? Take(string? id, string clientId, HttpContext context)
    {
        if (string.IsNullOrEmpty(id)
            || !_waiting.TryGetValue(id, out var waiting)
            || waiting.ClientId != clientId
            || BrowserOf(context) is not { } browser
            || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(browser), Encoding.ASCII.GetBytes(waiting.Browser)))
        {
            return null;
        }

        return _waiting.TryRemove(id, out waiting) && waiting.ExpiresAt > time.GetUtcNow() ? waiting : null;
    }
}

/// <summary>The settings an administrator keeps for the installation, the contract's tenant settings.</summary>
internal sealed class InstallationSettings(AuthwayDbContext db, IConfiguration configuration)
{
    /// <summary>Administrators may create accounts a program operates. Off unless an administrator turned it on.</summary>
    public const string AutomationAccounts = "automation_accounts";

    public async Task<bool> AutomationAccountsAsync() =>
        await db.Settings.AsNoTracking().Where(s => s.Name == AutomationAccounts).Select(s => s.Value).FirstOrDefaultAsync() == "true";

    public Task SetAutomationAccountsAsync(bool on) => SetAsync(AutomationAccounts, on ? "true" : "false");

    /// <summary>People managers may change who is in the installation's groups. Off unless an administrator turned it on.</summary>
    public const string PeopleManagersEditGroups = "people_managers_edit_groups";

    public async Task<bool> PeopleManagersEditGroupsAsync() =>
        await db.Settings.AsNoTracking().Where(s => s.Name == PeopleManagersEditGroups).Select(s => s.Value).FirstOrDefaultAsync() == "true";

    public Task SetPeopleManagersEditGroupsAsync(bool on) => SetAsync(PeopleManagersEditGroups, on ? "true" : "false");

    /// <summary>People may move their account to another address themselves. Off unless an administrator turned it on.</summary>
    public const string EmailChange = "email_change";

    public const string On = "on";

    public const string Off = "off";

    public async Task<bool> EmailChangeAsync() =>
        await db.Settings.AsNoTracking().Where(s => s.Name == EmailChange).Select(s => s.Value).FirstOrDefaultAsync() == "true";

    public Task SetEmailChangeAsync(bool on) => SetAsync(EmailChange, on ? "true" : "false");

    /// <summary>The name people see for the installation (the tenant's name), until an administrator gives it one.</summary>
    public const string DefaultName = "Default";

    private const string NameSetting = "name";

    /// <summary>The installation's name: the contract's tenant name, shown where a person is invited.</summary>
    public async Task<string> NameAsync() => await GivenNameAsync() ?? DefaultName;

    /// <summary>The name someone gave the installation; null until then.</summary>
    public async Task<string?> GivenNameAsync()
    {
        var stored = await db.Settings.AsNoTracking().Where(s => s.Name == NameSetting).Select(s => s.Value).FirstOrDefaultAsync();
        return stored is null ? null : System.Text.Json.JsonSerializer.Deserialize<string>(stored);
    }

    public Task SetNameAsync(string name) => SetAsync(NameSetting, System.Text.Json.JsonSerializer.Serialize(name));

    /// <summary>
    /// Who may sign up and who may be invited. Until an administrator says otherwise, the domains are the ones the
    /// installation is configured with (<c>Authway:Signup:Domains</c>), the people of those domains sign up by themselves,
    /// and an administrator may invite anyone.
    /// </summary>
    /// <param name="configuredOnly">Only what the installation is configured with, whatever an administrator said.</param>
    public async Task<SignupPolicy> SignupAsync(bool configuredOnly = false)
    {
        var stored = await db.Settings.AsNoTracking()
            .Where(s => !configuredOnly && (s.Name == SignupPolicy.AllowedDomains || s.Name == SignupPolicy.SignupMode || s.Name == SignupPolicy.InviteScope || s.Name == SignupPolicy.SignupApproval || s.Name == SignupPolicy.SignupContact))
            .ToDictionaryAsync(s => s.Name, s => s.Value);
        IReadOnlyList<string> domains = stored.TryGetValue(SignupPolicy.AllowedDomains, out var named)
            ? System.Text.Json.JsonSerializer.Deserialize<string[]>(named) ?? []
            : (configuration["Authway:Signup:Domains"] ?? string.Empty).Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        return new SignupPolicy(domains, stored.GetValueOrDefault(SignupPolicy.SignupMode), stored.GetValueOrDefault(SignupPolicy.InviteScope), stored.GetValueOrDefault(SignupPolicy.SignupApproval), stored.GetValueOrDefault(SignupPolicy.SignupContact));
    }

    /// <summary>
    /// Keeps what an administrator said; a value that is <c>null</c> goes back to the default. What says the same as the
    /// default is not kept either: a console saves every setting it shows, and one nobody meant to change must not stand in
    /// the way of the installation naming its domains later.
    /// </summary>
    public async Task SetSignupAsync(IReadOnlyList<string>? domains, string? mode, string? scope, string? approval, string? contact)
    {
        var configured = await SignupAsync(configuredOnly: true);
        if (domains is not null && domains.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(configured.Domains))
        {
            domains = null;
        }

        var standard = configured with { Domains = domains ?? configured.Domains };
        mode = mode == standard.Mode ? null : mode;
        scope = scope == standard.Scope ? null : scope;
        approval = approval == standard.Approval ? null : approval;

        foreach (var (name, value) in new[]
        {
            (SignupPolicy.AllowedDomains, domains is null ? null : System.Text.Json.JsonSerializer.Serialize(domains)),
            (SignupPolicy.SignupMode, mode),
            (SignupPolicy.InviteScope, scope),
            (SignupPolicy.SignupApproval, approval),
            (SignupPolicy.SignupContact, contact),
        })
        {
            if (value is not null)
            {
                await SetAsync(name, value);
            }
            else if (await db.Settings.FindAsync(name) is { } row)
            {
                db.Settings.Remove(row);
                await db.SaveChangesAsync();
            }
        }
    }

    /// <summary>Keeps what an administrator chose for the installation's mail; null goes back to what the server is configured with.</summary>
    public async Task SetMailAsync(string? chosen)
    {
        if (chosen is not null)
        {
            await SetAsync(Mail.MailConnections.SettingName, chosen);
        }
        else
        {
            await db.Settings.Where(s => s.Name == Mail.MailConnections.SettingName).ExecuteDeleteAsync();
        }
    }

    private const string SignupRequestsToldAt = "signup_requests_told_at";

    /// <summary>When the people managers were last mailed that sign-up requests wait.</summary>
    public async Task<DateTimeOffset?> SignupRequestsToldAtAsync() =>
        await db.Settings.AsNoTracking().Where(s => s.Name == SignupRequestsToldAt).Select(s => s.Value).FirstOrDefaultAsync() is { } at
            ? DateTimeOffset.Parse(at, System.Globalization.CultureInfo.InvariantCulture)
            : null;

    public Task SetSignupRequestsToldAtAsync(DateTimeOffset at) => SetAsync(SignupRequestsToldAt, at.ToString("O", System.Globalization.CultureInfo.InvariantCulture));

    private async Task SetAsync(string name, string value)
    {
        var row = await db.Settings.FindAsync(name);
        if (row is null)
        {
            db.Settings.Add(new Setting { Name = name, Value = value });
        }
        else
        {
            row.Value = value;
        }

        await db.SaveChangesAsync();
    }
}

/// <summary>Whether a person's account can be signed in to without a ticket.</summary>
internal static class WaysIn
{
    /// <summary>
    /// A person's account has a way in of its own once it has a password, a passkey, a provider account or a proved address
    /// (which can choose a password). Until then an administrator's ticket is how it signs in; after, a ticket is refused — issued or used —
    /// so the administrator's key does not stay a second way into someone's account.
    /// </summary>
    public static async Task<bool> OfItsOwnAsync(UserManager<ApplicationUser> users, ApplicationUser user) =>
        user.EmailConfirmed || await users.HasPasswordAsync(user) || (await users.GetPasskeysAsync(user)).Count > 0
        || (await users.GetLoginsAsync(user)).Count > 0;
}
