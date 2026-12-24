using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using Authway.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Authway.Server.Passkeys;

/// <summary>
/// A person's own passkeys (<c>/api/v1/users/passkeys</c>): listing them, registering one, removing one — on the
/// account screen only. Registering adds a way into the account, and the server cannot tell a real device from a
/// program that writes the answer itself; a browser holds the page that asks to the screens' origin, a program
/// holding the person's token does not. So an application that holds a token for the person cannot register one
/// in their place. An administrator lists an account's passkeys and removes one it lost
/// (<c>/api/v1/users/{id}/passkeys</c>).
/// </summary>
internal static partial class PasskeyEndpoints
{
    /// <summary>How recent a sign-in has to be to change how the account signs in.</summary>
    public static readonly TimeSpan RecentSignIn = TimeSpan.FromMinutes(10);

    /// <summary>What a passkey is called when the person gave it no name.</summary>
    public const string DefaultName = "Passkey";

    private const int MostNameCharacters = 100;

    public static void Map(IEndpointRouteBuilder app)
    {
        var own = app.MapGroup("/api/v1/users/passkeys");
        own.MapGet(string.Empty, ListAsync);
        own.MapPost("/register/begin", BeginRegistrationAsync);
        own.MapPost("/register/finish", FinishRegistrationAsync).RequireRateLimiting(SignInLimit.Policy);
        own.MapDelete("/{id}", RemoveAsync);
    }

    public static void MapAdmin(RouteGroupBuilder admin)
    {
        admin.MapGet("/users/{id}/passkeys", ListForAccountAsync);
        admin.MapDelete("/users/{id}/passkeys/{passkey}", RemoveForAccountAsync);
    }

    /// <summary>A passkey as the screens see it: the credential id and the key are not shown.</summary>
    public static Dictionary<string, object?> View(UserPasskey passkey) => new()
    {
        ["id"] = passkey.Id.ToString(),
        ["name"] = passkey.Data.Name ?? DefaultName,
        ["created_at"] = passkey.Data.CreatedAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
        ["last_used_at"] = passkey.LastUsedAt?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
        // Whether the device backs the passkey up to the person's other devices, as it reported at its last use.
        ["synced"] = passkey.Data.IsBackedUp,
    };

    /// <summary>An account's passkeys, oldest first.</summary>
    private static async Task<List<UserPasskey>> OfAsync(AuthwayDbContext db, Guid userId) =>
        [.. (await db.Passkeys.AsNoTracking().Where(p => p.UserId == userId).ToListAsync()).OrderBy(p => p.Data.CreatedAt).ThenBy(p => p.Id)];

    private static async Task<(ApplicationUser? User, (string Id, string Origin) Party, IResult? Refusal)> AccountAsync(
        HttpContext context, UserManager<ApplicationUser> users, IOpenIddictApplicationManager applications, RelyingParty relyingParty,
        bool needRecent, string doing)
    {
        if (relyingParty.Of(context) is not { } party)
        {
            return (null, default, Unavailable());
        }

        var (user, principal, refusal) = await UserToken.AuthenticateAccountScreenAsync(context, users, applications);
        if (user is null)
        {
            return (null, default, refusal);
        }

        if (needRecent && !SignedInRecently(context, principal!))
        {
            return (null, default, StaleSignIn(context, $"Sign in again to {doing}."));
        }

        return (user, party, null);
    }

    public static IResult Unavailable() =>
        Problems.Refuse(StatusCodes.Status404NotFound, "passkeys_unavailable", "Passkeys are not set up on this server.");

    internal static bool SignedInRecently(HttpContext context, ClaimsPrincipal principal) =>
        long.TryParse(principal.GetClaim(Claims.AuthenticationTime), CultureInfo.InvariantCulture, out var seconds)
        && context.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow() - DateTimeOffset.FromUnixTimeSeconds(seconds) <= RecentSignIn;

    /// <summary>The step-up challenge of RFC 9470: sign in again, no longer ago than <c>max_age</c>, and retry with the new token.</summary>
    internal static IResult StaleSignIn(HttpContext context, string detail)
    {
        var maxAge = (int)RecentSignIn.TotalSeconds;
        context.Response.Headers.WWWAuthenticate =
            $"Bearer error=\"insufficient_user_authentication\", error_description=\"A more recent sign-in is required\", max_age=\"{maxAge}\"";
        return Problems.Refuse(StatusCodes.Status401Unauthorized, "insufficient_user_authentication", detail,
            extra: new Dictionary<string, object> { ["max_age"] = maxAge });
    }

    private static async Task<IResult> ListAsync(
        HttpContext context, UserManager<ApplicationUser> users, IOpenIddictApplicationManager applications, RelyingParty relyingParty, AuthwayDbContext db)
    {
        var (user, _, refusal) = await AccountAsync(context, users, applications, relyingParty, needRecent: false, "see your passkeys");
        if (user is null)
        {
            return refusal!;
        }

        return Results.Json(new { passkeys = (await OfAsync(db, user.Id)).Select(View) });
    }

    private static async Task<IResult> BeginRegistrationAsync(
        HttpContext context, UserManager<ApplicationUser> users, IOpenIddictApplicationManager applications, RelyingParty relyingParty,
        PasskeyCeremonies ceremonies)
    {
        var (user, party, refusal) = await AccountAsync(context, users, applications, relyingParty, needRecent: true, "add a passkey");
        if (user is null)
        {
            return refusal!;
        }

        // The user handle is the account's id: a sign-in finds the account by it, with no one naming themselves.
        var address = user.Email ?? user.UserName ?? user.Id.ToString();
        var begun = await RelyingParty.Checks(users, party).MakeCreationOptionsAsync(
            new PasskeyUserEntity { Id = user.Id.ToString(), Name = address, DisplayName = user.DisplayName is { Length: > 0 } name ? name : address },
            context);
        var ceremonyId = ceremonies.Keep(PasskeyCeremonies.Registration, user.Id.ToString(), begun.AttestationState!);
        return Results.Json(new { ceremony_id = ceremonyId, options = JsonElement.Parse(begun.CreationOptionsJson) });
    }

    private static async Task<IResult> FinishRegistrationAsync(
        HttpContext context, UserManager<ApplicationUser> users, IOpenIddictApplicationManager applications, RelyingParty relyingParty,
        PasskeyCeremonies ceremonies, AuthwayDbContext db, AuditTrail audit, ILoggerFactory loggers)
    {
        var (user, party, refusal) = await AccountAsync(context, users, applications, relyingParty, needRecent: true, "add a passkey");
        if (user is null)
        {
            return refusal!;
        }

        var (body, bad) = await AdminRequest.ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        var ceremonyId = AdminRequest.String(body!.Value, "ceremony_id");
        if (string.IsNullOrEmpty(ceremonyId) || !body.Value.TryGetProperty("credential", out var credential)
            || credential.ValueKind != JsonValueKind.Object)
        {
            return Problems.Refuse(StatusCodes.Status400BadRequest, "invalid_request", "ceremony_id and credential are required.");
        }

        if (ceremonies.Take(PasskeyCeremonies.Registration, user.Id.ToString(), ceremonyId) is not { } state)
        {
            return Problems.Refuse(StatusCodes.Status400BadRequest, "ceremony_expired", "The passkey was not saved in time. Start again.");
        }

        var checks = RelyingParty.Checks(users, party);
        var attested = await checks.PerformAttestationAsync(new PasskeyAttestationContext
        {
            HttpContext = context,
            CredentialJson = credential.GetRawText(),
            AttestationState = state,
        });
        if (!attested.Succeeded)
        {
            // Identity refuses a credential that is someone's already after checking the answer; the contract names that apart.
            if (CredentialIdOf(credential) is { } id && await users.FindByPasskeyIdAsync(id) is not null)
            {
                return AlreadyRegistered();
            }

            RegistrationRefused(loggers.CreateLogger(typeof(PasskeyEndpoints)), attested.Failure?.Message);
            return Problems.Refuse(StatusCodes.Status400BadRequest, "passkey_rejected", "The passkey could not be verified. Try again.");
        }

        var passkey = attested.Passkey!;
        passkey.Name = CleanName(AdminRequest.String(body.Value, "name"));
        IdentityResult saved;
        try
        {
            saved = await users.AddOrUpdatePasskeyAsync(user, passkey);
        }
        catch (DbUpdateException)
        {
            // Two registrations of one credential at once: the table keeps one.
            return AlreadyRegistered();
        }

        if (!saved.Succeeded)
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "conflict", "The account changed meanwhile. Start again.");
        }

        var row = await db.Passkeys.AsNoTracking().SingleAsync(p => p.CredentialId == passkey.CredentialId);
        await audit.RecordAsync(context, AuditActions.UserPasskeyAdded, "user", user.Id.ToString(), actorId: user.Id, actorEmail: user.Email,
            details: new Dictionary<string, object?> { ["passkey_id"] = row.Id.ToString() });
        return Results.Json(new { passkey = View(row) }, statusCode: StatusCodes.Status201Created);
    }

    private static IResult AlreadyRegistered() =>
        Problems.Refuse(StatusCodes.Status409Conflict, "passkey_already_registered", "This passkey is already registered.");

    /// <summary>The credential id the browser's answer names, when it names one that can be read.</summary>
    internal static byte[]? CredentialIdOf(JsonElement credential)
    {
        if (credential.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String)
        {
            try
            {
                return WebEncoders.Base64UrlDecode(id.GetString()!);
            }
            catch (FormatException)
            {
                return null;
            }
        }

        return null;
    }

    /// <summary>The name a person gave a passkey, trimmed and cut to length; one with none is <see cref="DefaultName"/>.</summary>
    internal static string CleanName(string? name)
    {
        name = name?.Trim();
        if (string.IsNullOrEmpty(name))
        {
            return DefaultName;
        }

        var runes = name.EnumerateRunes().ToArray();
        return runes.Length <= MostNameCharacters ? name : string.Concat(runes.Take(MostNameCharacters).Select(r => r.ToString()));
    }

    private static async Task<IResult> RemoveAsync(
        string id, HttpContext context, UserManager<ApplicationUser> users, IOpenIddictApplicationManager applications, RelyingParty relyingParty,
        AuthwayDbContext db, AuditTrail audit)
    {
        var (user, _, refusal) = await AccountAsync(context, users, applications, relyingParty, needRecent: true, "remove a passkey");
        if (user is null)
        {
            return refusal!;
        }

        if (!Guid.TryParse(id, out var passkeyId) || await db.Passkeys.AsNoTracking().SingleOrDefaultAsync(p => p.Id == passkeyId && p.UserId == user.Id) is not { } passkey)
        {
            return Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "Passkey not found.");
        }

        // The account keeps a way in: a password, a provider account or another passkey. What was read and what is
        // removed are one change to the account (its concurrency stamp), so two removals at once cannot both pass.
        var others = await db.Passkeys.CountAsync(p => p.UserId == user.Id && p.Id != passkeyId);
        if (!await users.HasPasswordAsync(user) && (await users.GetLoginsAsync(user)).Count == 0 && others == 0)
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "last_sign_in_method", "This is the only way the account signs in. Set a password first.");
        }

        if (!(await users.RemovePasskeyAsync(user, passkey.CredentialId)).Succeeded)
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "conflict", "The account changed meanwhile. Try again.");
        }

        await audit.RecordAsync(context, AuditActions.UserPasskeyRemoved, "user", user.Id.ToString(), actorId: user.Id, actorEmail: user.Email,
            details: new Dictionary<string, object?> { ["passkey_id"] = passkeyId.ToString() });
        return Results.Json(new { message = "Passkey removed" });
    }

    private static async Task<(ApplicationUser? User, IResult? Refusal)> NamedAccountAsync(HttpContext context, UserManager<ApplicationUser> users, string id)
    {
        if (AdminRequest.TenantRefusal(context, null) is { } wrongTenant)
        {
            return (null, wrongTenant);
        }

        return Guid.TryParse(id, out _) && await users.FindByIdAsync(id) is { } user
            ? (user, null)
            : (null, Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "User not found"));
    }

    private static async Task<IResult> ListForAccountAsync(string id, HttpContext context, UserManager<ApplicationUser> users, AuthwayDbContext db)
    {
        var (user, refusal) = await NamedAccountAsync(context, users, id);
        return user is null ? refusal! : Results.Json(new { passkeys = (await OfAsync(db, user.Id)).Select(View) });
    }

    /// <summary>
    /// The recovery from a lost device. It may leave the account no way in: then the account may be given a sign-in
    /// ticket, and the person registers a new passkey. The account's sessions end first — whoever holds the lost
    /// device may be signed in with it.
    /// </summary>
    private static async Task<IResult> RemoveForAccountAsync(
        string id, string passkey, HttpContext context, UserManager<ApplicationUser> users, AuthwayDbContext db,
        IOpenIddictTokenManager tokens, IOpenIddictAuthorizationManager authorizations, AuditTrail audit)
    {
        var (user, refusal) = await NamedAccountAsync(context, users, id);
        if (user is null)
        {
            return refusal!;
        }

        if (!Guid.TryParse(passkey, out var passkeyId)
            || await db.Passkeys.AsNoTracking().SingleOrDefaultAsync(p => p.Id == passkeyId && p.UserId == user.Id) is not { } row)
        {
            return Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "Passkey not found.");
        }

        var subject = user.Id.ToString();
        await users.UpdateSecurityStampAsync(user);
        await tokens.RevokeBySubjectAsync(subject);
        await authorizations.RevokeBySubjectAsync(subject);
        if (!(await users.RemovePasskeyAsync(user, row.CredentialId)).Succeeded)
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "conflict", "The account changed meanwhile. Try again.");
        }

        await audit.RecordAsync(context, AuditActions.UserPasskeyRevoked, "user", subject,
            details: new Dictionary<string, object?> { ["passkey_id"] = passkeyId.ToString() });
        return Results.NoContent();
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "A passkey registration was refused: {Reason}")]
    private static partial void RegistrationRefused(ILogger logger, string? reason);
}
