using System.Globalization;
using Authway.Data;
using Authway.Server.Mail;
using Authway.Server.Passkeys;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static Authway.Server.AdminRequest;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Authway.Server;

/// <summary>
/// The address of an account, changed. A person does it on the account screen (<c>/api/v1/users/email-change</c>): a code
/// proves the new mailbox, and the old one can undo the change for a while. An administrator proposes an address
/// (<c>/api/v1/users/{id}/email-change</c>), and the person moves to it the same way: whoever could move an account alone
/// could take it.
/// </summary>
internal static partial class EmailChangeEndpoints
{
    private const int LongestAddress = 255;

    public static void Map(IEndpointRouteBuilder app)
    {
        var own = app.MapGroup("/api/v1/users/email-change");
        own.MapGet(string.Empty, GetAsync);
        own.MapPost(string.Empty, StartAsync);
        own.MapDelete(string.Empty, CancelAsync);
        own.MapPost("/confirm", ConfirmAsync);
        app.MapPost("/api/v1/email-changes/undo", UndoAsync).RequireRateLimiting(SignInLimit.Policy);
    }

    public static void MapAdmin(RouteGroupBuilder admin)
    {
        admin.MapGet("/users/{id}/email-change", GetForAccountAsync);
        admin.MapPost("/users/{id}/email-change", StartForAccountAsync);
        admin.MapDelete("/users/{id}/email-change", WithdrawForAccountAsync);
        admin.MapDelete("/users/{id}/held-addresses/{held}", ReleaseForAccountAsync);
    }

    /// <summary>
    /// Whether addresses can be changed here. The new one is proved, and the old one told, by mail: without mail, or an
    /// address for the link in it, they cannot.
    /// </summary>
    public static async Task<bool> OfferedAsync(HttpContext context) =>
        SignUp.LinkBase(context) is not null && await context.RequestServices.GetRequiredService<IMailSender>().SendsAsync(context.RequestAborted);

    private static IResult Unavailable() =>
        Problems.Refuse(StatusCodes.Status404NotFound, "email_change_unavailable", "Addresses cannot be changed on this server: it sends no mail.");

    /// <summary>The person on the account screen, and the sign-in they are there with.</summary>
    private static async Task<(ApplicationUser? User, string Session, IResult? Refusal)> AccountAsync(
        HttpContext context, UserManager<ApplicationUser> users, IOpenIddictApplicationManager applications, bool needRecent)
    {
        if (!await OfferedAsync(context))
        {
            return (null, string.Empty, Unavailable());
        }

        var (user, principal, refusal) = await UserToken.AuthenticateAccountScreenAsync(context, users, applications);
        if (user is null)
        {
            return (null, string.Empty, refusal);
        }

        return needRecent && !PasskeyEndpoints.SignedInRecently(context, principal!)
            ? (null, string.Empty, PasskeyEndpoints.StaleSignIn(context, "Sign in again to change your address."))
            : (user, principal!.GetClaim(Claims.AuthenticationTime) ?? string.Empty, null);
    }

    /// <summary>Whether the account's person may choose another address.</summary>
    private static async Task<bool> MayChooseAsync(ApplicationUser user, InstallationSettings settings) =>
        user.AccountKind == AccountKinds.Person && await settings.EmailChangeAsync();

    private static async Task<IResult> GetAsync(
        HttpContext context, UserManager<ApplicationUser> users, IOpenIddictApplicationManager applications, Addresses addresses, InstallationSettings settings, PendingEmailChanges pending)
    {
        var (user, session, refusal) = await AccountAsync(context, users, applications, needRecent: false);
        if (user is null)
        {
            return refusal!;
        }

        var allowed = await MayChooseAsync(user, settings);
        var proposed = await addresses.ProposedAsync(user);
        var waiting = pending.Find(user.Id, user.Email!, session);
        return Results.Json(new Dictionary<string, object?>
        {
            ["email"] = user.Email,
            ["allowed"] = allowed,
            ["proposed"] = View(proposed),
            ["pending"] = waiting is not null && (allowed || proposed?.Email == waiting.To) ? View(waiting.To, waiting.Until) : null,
        });
    }

    /// <summary>
    /// Sends the new address a code. The answer is the same whether or not that address is free; the mail tells its owner
    /// when it is not.
    /// </summary>
    private static async Task<IResult> StartAsync(
        HttpContext context,
        UserManager<ApplicationUser> users,
        IOpenIddictApplicationManager applications,
        Addresses addresses,
        InstallationSettings settings,
        PendingEmailChanges pending,
        MailQueue queue,
        TimeProvider time,
        AuditTrail audit)
    {
        var (user, session, refusal) = await AccountAsync(context, users, applications, needRecent: true);
        if (user is null)
        {
            return refusal!;
        }

        var allowed = await MayChooseAsync(user, settings);
        var proposed = await addresses.ProposedAsync(user);
        if (!allowed && proposed is null)
        {
            return Off();
        }

        if (!user.EmailConfirmed)
        {
            // The mailbox it names may be someone else's, who can still claim the account by proving it.
            return Problems.Refuse(StatusCodes.Status409Conflict, "address_unproved", "Confirm the address the account has first, with the link sent to it.");
        }

        var (to, bad) = await NewAddressAsync(context, users);
        if (bad is not null)
        {
            return bad;
        }

        if (!allowed && proposed!.Email != to)
        {
            return Off();
        }

        if (await UnfitAsync(user, to!, users, settings) is { } unfit)
        {
            return unfit;
        }

        var holder = await addresses.HolderAsync(to!);
        if (holder == user.Id)
        {
            // The mail this address got undoes the change; moving back here would leave the address in between able to undo that.
            return Problems.Refuse(StatusCodes.Status409Conflict, "address_held",
                "The account moved away from this address lately. Use the link in the mail that address got to go back to it.", field: "email");
        }

        if (!pending.Allow($"account {user.Id}"))
        {
            return Problems.Refuse(StatusCodes.Status429TooManyRequests, "too_many_requests", "Too many attempts. Try again later.", (int)PendingEmailChanges.Lifetime.TotalSeconds);
        }

        var taken = holder is not null || await users.FindByEmailAsync(to!) is not null;
        var change = new PendingEmailChange(user.Email!, to!, session, TypedCode.New(), time.GetUtcNow() + PendingEmailChanges.Lifetime);
        pending.Keep(user.Id, change);

        // What went is not told to the caller, and neither is an address that had several lately and is sent no more.
        if (pending.Allow($"address {to}"))
        {
            var values = new Dictionary<string, object?> { ["organization"] = await settings.NameAsync() };
            if (!taken)
            {
                values["code"] = TypedCode.Display(change.Code);
            }

            var message = Messages.Render(taken ? "addresstaken" : "addresscode", Messages.Negotiate(context.Request.Headers.AcceptLanguage.ToString()), values);
            queue.Enqueue("change of address", (services, cancellation) => services.GetRequiredService<IMailSender>().SendAsync(to!, message, cancellation));
        }

        await RecordAsync(audit, context, AuditActions.UserEmailChangeStarted, user, user.Email!, to!);
        return Results.Json(View(change.To, change.Until));
    }

    private static async Task<IResult> CancelAsync(HttpContext context, UserManager<ApplicationUser> users, IOpenIddictApplicationManager applications, PendingEmailChanges pending)
    {
        var (user, _, refusal) = await AccountAsync(context, users, applications, needRecent: false);
        if (user is null)
        {
            return refusal!;
        }

        pending.Forget(user.Id);
        return Results.NoContent();
    }

    /// <summary>
    /// The code the new address got: the account has the address from here on. Every session ends, this one too — one is
    /// not told from another here, as with a password that is changed.
    /// </summary>
    private static async Task<IResult> ConfirmAsync(
        HttpContext context,
        UserManager<ApplicationUser> users,
        IOpenIddictApplicationManager applications,
        Addresses addresses,
        InstallationSettings settings,
        PendingEmailChanges pending,
        MailQueue queue,
        AuditTrail audit)
    {
        var (user, session, refusal) = await AccountAsync(context, users, applications, needRecent: false);
        if (user is null)
        {
            return refusal!;
        }

        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        var allowed = await MayChooseAsync(user, settings);
        if (pending.Find(user.Id, user.Email!, session) is not { } change || (!allowed && (await addresses.ProposedAsync(user))?.Email != change.To))
        {
            return Addresses.NothingWaits();
        }

        if (!pending.Take(user.Id, change, String(body!.Value, "code") ?? string.Empty))
        {
            return Refuse("invalid_code", "This code is not valid. Check it, or start again.");
        }

        AddressMoved? moved;
        try
        {
            var locale = Messages.Negotiate(context.Request.Headers.AcceptLanguage.ToString());
            (moved, var refused) = await addresses.MoveAsync(user, change.From, change.To, locale, allowed);
            if (moved is null)
            {
                return refused!;
            }
        }
        catch
        {
            // Nothing moved: the code can be entered again.
            pending.PutBack(user.Id, change);
            throw;
        }

        await RecordAsync(audit, context, AuditActions.UserEmailChanged, user, moved.From, change.To, ("sessions_ended", moved.SessionsEnded), ("undoable", moved.Undoable));
        var baseUrl = SignUp.LinkBase(context);
        queue.Enqueue("change of address", (services, cancellation) => services.GetRequiredService<Addresses>().TellAsync(baseUrl, cancellation));
        return Results.Json(new Dictionary<string, object> { ["email"] = change.To, ["sessions_ended"] = moved.SessionsEnded });
    }

    /// <summary>
    /// The old address's mailbox takes the account back. Nobody is signed in: the token of the mail is the proof. A link to
    /// set a password is mailed to the address, as the one the account had is gone.
    /// </summary>
    private static async Task<IResult> UndoAsync(HttpContext context, Addresses addresses, PendingEmailChanges pending, AuditTrail audit, ILoggerFactory loggers)
    {
        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        if (await addresses.UndoAsync(String(body!.Value, "token") ?? string.Empty) is not { } undone)
        {
            return Refuse("invalid_token", "This link does not work any more: the change was undone already or made more than a week ago, or the account is gone.");
        }

        var (user, moved) = undone;
        pending.Forget(user.Id);
        await RecordAsync(audit, context, AuditActions.UserEmailChangeUndone, user, moved.From, user.Email!, ("sessions_ended", moved.SessionsEnded));

        var mailed = false;
        if (!user.Suspended && SignUp.LinkBase(context) is { } baseUrl)
        {
            try
            {
                var locale = Messages.Negotiate(context.Request.Headers.AcceptLanguage.ToString());
                // The password is gone already: the link goes out even if the page was closed.
                mailed = await EmailEndpoints.MailLinkToAsync(context.RequestServices, user, EmailToken.PasswordReset, baseUrl, locale, CancellationToken.None);
            }
            catch (Exception exception)
            {
                NoReset(loggers.CreateLogger(typeof(EmailChangeEndpoints)), exception);
            }
        }

        return Results.Json(new Dictionary<string, object> { ["email"] = user.Email!, ["reset_mailed"] = mailed, ["sessions_ended"] = moved.SessionsEnded });
    }

    private static async Task<(ApplicationUser? User, IResult? Refusal)> NamedAsync(string id, HttpContext context, UserManager<ApplicationUser> users)
    {
        if (!await OfferedAsync(context))
        {
            return (null, Unavailable());
        }

        return Guid.TryParse(id, out _) && await users.FindByIdAsync(id) is { } user
            ? (user, null)
            : (null, Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "There is no such user."));
    }

    private static async Task<IResult> GetForAccountAsync(string id, HttpContext context, UserManager<ApplicationUser> users, Addresses addresses)
    {
        var (user, refusal) = await NamedAsync(id, context, users);
        return refusal ?? await AddressOfAsync(user!, addresses);
    }

    /// <summary>
    /// A person's account is only proposed the address. One a program operates has nobody to ask, and has it at once.
    /// </summary>
    private static async Task<IResult> StartForAccountAsync(
        string id, HttpContext context, UserManager<ApplicationUser> users, Addresses addresses, InstallationSettings settings, AuditTrail audit)
    {
        var (user, refusal) = await NamedAsync(id, context, users);
        if (refusal is not null)
        {
            return refusal;
        }

        if (user!.AccountKind == AccountKinds.Test)
        {
            return Problems.Refuse(StatusCodes.Status403Forbidden, "not_allowed", "The address of a test account is part of its description.");
        }

        if (user is { AccountKind: AccountKinds.Person, EmailConfirmed: false })
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "address_unproved",
                "Nobody has proved the address the account has, so its mailbox may still claim the account. Delete the account and invite the person at the new address.");
        }

        var (to, bad) = await NewAddressAsync(context, users);
        if (bad is not null)
        {
            return bad;
        }

        if (await UnfitAsync(user, to!, users, settings) is { } unfit)
        {
            return unfit;
        }

        if (await addresses.HolderAsync(to!) is not null)
        {
            return Addresses.HeldRefusal();
        }

        if (await users.FindByEmailAsync(to!) is not null)
        {
            return Addresses.TakenRefusal("Another account has this address.");
        }

        var from = user.Email!;
        if (user.AccountKind == AccountKinds.Person)
        {
            if (await addresses.ProposeAsync(user, from, to!) is { } refused)
            {
                return refused;
            }

            await RecordAsync(audit, context, AuditActions.UserEmailChangeStarted, null, from, to!, user.Id);
        }
        else
        {
            var (moved, refused) = await addresses.SetAsync(user, to!);
            if (moved is null)
            {
                return refused!;
            }

            await RecordAsync(audit, context, AuditActions.UserEmailChanged, null, moved.From, to!, user.Id, ("sessions_ended", moved.SessionsEnded), ("undoable", false));
        }

        return await AddressOfAsync(user, addresses);
    }

    private static async Task<IResult> WithdrawForAccountAsync(string id, HttpContext context, UserManager<ApplicationUser> users, Addresses addresses, AuditTrail audit)
    {
        var (user, refusal) = await NamedAsync(id, context, users);
        if (refusal is not null)
        {
            return refusal;
        }

        var proposed = await addresses.ProposedAsync(user!);
        if (await addresses.WithdrawAsync(user!.Id) && proposed is not null)
        {
            await RecordAsync(audit, context, AuditActions.UserEmailChangeWithdrawn, null, user.Email!, proposed.Email, user.Id);
        }

        return Results.NoContent();
    }

    private static async Task<IResult> ReleaseForAccountAsync(string id, string held, HttpContext context, UserManager<ApplicationUser> users, Addresses addresses, AuditTrail audit)
    {
        var (user, refusal) = await NamedAsync(id, context, users);
        if (refusal is not null)
        {
            return refusal;
        }

        var (address, refused) = await addresses.ReleaseAsync(user!.Id, Guid.TryParse(held, out var key) ? key : Guid.Empty);
        if (address is null)
        {
            return refused!;
        }

        await audit.RecordAsync(context, AuditActions.UserAddressReleased, "user", user.Id.ToString(), details: new Dictionary<string, object?> { ["address"] = address });
        return Results.NoContent();
    }

    private static async Task<IResult> AddressOfAsync(ApplicationUser user, Addresses addresses) => Results.Json(new Dictionary<string, object?>
    {
        ["email"] = user.Email,
        ["email_verified"] = user.EmailConfirmed,
        ["proposed"] = View(await addresses.ProposedAsync(user)),
        ["held"] = (await addresses.HeldForAsync(user.Id)).Select(h => new Dictionary<string, object>
        {
            ["id"] = h.Id.ToString(),
            ["email"] = h.Email,
            ["held_until"] = Iso(h.HeldUntil),
            ["undoable"] = h.UndoTokenHash is not null,
        }).ToArray(),
    });

    /// <summary>The address the request names, as addresses are compared; one no account could have is refused.</summary>
    private static async Task<(string? Address, IResult? Refusal)> NewAddressAsync(HttpContext context, UserManager<ApplicationUser> users)
    {
        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return (null, bad);
        }

        var address = InvitationEndpoints.Normalize(String(body!.Value, "email") ?? string.Empty);
        var allowed = users.Options.User.AllowedUserNameCharacters;
        return address.Length <= LongestAddress && InvitationEndpoints.IsAddress(address) && (string.IsNullOrEmpty(allowed) || address.All(allowed.Contains))
            ? (address, null)
            : (null, Refuse("invalid_request", "A valid email address is required.", "email"));
    }

    private static async Task<IResult?> UnfitAsync(ApplicationUser user, string to, UserManager<ApplicationUser> users, InstallationSettings settings)
    {
        if (users.NormalizeEmail(to) == user.NormalizedEmail)
        {
            return Refuse("address_unchanged", "The account has this address already.", "email");
        }

        var policy = await settings.SignupAsync();
        return policy.AllowsSignup(to) || policy.AllowsInviting(to)
            ? null
            : Refuse("address_not_allowed", "This installation does not allow accounts with this address.", "email");
    }

    private static IResult Off() =>
        Problems.Refuse(StatusCodes.Status403Forbidden, "email_change_off", "People do not change their address themselves here. Ask an administrator.");

    private static Dictionary<string, object>? View(ProposedAddress? proposed) => proposed is null ? null : View(proposed.Email, proposed.ExpiresAt);

    private static Dictionary<string, object> View(string address, DateTimeOffset until) => new() { ["email"] = address, ["expires_at"] = Iso(until) };

    private static string Iso(DateTimeOffset at) => at.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    /// <summary>Records what the person did, under the address they had.</summary>
    private static Task RecordAsync(AuditTrail audit, HttpContext context, string action, ApplicationUser person, string from, string to, params (string Name, object Value)[] more) =>
        RecordAsync(audit, context, action, person, from, to, person.Id, more);

    /// <summary>Records a change of the account; without <paramref name="person"/> it is an administrator's.</summary>
    private static Task RecordAsync(
        AuditTrail audit, HttpContext context, string action, ApplicationUser? person, string from, string to, Guid account, params (string Name, object Value)[] more)
    {
        var details = new Dictionary<string, object?> { ["from"] = from, ["to"] = to };
        foreach (var (name, value) in more)
        {
            details[name] = value;
        }

        return audit.RecordAsync(context, action, "user", account.ToString(), actorId: person?.Id, actorEmail: person is null ? null : from, details: details);
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "A change of address was undone, but the link to set a password could not be mailed")]
    private static partial void NoReset(ILogger logger, Exception exception);
}
