using System.Text.Json;
using Authway.Data;
using Authway.Server.Flows;
using Authway.Server.Passkeys;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace Authway.Server;

/// <summary>
/// Signing in to a login flow with a passkey. Nobody says who is signing in: the device offers the passkeys it holds
/// for the screens, and its answer says whose it is. The ceremony belongs to the flow it was begun for. Every answer
/// that does not hold gets one refusal that gives no reason, counted as a wrong password is.
/// </summary>
internal static partial class LoginFlowEndpoints
{
    /// <summary>The flow a passkey may complete, its client allowing passkeys; or the refusal.</summary>
    private static async Task<(Flow? Flow, (string Id, string Origin) Party, IResult? Refusal)> PasskeyFlowAsync(
        string flow, HttpContext context, IFlowStore store, IOpenIddictApplicationManager applications, RelyingParty relyingParty)
    {
        if (relyingParty.Of(context) is not { } party)
        {
            return (null, default, PasskeyEndpoints.Unavailable());
        }

        var state = store.Find(flow, FlowKind.Login, out var open);
        if (state != FlowState.Open)
        {
            return (null, default, state == FlowState.Unknown ? Problems.UnknownFlow() : Problems.ExpiredFlow());
        }

        var application = await applications.FindByClientIdAsync(open!.ClientId);
        if (application is not null && !await applications.IsOnAsync(application))
        {
            store.Complete(flow);
            return (null, default, Problems.Refuse(StatusCodes.Status403Forbidden, "unauthorized_client", "This application is turned off."));
        }

        if (!(await SignInMethodsAsync(context, applications, open.ClientId)).Contains(PasskeyMethod))
        {
            return (null, default, SignInMethodNotAllowed());
        }

        return (open, party, null);
    }

    private static async Task<IResult> BeginPasskeyAsync(
        string flow, HttpContext context, IFlowStore store, IOpenIddictApplicationManager applications, RelyingParty relyingParty,
        PasskeyCeremonies ceremonies, UserManager<ApplicationUser> users)
    {
        var (open, party, refusal) = await PasskeyFlowAsync(flow, context, store, applications, relyingParty);
        if (open is null)
        {
            return refusal!;
        }

        var begun = await RelyingParty.Checks(users, party).MakeRequestOptionsAsync(null, context);
        var ceremonyId = ceremonies.Keep(PasskeyCeremonies.SignIn, open.Id, begun.AssertionState!);
        return Results.Json(new { ceremony_id = ceremonyId, options = JsonElement.Parse(begun.RequestOptionsJson) });
    }

    private static async Task<IResult> FinishPasskeyAsync(
        string flow,
        HttpContext context,
        IFlowStore store,
        IOpenIddictApplicationManager applications,
        RelyingParty relyingParty,
        PasskeyCeremonies ceremonies,
        UserManager<ApplicationUser> users,
        SignInManager<ApplicationUser> signIn,
        AuthwayDbContext db,
        People people,
        TimeProvider time,
        AuditTrail audit,
        ILoggerFactory loggers)
    {
        using var hold = await store.HoldAsync(flow);
        var (open, party, refusal) = await PasskeyFlowAsync(flow, context, store, applications, relyingParty);
        if (open is null)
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

        // Taken whoever asks: a ceremony another flow tried to finish is spent.
        if (ceremonies.Take(PasskeyCeremonies.SignIn, open.Id, ceremonyId) is not { } state)
        {
            return Problems.Refuse(StatusCodes.Status400BadRequest, "ceremony_expired", "The passkey sign-in took too long. Try again.");
        }

        var asserted = await RelyingParty.Checks(users, party).PerformAssertionAsync(new PasskeyAssertionContext
        {
            HttpContext = context,
            CredentialJson = credential.GetRawText(),
            AssertionState = state,
        });
        var user = asserted.Succeeded ? asserted.User! : null;
        var refused = user is null ? asserted.Failure?.Message ?? "not verified"
            : user.AccountKind != AccountKinds.Person ? "passkey of an account that is not a person's"
            : null;
        if (refused is not null)
        {
            store.Fail(flow);
            PasskeySignInRefused(loggers.CreateLogger(typeof(LoginFlowEndpoints)), refused);
            // A passkey that did not check out is still the account's it was registered to: the attempt was made there.
            var account = user ?? (PasskeyEndpoints.CredentialIdOf(credential) is { } id ? await users.FindByPasskeyIdAsync(id) : null);
            await audit.RefusedSignInAsync(context, account?.Id, account?.Email, "passkey refused",
                new Dictionary<string, object?> { ["method"] = PasskeyMethod });
            return Problems.Refuse(StatusCodes.Status401Unauthorized, "passkey_rejected", "The passkey could not be verified.");
        }

        if (user!.Suspended)
        {
            await audit.RefusedSignInAsync(context, user.Id, user.Email, "suspended");
            return Problems.Refuse(StatusCodes.Status403Forbidden, "account_suspended", "This account has been suspended.");
        }

        // What the device reported now (its counter, whether it backs the passkey up) is kept for the next sign-in.
        if (!(await users.AddOrUpdatePasskeyAsync(user, asserted.Passkey!)).Succeeded)
        {
            store.Fail(flow);
            return Problems.Refuse(StatusCodes.Status401Unauthorized, "passkey_rejected", "The passkey could not be verified.");
        }

        var now = time.GetUtcNow();
        var credentialId = asserted.Passkey!.CredentialId;
        await db.Passkeys.Where(p => p.CredentialId == credentialId).ExecuteUpdateAsync(set => set.SetProperty(p => p.LastUsedAt, now));

        var remember = body.Value.TryGetProperty("remember", out var r) && r.ValueKind == JsonValueKind.True;
        await signIn.SignInAsync(user, AuthTime.Of(remember, now, Identities.ByPasskey));
        BrowserId.Keep(context);
        await people.SignedInAsync(user.Id, now);
        store.SignedIn(flow, user.Id.ToString());
        await audit.RecordAsync(context, AuditActions.UserLogin, "user", user.Id.ToString(), actorId: user.Id, actorEmail: user.Email,
            details: new Dictionary<string, object?> { ["method"] = PasskeyMethod });
        return Results.Json(new Redirect("redirect", open.ContinueTo), LoginFlowJson.Options);
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "A passkey sign-in was refused: {Reason}")]
    private static partial void PasskeySignInRefused(ILogger logger, string reason);
}
