using System.Security.Claims;
using Authway.Data;
using Authway.Server.Flows;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Authway.Server;

/// <summary>
/// The authorization endpoint. OpenIddict has validated the request when this
/// runs. Where the browser has a session the application can use, the answer
/// is a code; where it has none the person signs in first, on a screen the
/// login flow API serves, and the browser comes back here.
/// </summary>
internal static class AuthorizationEndpoint
{
    /// <summary>The route of the sign-in screen; it is handed the flow id.</summary>
    public const string LoginScreen = "/login";

    /// <summary>The route of the consent screen; it is handed the flow id.</summary>
    public const string ConsentScreen = "/consent";

    public static async Task<IResult> HandleAsync(
        HttpContext context,
        IOpenIddictApplicationManager applications,
        UserManager<ApplicationUser> users,
        IFlowStore flows,
        Consents consents,
        SessionGrants grants,
        TicketSignIns ticketSignIns,
        SignInManager<ApplicationUser> signIn,
        TestAccountsOption testAccounts,
        TimeProvider time)
    {
        var request = context.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");
        var application = await applications.FindByClientIdAsync(request.ClientId!)
            ?? throw new InvalidOperationException("The application details cannot be found.");

        // An application an administrator has turned off is handed an error, not a sign-in form.
        if (!await applications.IsOnAsync(application))
        {
            return Refuse(Errors.UnauthorizedClient, "This application is turned off.");
        }

        // A resource server the application may not name is refused before anyone is asked to sign in; the ones it
        // names are what the grant, and every token of it, is for.
        var named = request.GetResources();
        if (ResourceIndicators.Refusal(named, await TokenEndpoint.AudienceOfAsync(applications, application)) is { } refusal)
        {
            return Refuse(Errors.InvalidTarget, refusal);
        }

        var session = await context.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        var authenticatedAt = AuthTime.Of(session);

        // A test account's session is not one where the installation does not have them on, nor for the account screen.
        if (AuthTime.MethodOf(session) == Identities.ByChoice && (!testAccounts.Enabled || await applications.IsSystemAsync(application)))
        {
            authenticatedAt = null;
        }

        // A sign-in answered outside the browser (a ticket, a test account chosen), handed over to this browser: the
        // account it signed in, now. A person's account, and a test account, get the session a sign-in gives; one a
        // program operates gets none, so that its next request asks for a sign-in again.
        ApplicationUser? byTicket = null;
        var method = AuthTime.MethodOf(session);
        var browser = BrowserId.Of(context);
        if (ticketSignIns.Take(request.GetParameter(TicketSignIns.Parameter)?.ToString(), request.ClientId!, context) is { } handedOver)
        {
            byTicket = await users.FindByIdAsync(handedOver.UserId);
            if (byTicket is null || byTicket.Suspended || !testAccounts.Admits(byTicket))
            {
                return Refuse(Errors.LoginRequired, "The user is not signed in.");
            }

            authenticatedAt = time.GetUtcNow();
            method = byTicket.AccountKind == AccountKinds.Test ? Identities.ByChoice : Identities.ByTicket;
            browser = null;
            if (byTicket.AccountKind != AccountKinds.Automation)
            {
                await signIn.SignInAsync(byTicket, AuthTime.Of(false, authenticatedAt.Value, method));
                browser = BrowserId.Keep(context);
            }
        }

        // The application can ask for a sign-in that is not an old one: always (prompt=login), or
        // no older than so many seconds (max_age; 0 is the same as always). A session that is
        // older than that is not the answer, however valid it still is. The age is counted in
        // whole seconds, so that a sign-in a moment ago is not too old for max_age=0.
        var signInAgain = request.HasPromptValue(PromptValues.Login)
            || (request.MaxAge is { } maxAge && authenticatedAt is { } at && (long)(time.GetUtcNow() - at).TotalSeconds > maxAge);

        if (byTicket is null && (authenticatedAt is null || signInAgain))
        {
            if (request.HasPromptValue(PromptValues.None))
            {
                return Refuse(Errors.LoginRequired, "The user is not signed in.");
            }

            var flow = flows.Open(
                FlowKind.Login,
                request.ClientId!,
                await applications.GetDisplayNameAsync(application) ?? request.ClientId!,
                request.GetScopes(),
                ResumeUrl(context, PromptValues.Login),
                HintsOf(request),
                rejectTo: ErrorTo(request, Errors.InvalidRequest, "The sign-in method is not available for this application."),
                browser: TicketSignIns.BrowserSecret(context));
            return Results.Redirect($"{LoginScreen}?flow={Uri.EscapeDataString(flow.Id)}");
        }

        var user = byTicket ?? await users.GetUserAsync(session.Principal!);
        if (user is null)
        {
            return Refuse(Errors.LoginRequired, "The user is not signed in.");
        }

        // An application the account holder owns (consent type implicit) is not asked about; any other is,
        // unless the person has already said yes to what it asks for.
        var skipsConsent = await applications.GetConsentTypeAsync(application) is ConsentTypes.Implicit;
        var subject = user.Id.ToString();
        var requested = request.GetScopes();
        var consent = await consents.FindAsync(
            subject,
            application,
            requested,
            ignoreKept: !skipsConsent && request.HasPromptValue(PromptValues.Consent),
            answeredId: request.GetParameter(Consents.AnsweredParameter)?.ToString());
        if (consent is null && skipsConsent)
        {
            consent = await consents.GrantAsync(subject, application, requested, keep: true);
        }

        if (consent is null)
        {
            // A program cannot answer the consent screen, and has no session to come back to it with.
            if (byTicket?.AccountKind == AccountKinds.Automation)
            {
                return Refuse(Errors.ConsentRequired, "An account a program operates cannot be asked; the application must not ask for consent.");
            }

            if (request.HasPromptValue(PromptValues.None))
            {
                return Refuse(Errors.ConsentRequired, "The user has not allowed this application.");
            }

            var ask = flows.Open(
                FlowKind.Consent,
                request.ClientId!,
                await applications.GetDisplayNameAsync(application) ?? request.ClientId!,
                requested,
                ResumeUrl(context, PromptValues.Consent),
                HintsOf(request),
                subject,
                rejectTo: ErrorTo(request, Errors.AccessDenied, "The user denied the request."));
            return Results.Redirect($"{ConsentScreen}?flow={Uri.EscapeDataString(ask.Id)}");
        }

        var identity = Identities.Of(user, consent.Scopes, authenticatedAt!.Value, named.Length > 0 ? named.Distinct(StringComparer.Ordinal) : null, method);
        identity.SetAuthorizationId(browser is null
            ? consent.AuthorizationId
            : await grants.GrantAsync(browser, subject, application, consent.Scopes, authenticatedAt.Value, context.Request.Headers.UserAgent.ToString()));
        return Results.SignIn(new ClaimsPrincipal(identity), authenticationScheme: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    /// <summary>The request the person was sent here with, minus the demand (sign in again, be asked again) that they are about to meet.</summary>
    private static string ResumeUrl(HttpContext context, string answered)
    {
        IEnumerable<KeyValuePair<string, StringValues>> parameters = context.Request.HasFormContentType
            ? context.Request.Form
            : context.Request.Query;

        var kept = new List<KeyValuePair<string, StringValues>>();
        foreach (var (name, value) in parameters)
        {
            if (name == Consents.AnsweredParameter || name == TicketSignIns.Parameter)
            {
                continue;
            }

            if (name == Parameters.Prompt)
            {
                var rest = string.Join(' ', value.ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries).Where(p => p != answered));
                if (rest.Length > 0)
                {
                    kept.Add(new(name, rest));
                }

                continue;
            }

            kept.Add(new(name, value));
        }

        // An absolute address, as the contract's redirect_to is: the screens may be served from another
        // origin than this one, where an address with no origin would lead somewhere else.
        return $"{context.Request.Scheme}://{context.Request.Host}{context.Request.PathBase}{context.Request.Path}{QueryString.Create(kept)}";
    }

    /// <summary>Where the application is told the person said no.</summary>
    /// <summary>Where the browser goes when the flow ends without a code: back to the application, with the error.</summary>
    private static string ErrorTo(OpenIddictRequest request, string error, string description)
    {
        var parameters = new Dictionary<string, string?>
        {
            [Parameters.Error] = error,
            [Parameters.ErrorDescription] = description,
            [Parameters.State] = request.State,
        };
        return QueryHelpers.AddQueryString(request.RedirectUri!, parameters.Where(p => !string.IsNullOrEmpty(p.Value)));
    }

    private static FlowHints HintsOf(OpenIddictRequest request)
    {
        // The screen offers the password form only for now; a way of signing in it cannot offer is not a hint.
        var connection = request.GetParameter("connection")?.ToString();
        return new FlowHints(
            connection == LoginFlowEndpoints.PasswordMethod ? connection : null,
            string.IsNullOrWhiteSpace(request.LoginHint) ? null : request.LoginHint,
            (request.UiLocales ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries));
    }

    private static IResult Refuse(string error, string description) =>
        Results.Forbid(
            new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description,
            }),
            [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
}
