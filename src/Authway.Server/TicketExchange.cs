using System.Security.Claims;
using Authway.Data;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Authway.Server;

/// <summary>
/// An access token for a sign-in ticket, with no browser: a program presents the ticket of an account it operates
/// as the subject of a token exchange (RFC 8693), at the application the ticket was issued for. Only such accounts:
/// a person's ticket opens a login screen and nothing else.
/// </summary>
internal sealed class TicketExchange(
    IOpenIddictApplicationManager applications,
    UserManager<ApplicationUser> users,
    SignInTickets tickets,
    InstallationSettings settings,
    Groups groups,
    AuditTrail audit)
{
    /// <summary>The type of the subject token: the only one this server exchanges.</summary>
    public const string SubjectTokenType = "urn:authway:params:oauth:token-type:sign-in-ticket";

    /// <summary>How long the access token is good for. There is no refresh token: the program asks for another ticket.</summary>
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    public static void Add(OpenIddictServerBuilder options)
    {
        options.AllowTokenExchangeFlow();
        options.Configure(server =>
        {
            server.SubjectTokenTypes.Clear();
            server.SubjectTokenTypes.Add(SubjectTokenType);
            // No actor: the program is the account's own.
            server.ActorTokenTypes.Clear();
        });

        // The subject is a ticket and not a token this server signed: it is checked where the token is issued.
        options.AddEventHandler<ProcessAuthenticationContext>(builder => builder.UseInlineHandler(context =>
        {
            if (context.EndpointType == OpenIddictServerEndpointType.Token && context.Request?.IsTokenExchangeGrantType() == true)
            {
                context.ValidateSubjectToken = false;
                context.RejectSubjectToken = false;
            }

            return default;
        }).SetOrder(OpenIddictServerHandlers.EvaluateValidatedTokens.Descriptor.Order + 1));

        // An application accounts sign in to takes their tickets, with nothing more to register. Every other grant is one
        // the application is registered for, as OpenIddict has it.
        options.IgnoreGrantTypePermissions();
        options.AddEventHandler<ValidateTokenRequestContext>(builder => builder.UseInlineHandler(async context =>
        {
            if (string.IsNullOrEmpty(context.ClientId) || context.Transaction.GetHttpRequest() is not { } http)
            {
                return;
            }

            var applications = http.HttpContext.RequestServices.GetRequiredService<IOpenIddictApplicationManager>();
            if (await applications.FindByClientIdAsync(context.ClientId) is not { } application)
            {
                return;
            }

            var exchanges = context.Request.IsTokenExchangeGrantType();
            var grant = exchanges ? GrantTypes.AuthorizationCode : context.Request.GrantType;
            if (!await applications.HasPermissionAsync(application, Permissions.Prefixes.GrantType + grant)
                || (exchanges && await applications.IsSystemAsync(application)))
            {
                context.Reject(Errors.UnauthorizedClient, "This application is not registered for this grant.");
                return;
            }

            if (exchanges && await ScopeNotHeldAsync(applications, application, context.Request.GetScopes()) is { } scope)
            {
                context.Reject(Errors.InvalidScope, $"This application is not registered for the scope {scope}.");
            }
        }).SetOrder(OpenIddictServerHandlers.Exchange.ValidateGrantTypePermissions.Descriptor.Order));
    }

    private static async Task<string?> ScopeNotHeldAsync(IOpenIddictApplicationManager applications, object application, IEnumerable<string> asked)
    {
        foreach (var scope in asked)
        {
            if (scope is not Scopes.OpenId && !await applications.HasPermissionAsync(application, Permissions.Prefixes.Scope + scope))
            {
                return scope;
            }
        }

        return null;
    }

    /// <summary>Answers a request OpenIddict has authenticated the client of.</summary>
    public async Task<IResult> HandleAsync(HttpContext context, OpenIddictRequest request)
    {
        var application = await applications.FindByClientIdAsync(request.ClientId!)
            ?? throw new InvalidOperationException("The application details cannot be found.");
        if (!await applications.IsOnAsync(application))
        {
            return Refused(Errors.UnauthorizedClient, "This application is turned off.");
        }

        var registered = await TokenEndpoint.AudienceOfAsync(applications, application);
        var (targets, refusal) = TokenEndpoint.Targets(request, registered);
        if (refusal is not null)
        {
            return refusal;
        }

        var id = await tickets.RedeemAsync(request.SubjectToken ?? string.Empty, request.ClientId!);
        var user = id is { } found ? await users.FindByIdAsync(found.ToString()) : null;
        var why = user is null ? "not a ticket of this application"
            : user.AccountKind != AccountKinds.Automation ? "not an account a program operates"
            : user.Suspended ? "suspended"
            : !await settings.AutomationAccountsAsync() ? "accounts a program operates are not allowed"
            : null;
        if (why is not null)
        {
            await audit.RefusedSignInAsync(context, user?.Id, user?.Email, why);
            return Refused(Errors.InvalidGrant, "The ticket is not valid here.");
        }

        var asked = request.GetScopes();
        string[] scopes = [.. (asked.Length > 0 ? asked : [.. await TokenEndpoint.ScopesOfAsync(applications, application)]).Where(scope => scope != Scopes.OfflineAccess)];
        var identity = Identities.Of(user!, scopes, DateTimeOffset.UtcNow, targets, Identities.ByTicket, await groups.ToldAsync(user!.Id, scopes));
        identity.SetAccessTokenLifetime(Lifetime);
        // An access token and nothing else, whatever the scopes would have a sign-in answer.
        foreach (var claim in identity.Claims)
        {
            claim.SetDestinations(claim.GetDestinations().Contains(Destinations.AccessToken) ? [Destinations.AccessToken] : []);
        }

        await audit.RecordAsync(context, AuditActions.UserTicketExchanged, "user", user.Id.ToString(), actorId: user.Id, actorEmail: user.Email);
        return Results.SignIn(new ClaimsPrincipal(identity), authenticationScheme: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private static IResult Refused(string error, string description) =>
        Results.Forbid(
            new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description,
            }),
            [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
}
