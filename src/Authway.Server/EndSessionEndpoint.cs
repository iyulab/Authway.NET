using Authway.Server.Flows;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Authway.Server;

/// <summary>
/// The end-session endpoint (OpenID Connect RP-Initiated Logout). An application
/// sends the browser here; the person is asked on the sign-out screen, which
/// finishes the flow through the login flow API, and the browser then goes on to
/// where the application asked.
/// </summary>
internal static class EndSessionEndpoint
{
    /// <summary>The route of the sign-out screen; it is handed the flow id.</summary>
    public const string LogoutScreen = "/logout";

    /// <summary>Where the browser goes when the application did not say: the page that tells it signed out.</summary>
    private const string SignedOut = "/signed-out";

    private static readonly FlowHints NoHints = new(null, null, []);

    public static async Task<IResult> HandleAsync(HttpContext context, IOpenIddictApplicationManager applications, IFlowStore flows, IOptionsMonitor<OpenIddictServerOptions> server)
    {
        var request = context.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");

        // OpenIddict has checked the ID token hint and that the address to return to is one the application registered.
        var hint = (await context.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal;
        if (hint?.GetClaim(Claims.Subject) is null && !string.IsNullOrEmpty(request.IdTokenHint) && !await SignedHereAsync(request.IdTokenHint, server.CurrentValue))
        {
            return Results.Redirect(ErrorPage.Address(context, Errors.InvalidRequest, "The id_token_hint is not an ID token of this server."));
        }

        var clientId = hint?.GetClaim(Claims.AuthorizedParty) ?? hint?.GetAudiences().FirstOrDefault() ?? string.Empty;
        var application = clientId.Length == 0 ? null : await applications.FindByClientIdAsync(clientId);
        var clientName = application is null ? string.Empty : await applications.GetDisplayNameAsync(application) ?? clientId;

        var flow = flows.Open(FlowKind.Logout, clientId, clientName, [], Destination(request), NoHints, subject: hint?.GetClaim(Claims.Subject));
        return Results.Redirect($"{LogoutScreen}?flow={Uri.EscapeDataString(flow.Id)}");
    }

    /// <summary>
    /// Whether this server signed the token. OpenIddict passes over a hint it does not accept, which is right for one
    /// that was withdrawn with the session it is of — the person is asked — and not for one that is somebody
    /// else's: a request with an error in it must not end at the application (RP-Initiated Logout 1.0 §4).
    /// </summary>
    private static async Task<bool> SignedHereAsync(string token, OpenIddictServerOptions options) =>
        (await options.JsonWebTokenHandler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            IssuerSigningKeys = options.SigningCredentials.Select(credentials => credentials.Key),
            ValidateAudience = false,
            ValidateIssuer = false,
            ValidateLifetime = false,
        })).IsValid;

    /// <summary>
    /// Where the browser goes afterwards. A request that names neither the person's ID token nor the application is
    /// nobody's: that some application registered the address it asks for does not make it that application's, and
    /// the browser is not sent there (RP-Initiated Logout 1.0 §3).
    /// </summary>
    private static string Destination(OpenIddictRequest request) =>
        string.IsNullOrEmpty(request.PostLogoutRedirectUri) || (string.IsNullOrEmpty(request.IdTokenHint) && string.IsNullOrEmpty(request.ClientId))
            ? SignedOut
            : string.IsNullOrEmpty(request.State)
                ? request.PostLogoutRedirectUri
                : QueryHelpers.AddQueryString(request.PostLogoutRedirectUri, Parameters.State, request.State);
}
