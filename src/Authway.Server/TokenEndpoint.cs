using System.Security.Claims;
using Authway.Data;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Authway.Server;

/// <summary>
/// The token endpoint. OpenIddict has already authenticated the client and
/// validated the request when this runs; what is left is deciding who the token
/// is for and what it says.
/// </summary>
internal static class TokenEndpoint
{
    public static async Task<IResult> HandleAsync(
        HttpContext context,
        IOpenIddictApplicationManager applications,
        UserManager<ApplicationUser> users,
        Groups groups,
        Applications roles,
        AccountStanding standing,
        TicketExchange exchange)
    {
        var request = context.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");

        if (request.IsClientCredentialsGrantType())
        {
            return await ForTheClientAsync(request, applications);
        }

        if (request.IsTokenExchangeGrantType())
        {
            return await exchange.HandleAsync(context, request);
        }

        if (request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType())
        {
            return await ForThePersonAsync(context, request, users, applications, groups, roles, standing);
        }

        throw new InvalidOperationException($"The grant type {request.GrantType} is not handled.");
    }

    /// <summary>
    /// A code, or a refresh token, is exchanged for tokens for the person it was issued to,
    /// as long as they are still someone who may sign in: an account that has been suspended
    /// or removed since gets nothing.
    /// </summary>
    private static async Task<IResult> ForThePersonAsync(HttpContext context, OpenIddictRequest request, UserManager<ApplicationUser> users, IOpenIddictApplicationManager applications, Groups groups, Applications roles, AccountStanding standing)
    {
        var principal = (await context.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal
            ?? throw new InvalidOperationException("The code or the refresh token cannot be read.");

        var user = await users.FindByIdAsync(principal.GetClaim(Claims.Subject) ?? string.Empty);
        if (user is null || await standing.StoppedAsync(user) is not null)
        {
            return Results.Forbid(
                new AuthenticationProperties(new Dictionary<string, string?>
                {
                    [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidGrant,
                    [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "The account is no longer allowed to sign in.",
                }),
                [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
        }

        // What the tokens say is read again, so that a change to the account (its name, its
        // address) reaches the tokens a refresh token issues; the scopes stay what was granted,
        // and the time of the sign-in stays the time the person signed in.
        var signedInAt = long.TryParse(principal.GetClaim(Claims.AuthenticationTime), out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : DateTimeOffset.UtcNow;
        var application = await applications.FindByClientIdAsync(request.ClientId!);
        if (application is not null && !await applications.IsOnAsync(application))
        {
            return Results.Forbid(
                new AuthenticationProperties(new Dictionary<string, string?>
                {
                    [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.UnauthorizedClient,
                    [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "This application is turned off.",
                }),
                [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
        }

        // The resource servers of the grant: those the authorization request named, or, when it named none, those the
        // application is registered for — and of those, the ones it still is. The authorization server cannot narrow a
        // grant here: a request that names other resource servers than the grant's is refused, not answered with a
        // token for others.
        List<string>? grant = null;
        if (application is not null)
        {
            var registered = await AudienceOfAsync(applications, application);
            var held = principal.GetResources();
            grant = held.Length > 0 ? [.. held.Where(r => registered.Contains(r, StringComparer.Ordinal))] : registered;
            var named = request.GetResources();
            if (named.Length > 0
                && (ResourceIndicators.Refusal(named, registered) ?? (ResourceIndicators.Same(named, grant) ? null : ResourceIndicators.NotTheGrants)) is { } refusal)
            {
                return InvalidTarget(refusal);
            }
        }

        var scopes = principal.GetScopes();
        var identity = Identities.Of(user, scopes, signedInAt, grant, MethodOf(principal),
            await groups.ToldAsync(user.Id, scopes), await roles.ToldAsync(user.Id, request.ClientId, scopes, grant ?? []));
        if (principal.GetAuthorizationId() is { } authorization)
        {
            identity.SetAuthorizationId(authorization);
        }

        return Results.SignIn(new ClaimsPrincipal(identity), authenticationScheme: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    /// <summary>
    /// How the person signed in, as the code or the refresh token says: it stays what it was. A code or a refresh
    /// token comes back with each method as a claim of its own; a value that is still the whole list is read too.
    /// </summary>
    private static string MethodOf(ClaimsPrincipal principal)
    {
        var methods = principal.GetClaims(Claims.AuthenticationMethodReference).SelectMany(Methods).ToArray();
        return methods.Length > 0 ? string.Join(' ', methods) : Identities.ByPassword;

        static IEnumerable<string> Methods(string value)
        {
            if (value.StartsWith('['))
            {
                try
                {
                    return System.Text.Json.JsonSerializer.Deserialize<string[]>(value) ?? [];
                }
                catch (System.Text.Json.JsonException)
                {
                }
            }

            return [value];
        }
    }

    /// <summary>A refusal of the resource servers a token request names (RFC 8707 <c>invalid_target</c>).</summary>
    private static IResult InvalidTarget(string description) =>
        Results.Forbid(
            new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidTarget,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description,
            }),
            [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);

    /// <summary>The resource servers an application is registered for (its <c>audience</c>); none for an application registered for none.</summary>
    internal static async Task<List<string>> AudienceOfAsync(IOpenIddictApplicationManager applications, object application)
    {
        var properties = await applications.GetPropertiesAsync(application);
        return properties.TryGetValue("audience", out var audience) && audience.ValueKind == System.Text.Json.JsonValueKind.Array
            ? [.. audience.EnumerateArray().Select(e => e.GetString()!)]
            : [];
    }

    /// <summary>The scopes an application is registered for.</summary>
    internal static async Task<List<string>> ScopesOfAsync(IOpenIddictApplicationManager applications, object application)
    {
        var properties = await applications.GetPropertiesAsync(application);
        return properties.TryGetValue("scopes", out var scopes) && scopes.ValueKind == System.Text.Json.JsonValueKind.Array
            ? [.. scopes.EnumerateArray().Select(e => e.GetString()!)]
            : [];
    }

    /// <summary>
    /// The resource servers a token is for: those the request names, with <c>audience</c> or <c>resource</c>, or all the
    /// application is registered for when it names none — or the refusal of one it is not registered for.
    /// </summary>
    internal static (List<string> Targets, IResult? Refusal) Targets(OpenIddictRequest request, List<string> registered)
    {
        var named = request.GetParameter("audience")?.ToString();
        if (!string.IsNullOrEmpty(named) && !registered.Contains(named, StringComparer.Ordinal))
        {
            return ([], Results.Forbid(
                new AuthenticationProperties(new Dictionary<string, string?>
                {
                    [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidRequest,
                    [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "The application is not registered for that resource server.",
                }),
                [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]));
        }

        var resources = request.GetResources();
        if (ResourceIndicators.Refusal(resources, registered) is { } refusal)
        {
            return ([], InvalidTarget(refusal));
        }

        List<string> targets = [.. resources.Distinct(StringComparer.Ordinal)];
        if (!string.IsNullOrEmpty(named) && !targets.Contains(named, StringComparer.Ordinal))
        {
            targets.Add(named);
        }

        return (targets.Count > 0 ? targets : registered, null);
    }

    /// <summary>A token for an application acting as itself: its subject is its client id.</summary>
    private static async Task<IResult> ForTheClientAsync(OpenIddictRequest request, IOpenIddictApplicationManager applications)
    {
        var application = await applications.FindByClientIdAsync(request.ClientId!)
            ?? throw new InvalidOperationException("The application details cannot be found.");
        if (!await applications.IsOnAsync(application))
        {
            return Results.Forbid(
                new AuthenticationProperties(new Dictionary<string, string?>
                {
                    [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.UnauthorizedClient,
                    [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "This application is turned off.",
                }),
                [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
        }

        // The token is for the resource servers the application is registered for, or the one among them it names.
        var registered = await AudienceOfAsync(applications, application);
        var (targets, refusal) = Targets(request, registered);
        if (refusal is not null)
        {
            return refusal;
        }

        var identity = new ClaimsIdentity(
            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
            Claims.Name,
            Claims.Role);
        identity.SetClaim(Claims.Subject, await applications.GetClientIdAsync(application));
        identity.SetClaim(Claims.Name, await applications.GetDisplayNameAsync(application));
        identity.SetClaim(Identities.TenantId, AdminEndpoints.DefaultTenantId.ToString());

        // The scopes granted: the ones asked for, or, when the request names none, those the application is registered for.
        var requested = request.GetScopes();
        identity.SetScopes(requested.Length > 0 ? requested : await ScopesOfAsync(applications, application));
        identity.SetResources(targets);
        identity.SetDestinations(static _ => [Destinations.AccessToken]);

        return Results.SignIn(new ClaimsPrincipal(identity), authenticationScheme: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }
}
