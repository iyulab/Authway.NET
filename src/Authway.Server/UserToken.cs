using System.Security.Claims;
using Authway.Data;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using OpenIddict.Validation.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Authway.Server;

/// <summary>
/// The person a call is made for, from the access token it carries: what the contract calls a user token.
/// The subject of a token an application holds for itself is the application, not a person, and an account
/// that is suspended is nobody a call is answered for.
/// </summary>
internal static class UserToken
{
    /// <summary>The person the token is of, with the token's principal; <c>null</c> person when the call is not one a person made, already answered with a 401.</summary>
    public static async Task<(ApplicationUser? User, ClaimsPrincipal? Principal)> AuthenticateAsync(HttpContext context, UserManager<ApplicationUser> users)
    {
        var result = await context.AuthenticateAsync(OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme);
        var subject = result.Succeeded ? result.Principal?.GetClaim(Claims.Subject) : null;
        var user = subject is not null && Guid.TryParse(subject, out _) ? await users.FindByIdAsync(subject) : null;
        if (user is null || await context.RequestServices.GetRequiredService<AccountStanding>().StoppedAsync(user) is not null)
        {
            context.Response.Headers.WWWAuthenticate = "Bearer";
            return (null, null);
        }

        return (user, result.Principal);
    }

    /// <summary>
    /// The person the token is of, when it was issued to the account screen — the one application that changes how an
    /// account signs in. A token of any other application, the person's included, is refused: an application a person
    /// signed in to does not add a way into their account.
    /// </summary>
    public static async Task<(ApplicationUser? User, ClaimsPrincipal? Principal, IResult? Refusal)> AuthenticateAccountScreenAsync(
        HttpContext context, UserManager<ApplicationUser> users, IOpenIddictApplicationManager applications)
    {
        var (user, principal) = await AuthenticateAsync(context, users);
        if (user is null)
        {
            return (null, null, Unauthorized());
        }

        if (!await applications.IsAccountScreenTokenAsync(principal!))
        {
            return (null, null, Problems.Refuse(StatusCodes.Status403Forbidden, "account_application_required",
                "This is done on the account screen, with a token issued to it."));
        }

        return (user, principal, null);
    }

    /// <summary>Whether the token was issued to the account screen.</summary>
    public static async Task<bool> IsAccountScreenTokenAsync(this IOpenIddictApplicationManager applications, ClaimsPrincipal principal) =>
        ClientOf(principal) is { } clientId && await applications.FindByClientIdAsync(clientId) is { } application
        && await applications.IsAccountScreenAsync(application);

    /// <summary>The application the token was issued to.</summary>
    public static string? ClientOf(ClaimsPrincipal principal) => principal.GetClaim(Claims.ClientId) ?? principal.GetPresenters().FirstOrDefault();

    public static IResult Unauthorized() =>
        Problems.Refuse(StatusCodes.Status401Unauthorized, "unauthorized", "A person's access token is required.");
}
