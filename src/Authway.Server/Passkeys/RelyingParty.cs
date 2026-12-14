using System.Net;
using Authway.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace Authway.Server.Passkeys;

/// <summary>
/// Who passkeys are registered with: the screens' host (or a domain above it, <c>Authway:Passkeys:RpId</c>), and
/// the screens' origin as the one page that may ask for them. The screens' address is configured
/// (<c>Authway:Ui:BaseUrl</c>); in development, without it, the screens are on the address the request came to,
/// as everywhere else in this server. A passkey is bound to a domain name, so screens at an IP address offer none.
/// </summary>
internal sealed class RelyingParty(IConfiguration configuration, IHostEnvironment environment)
{
    /// <summary>The relying party of a request, or null when passkeys are not set up here.</summary>
    public (string Id, string Origin)? Of(HttpContext context)
    {
        string? origin = configuration["Authway:Ui:BaseUrl"] is { Length: > 0 } configured ? configured
            : environment.IsDevelopment() ? BootstrapConfig.Origin(context)
            : null;
        if (origin is null || !Uri.TryCreate(origin, UriKind.Absolute, out var ui)
            || (ui.Scheme != Uri.UriSchemeHttps && ui.Scheme != Uri.UriSchemeHttp) || ui.Host.Length == 0)
        {
            return null;
        }

        var host = ui.IdnHost.ToLowerInvariant();
        if (IPAddress.TryParse(host.Trim('[', ']'), out _))
        {
            return null;
        }

        var id = configuration["Authway:Passkeys:RpId"]?.Trim().ToLowerInvariant() is { Length: > 0 } named ? named : host;
        if (host != id && !host.EndsWith("." + id, StringComparison.Ordinal))
        {
            return null;
        }

        return (id, ui.GetLeftPart(UriPartial.Authority));
    }

    /// <summary>
    /// Identity's passkey checks for this relying party, set to the contract's rules: a passkey proves who the
    /// person is, not only that they hold a device, and is found by the device with no one naming themselves
    /// first. What the device is, is not asked. Only the screens' own page may answer.
    /// </summary>
    public static IPasskeyHandler<ApplicationUser> Checks(UserManager<ApplicationUser> users, (string Id, string Origin) party) =>
        new PasskeyHandler<ApplicationUser>(users, Options.Create(new IdentityPasskeyOptions
        {
            ServerDomain = party.Id,
            ResidentKeyRequirement = "required",
            UserVerificationRequirement = "required",
            AttestationConveyancePreference = "none",
            AuthenticatorTimeout = PasskeyCeremonies.Lifetime,
            ValidateOrigin = check => ValueTask.FromResult(
                !check.CrossOrigin && string.Equals(check.Origin, party.Origin, StringComparison.OrdinalIgnoreCase)),
        }));
}
