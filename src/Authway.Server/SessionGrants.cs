using System.Collections.Immutable;
using System.Net;
using System.Text.Json;
using Authway.Data;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Authway.Server;

/// <summary>A grant of which something still works, and the browser it was made in.</summary>
internal sealed record WorkingGrant(string Id, string Browser, Device Device, DateTimeOffset? SignedInAt);

/// <summary>
/// What was given in which browser. The tokens of a person's grants are tied to an authorization that says the browser
/// they were made in, one for each application, never to the answer the person let be remembered: that one is shared by
/// all their devices. Signing out ends what was given in one browser, in the session that ends and in those before it;
/// the person's others go on.
/// </summary>
internal sealed class SessionGrants(
    IOpenIddictAuthorizationManager authorizations,
    IOpenIddictTokenManager tokens,
    IOpenIddictApplicationManager applications,
    AuthwayDbContext db,
    TimeProvider time)
{
    private const string BrowserProperty = "authway_browser";

    private const string DeviceProperty = "authway_device";

    private const string SignedInProperty = "authway_signed_in_at";

    /// <summary>
    /// Records a grant made in the browser, in the session of the sign-in, and answers the authorization its tokens are to
    /// be tied to.
    /// </summary>
    public async Task<string> GrantAsync(string browser, string subject, object application, IReadOnlyList<string> scopes, DateTimeOffset signedInAt, string userAgent)
    {
        var at = signedInAt.ToUnixTimeMilliseconds();
        var client = await applications.GetIdAsync(application);
        // One old enough to be removed when its last token has ended is left to end: it could go while this one is made.
        var since = time.GetUtcNow() - GrantCare.Kept + TimeSpan.FromDays(1);
        foreach (var made in await MadeInAsync(browser, subject, client))
        {
            if (await authorizations.GetCreationDateAsync(made) > since
                && SignedInAt(await authorizations.GetPropertiesAsync(made))?.ToUnixTimeMilliseconds() == at
                && (await authorizations.GetScopesAsync(made)).ToHashSet(StringComparer.Ordinal).SetEquals(scopes))
            {
                return (await authorizations.GetIdAsync(made))!;
            }
        }

        var descriptor = new OpenIddictAuthorizationDescriptor
        {
            ApplicationId = client,
            Subject = subject,
            Status = Statuses.Valid,
            Type = AuthorizationTypes.AdHoc,
            CreationDate = time.GetUtcNow(),
        };
        descriptor.Scopes.UnionWith(scopes);
        descriptor.Properties[BrowserProperty] = JsonSerializer.SerializeToElement(browser);
        descriptor.Properties[DeviceProperty] = JsonSerializer.SerializeToElement(Device.Of(userAgent));
        descriptor.Properties[SignedInProperty] = JsonSerializer.SerializeToElement(at);
        var created = await authorizations.CreateAsync(descriptor);
        return await authorizations.GetIdAsync(created) ?? throw new InvalidOperationException("The authorization has no id.");
    }

    /// <summary>The person's grants that have an access or a refresh token that still works.</summary>
    public async Task<List<WorkingGrant>> WorkingAsync(string subject)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var found = await db.Set<OpenIddictEntityFrameworkCoreAuthorization<Guid>>().AsNoTracking()
            .Where(a => a.Subject == subject && a.Status == Statuses.Valid && a.Type == AuthorizationTypes.AdHoc && a.Tokens.Any(t =>
                t.Status == Statuses.Valid && t.ExpirationDate > now
                && (t.Type == TokenTypeIdentifiers.AccessToken || t.Type == TokenTypeIdentifiers.RefreshToken)))
            .ToListAsync();
        var working = new List<WorkingGrant>();
        foreach (var authorization in found)
        {
            var properties = await authorizations.GetPropertiesAsync(authorization);
            if (!properties.TryGetValue(BrowserProperty, out var made) || made.GetString() is not { } browser)
            {
                continue;
            }

            var device = properties.TryGetValue(DeviceProperty, out var said) ? said.Deserialize<Device>()! : new Device(string.Empty, string.Empty);
            working.Add(new((await authorizations.GetIdAsync(authorization))!, browser, device, SignedInAt(properties)));
        }

        return working;
    }

    private static DateTimeOffset? SignedInAt(ImmutableDictionary<string, JsonElement> properties) =>
        properties.TryGetValue(SignedInProperty, out var at) ? DateTimeOffset.FromUnixTimeMilliseconds(at.GetInt64()) : null;

    /// <summary>
    /// Ends what the person was given in the browser, but for the applications installed on the device: they only borrowed the
    /// browser to sign in. The one that asks for the sign-out (<paramref name="asking"/>) ends all the same.
    /// </summary>
    public async Task EndAsync(string browser, string subject, string? asking)
    {
        foreach (var authorization in await MadeInAsync(browser, subject, null))
        {
            var application = await authorizations.GetApplicationIdAsync(authorization) is { } id ? await applications.FindByIdAsync(id) : null;
            if (application is not null && await applications.GetClientIdAsync(application) != asking && await OnDeviceAsync(application))
            {
                continue;
            }

            await tokens.RevokeByAuthorizationIdAsync((await authorizations.GetIdAsync(authorization))!);
            await authorizations.TryRevokeAsync(authorization);
        }
    }

    /// <summary>The valid authorizations of the browser, of one application or of all.</summary>
    private async Task<List<object>> MadeInAsync(string browser, string subject, string? client)
    {
        // Read to the end before anything is done with them: one connection does not do both at once.
        var found = new List<object>();
        await foreach (var authorization in authorizations.FindAsync(subject, client, Statuses.Valid, AuthorizationTypes.AdHoc, ImmutableArray<string>.Empty))
        {
            if ((await authorizations.GetPropertiesAsync(authorization)).TryGetValue(BrowserProperty, out var made)
                && made.ValueKind == JsonValueKind.String && made.GetString() == browser)
            {
                found.Add(authorization);
            }
        }

        return found;
    }

    /// <summary>
    /// Whether the application is installed on a person's device — a command-line tool, a desktop or mobile app: a
    /// public client whose every redirect address stays on the device.
    /// </summary>
    private async Task<bool> OnDeviceAsync(object application)
    {
        var addresses = await applications.GetRedirectUrisAsync(application);
        return await applications.HasClientTypeAsync(application, ClientTypes.Public) && addresses.Length > 0 && addresses.All(StaysOnDevice);
    }

    /// <summary>A scheme of the application's own, or http to this very machine.</summary>
    internal static bool StaysOnDevice(string address)
    {
        if (!Uri.TryCreate(address, UriKind.Absolute, out var uri) || uri.Scheme == Uri.UriSchemeHttps)
        {
            return false;
        }

        return uri.Scheme != Uri.UriSchemeHttp
            || uri.IdnHost.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || (IPAddress.TryParse(uri.IdnHost, out var ip) && IPAddress.IsLoopback(ip));
    }
}
