using System.Collections.Immutable;
using System.Net;
using System.Text.Json;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Authway.Server;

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
    TimeProvider time)
{
    private const string BrowserProperty = "authway_browser";

    /// <summary>Records a grant made in the browser, and answers the authorization its tokens are to be tied to.</summary>
    public async Task<string> GrantAsync(string browser, string subject, object application, IReadOnlyList<string> scopes)
    {
        var client = await applications.GetIdAsync(application);
        // One old enough to be removed when its last token has ended is left to end: it could go while this one is made.
        var since = time.GetUtcNow() - GrantCare.Kept + TimeSpan.FromDays(1);
        foreach (var made in await MadeInAsync(browser, subject, client))
        {
            if (await authorizations.GetCreationDateAsync(made) > since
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
        var created = await authorizations.CreateAsync(descriptor);
        return await authorizations.GetIdAsync(created) ?? throw new InvalidOperationException("The authorization has no id.");
    }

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
