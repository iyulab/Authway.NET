using System.Text.Json;
using OpenIddict.Abstractions;

namespace Authway.Server;

/// <summary>What the server asks of an application it has registered.</summary>
internal static class Clients
{
    /// <summary>The account screen's client: Authway's own, registered on the first account entry.</summary>
    public const string AccountClientId = "authway-account";

    /// <summary>The property that marks an application Authway registered itself, and which one it is.</summary>
    public const string SystemKindProperty = "system_kind";

    public const string AccountSystemKind = "account";

    /// <summary>Whether the application is one Authway registered itself.</summary>
    public static async Task<bool> IsSystemAsync(this IOpenIddictApplicationManager applications, object application) =>
        (await applications.GetPropertiesAsync(application)).ContainsKey(SystemKindProperty);

    /// <summary>Whether the application is the account screen's.</summary>
    public static async Task<bool> IsAccountScreenAsync(this IOpenIddictApplicationManager applications, object application) =>
        (await applications.GetPropertiesAsync(application)).TryGetValue(SystemKindProperty, out var kind)
        && kind.ValueKind == JsonValueKind.String && kind.GetString() == AccountSystemKind;

    /// <summary>
    /// Whether the application is on. An administrator turns one off (<c>active: false</c>): it signs no one in and
    /// issues nothing until it is turned on again. One that was never turned off has no setting and is on.
    /// </summary>
    public static async Task<bool> IsOnAsync(this IOpenIddictApplicationManager applications, object application)
    {
        var properties = await applications.GetPropertiesAsync(application);
        return !(properties.TryGetValue("active", out var active) && active.ValueKind == JsonValueKind.False);
    }
}
