namespace Authway.Server;

/// <summary>
/// The resource servers a request names with <c>resource</c> (RFC 8707, Resource Indicators for OAuth 2.0). An
/// application names only resource servers it is registered for (its <c>audience</c>), each as an absolute URI
/// without a fragment, compared as an exact string — the way a resource server compares its own identifier with a
/// token's <c>aud</c>. Anything else is refused with <c>invalid_target</c>, never passed over.
/// </summary>
internal static class ResourceIndicators
{
    /// <summary>The answer to a token request whose resource indicators are not the resource servers its grant holds.</summary>
    public const string NotTheGrants = "The grant is for other resource servers than those named. A token for fewer is asked for at the authorization request.";

    /// <summary>Why an application registered for <paramref name="registered"/> may not name <paramref name="values"/>; <c>null</c> when it may.</summary>
    public static string? Refusal(IEnumerable<string> values, IReadOnlyCollection<string> registered)
    {
        foreach (var value in values)
        {
            if (!IsIndicator(value))
            {
                return "A resource indicator is an absolute URI without a fragment.";
            }

            if (!registered.Contains(value, StringComparer.Ordinal))
            {
                return "The application is not registered for the resource server named.";
            }
        }

        return null;
    }

    /// <summary>Whether <paramref name="a"/> and <paramref name="b"/> name the same resource servers, order and repeats aside.</summary>
    public static bool Same(IEnumerable<string> a, IEnumerable<string> b) =>
        a.ToHashSet(StringComparer.Ordinal).SetEquals(b);

    /// <summary>An absolute URI (a URN is one) without a fragment; a local path, which .NET reads as a file URI, is not.</summary>
    private static bool IsIndicator(string value) =>
        !value.Contains('#', StringComparison.Ordinal)
        && Uri.TryCreate(value, UriKind.Absolute, out var uri)
        && (!uri.IsFile || value.StartsWith("file:", StringComparison.OrdinalIgnoreCase));
}
