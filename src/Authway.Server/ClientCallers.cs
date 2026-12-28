using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;

namespace Authway.Server;

/// <summary>
/// Authenticates a caller as a confidential client that is on, by its id and secret (HTTP Basic). Checking a secret is
/// slow on purpose, and such a caller asks about every request it serves, so a pair that was just found right is
/// remembered briefly, for as long as the client's secret is the one it was checked against. The client itself is read
/// each time.
/// </summary>
internal sealed class ClientCallers(IConfiguration configuration, TimeProvider time) : IDisposable
{
    private const int MostRemembered = 1024;

    private static readonly TimeSpan Remembered = TimeSpan.FromMinutes(1);

    private readonly ConcurrentDictionary<string, DateTimeOffset> known = new();

    /// <summary>Wrong credentials count against the caller's address; right ones do not, however many.</summary>
    private readonly PartitionedRateLimiter<HttpContext> wrong =
        PartitionedRateLimiter.Create<HttpContext, string>(context => SignInLimit.PerMinute(context, configuration));

    /// <summary>The <c>client_id</c> of the caller, or why it is not answered.</summary>
    /// <param name="realm">What the caller is asked to authenticate for.</param>
    public async Task<(string ClientId, IResult? Refusal)> AuthenticateAsync(HttpContext context, string realm)
    {
        if (Credentials(context.Request.Headers.Authorization.ToString()) is not var (id, secret))
        {
            return (string.Empty, Unauthorized(context, realm));
        }

        using (var left = wrong.AttemptAcquire(context, 0))
        {
            if (!left.IsAcquired)
            {
                return (string.Empty, SignInLimit.Refusal(context, left));
            }
        }

        if (await IsRightAsync(context.RequestServices.GetRequiredService<IOpenIddictApplicationManager>(), id, secret))
        {
            return (id, null);
        }

        wrong.AttemptAcquire(context).Dispose();
        return (string.Empty, Unauthorized(context, realm));
    }

    public void Dispose() => wrong.Dispose();

    private async Task<bool> IsRightAsync(IOpenIddictApplicationManager clients, string id, string secret)
    {
        // Nobody's, and not every database takes them as text.
        if (id.Any(char.IsControl) || secret.Any(char.IsControl))
        {
            return false;
        }

        // A public client has no secret to prove who it is.
        if (await clients.FindByClientIdAsync(id) is not OpenIddictEntityFrameworkCoreApplication<Guid> { ClientSecret: { Length: > 0 } stored } client
            || !await clients.HasClientTypeAsync(client, OpenIddictConstants.ClientTypes.Confidential)
            || !await clients.IsOnAsync(client))
        {
            return false;
        }

        var now = time.GetUtcNow();
        var pair = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{id}\0{stored}\0{secret}")));
        if (known.TryGetValue(pair, out var until) && now < until)
        {
            return true;
        }

        if (!await clients.ValidateClientSecretAsync(client, secret))
        {
            return false;
        }

        if (known.Count >= MostRemembered)
        {
            known.Clear();
        }

        known[pair] = now + Remembered;
        return true;
    }

    /// <summary>The id and the secret, both form-encoded in the header (RFC 6749 §2.3.1); null when it does not hold them.</summary>
    private static (string Id, string Secret)? Credentials(string header)
    {
        const string Scheme = "Basic ";
        if (!header.StartsWith(Scheme, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var encoded = header[Scheme.Length..].Trim();
        var bytes = new byte[encoded.Length];
        if (!Convert.TryFromBase64String(encoded, bytes, out var length))
        {
            return null;
        }

        var pair = Encoding.UTF8.GetString(bytes, 0, length).Split(':', 2);
        return pair is [{ Length: > 0 } id, { Length: > 0 } secret] ? (WebUtility.UrlDecode(id), WebUtility.UrlDecode(secret)) : null;
    }

    private static IResult Unauthorized(HttpContext context, string realm)
    {
        context.Response.Headers.WWWAuthenticate = $"Basic realm=\"{realm}\"";
        return Results.Json(
            new { error = OpenIddictConstants.Errors.InvalidClient, error_description = "Authenticate as a confidential client: its id and secret, as HTTP Basic." },
            statusCode: StatusCodes.Status401Unauthorized);
    }
}
