using System.Text.Json;
using Microsoft.AspNetCore;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Authway.Server;

/// <summary>
/// How a confidential client sends its secret at the token endpoint: in the body of the request
/// (<c>client_secret_post</c>) or as HTTP Basic credentials (<c>client_secret_basic</c>, RFC 6749 §2.3.1).
/// A client is registered with one, and the other is refused, as the contract has it — OpenIddict
/// takes either from any confidential client, so the server holds it to the one registered.
/// </summary>
internal static class SecretMethods
{
    public const string Body = ClientAuthenticationMethods.ClientSecretPost;
    public const string Basic = ClientAuthenticationMethods.ClientSecretBasic;

    /// <summary>The application property the method is kept in.</summary>
    public const string Property = "token_endpoint_auth_method";

    /// <summary>Whether <paramref name="method"/> is one by which a client sends a secret.</summary>
    public static bool Sends(string method) => method is Body or Basic;

    /// <summary>The method an application was registered with; one registered before there was a choice sends its secret in the body.</summary>
    public static string Of(IReadOnlyDictionary<string, JsonElement> properties) =>
        properties.TryGetValue(Property, out var method) && method.ValueKind == JsonValueKind.String && method.GetString() == Basic ? Basic : Body;

    public static void Add(OpenIddictServerBuilder options) =>
        options.AddEventHandler<ValidateTokenRequestContext>(builder => builder.UseInlineHandler(async context =>
        {
            // A public client sends no secret; nor does a request that names no client, which OpenIddict refuses itself.
            if (string.IsNullOrEmpty(context.ClientId) || string.IsNullOrEmpty(context.Request.ClientSecret)
                || context.Transaction.GetHttpRequest() is not { } http)
            {
                return;
            }

            var applications = http.HttpContext.RequestServices.GetRequiredService<IOpenIddictApplicationManager>();
            if (await applications.FindByClientIdAsync(context.ClientId) is not { } application)
            {
                return;
            }

            var sent = http.Headers.Authorization.ToString().StartsWith("Basic ", StringComparison.OrdinalIgnoreCase) ? Basic : Body;
            var registered = Of(await applications.GetPropertiesAsync(application));
            if (sent != registered)
            {
                context.Reject(
                    error: Errors.InvalidClient,
                    description: $"The client is registered to send its secret by {registered}, not {sent}.");
            }
        }));
}
