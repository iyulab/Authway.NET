using Microsoft.AspNetCore.HttpsPolicy;

namespace Authway.Server;

/// <summary>
/// Outside development the screens are reached over https only: a browser that asks for a page over plain http is sent
/// to the same address over https, and every https answer tells it to keep to https (HSTS), so a password is never
/// typed into a page that came over the wire in the clear. An installation does not have to remember to set this up
/// in its proxy.
/// <para>
/// Only pages are redirected. A redirect is for a browser; a program calling the API (<c>/api</c>, <c>/access</c>) or the protocol
/// endpoints (<c>/connect</c>, <c>/.well-known</c>) is not one that follows it with its request intact — the protocol
/// endpoints refuse plain http themselves outside development, and a backend may reach the API at an internal
/// address of its own.
/// </para>
/// <para>
/// Behind a proxy that ends TLS the scheme is the one the proxy reports (<see cref="ProxyHeaders"/>), and the server
/// cannot see the port people use for https, so it sends them to <c>Authway:Proxy:HttpsPort</c> (443 unless said).
/// The health probe is answered over plain http too: a container's or a load balancer's probe asks from inside.
/// </para>
/// </summary>
internal static class HttpsOnly
{
    public static void Add(IServiceCollection services) =>
        services.AddOptions<HttpsRedirectionOptions>().Configure<IConfiguration>((options, configuration) =>
        {
            options.RedirectStatusCode = StatusCodes.Status308PermanentRedirect;
            if (ProxyHeaders.Enabled(configuration))
            {
                options.HttpsPort = configuration.GetValue("Authway:Proxy:HttpsPort", 443);
            }
        });

    /// <summary>Right after the proxy's headers are read, so the scheme is the person's.</summary>
    public static void Use(WebApplication app)
    {
        if (app.Environment.IsDevelopment())
        {
            return;
        }

        app.UseHsts();
        app.UseWhen(context => IsPage(context.Request.Path), branch => branch.UseHttpsRedirection());
    }

    private static readonly string[] NotPages = ["/api", "/access", "/connect", "/.well-known", "/health"];

    private static bool IsPage(PathString path) =>
        !NotPages.Any(prefix => path.StartsWithSegments(prefix, StringComparison.OrdinalIgnoreCase));
}
