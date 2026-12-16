using Microsoft.AspNetCore.HttpsPolicy;

namespace Authway.Server;

/// <summary>
/// Outside development the server is reached over https only, not just its token endpoints: a browser that comes over
/// plain http is sent to the same address over https, and one that comes over https is told to keep to it (HSTS), so a
/// password is never typed into a page that came over the wire in the clear. An installation does not have to
/// remember to set this up in its proxy.
/// <para>
/// Behind a proxy that ends TLS the scheme is the one the proxy reports (<see cref="ProxyHeaders"/>), and the server
/// cannot see the port people use for https, so it sends them to <c>Authway:Proxy:HttpsPort</c> (443 unless said).
/// The health probe is answered over plain http: a container's or a load balancer's probe asks from inside.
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
        app.UseWhen(context => !context.Request.Path.StartsWithSegments("/health", StringComparison.OrdinalIgnoreCase), branch => branch.UseHttpsRedirection());
    }
}
