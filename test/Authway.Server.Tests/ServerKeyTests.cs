using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Web;
using Authway.Data;
using Authway.Server.Mail;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Authway.Server.Tests;

/// <summary>
/// The keys tokens are signed and encrypted with are the installation's: kept in its database, the same for every
/// server on it and after a restart, in every environment.
/// </summary>
public abstract partial class ServerTests
{
    [Fact]
    public async Task TokensIssuedBeforeARestart_AreHonouredAfterIt()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var pkce = Pkce.New();
        var code = await SignInAndGetCodeAsync(server.CreateClient(followRedirects: false), application, address, pkce);
        var issued = await ExchangeAsync(application, code, pkce.Verifier);
        Assert.Equal(HttpStatusCode.OK, issued.Status);

        // Another server on the same database: what a restart, or a second instance, is.
        var restarted = server.CreateClientWith(new Dictionary<string, string?>());

        Assert.Equal(await KeyIdsAsync(server.Client), await KeyIdsAsync(restarted));

        // The access token signed before is read; the refresh token encrypted before is opened and buys new tokens.
        using var userInfo = new HttpRequestMessage(HttpMethod.Get, new Uri("/connect/userinfo", UriKind.Relative));
        userInfo.Headers.Authorization = new AuthenticationHeaderValue("Bearer", issued.Body.GetProperty("access_token").GetString());
        Assert.Equal(HttpStatusCode.OK, (await restarted.SendAsync(userInfo)).StatusCode);

        var renewed = await restarted.PostAsync(new Uri("/connect/token", UriKind.Relative), new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = application,
            ["refresh_token"] = issued.Body.GetProperty("refresh_token").GetString()!,
        }));
        Assert.Equal(HttpStatusCode.OK, renewed.StatusCode);

        // One key of each use, made once, kept protected rather than as it is.
        using var scope = server.Services.CreateScope();
        var keys = await scope.ServiceProvider.GetRequiredService<AuthwayDbContext>().ServerKeys.AsNoTracking().ToListAsync();
        Assert.Equal([ServerKeyUses.Encryption, ServerKeyUses.Signing], keys.Select(k => k.Use).Order());
        Assert.All(keys, k => Assert.DoesNotContain("PRIVATE KEY", k.ProtectedKey, StringComparison.Ordinal));
    }

    [Fact]
    public async Task AnInstallation_RunAsInProduction_SignsPeopleIn()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var browser = server.CreateClientIn("Production");

        Assert.Equal(await KeyIdsAsync(server.Client), await KeyIdsAsync(browser));

        var pkce = Pkce.New();
        var start = await browser.GetAsync(new Uri(AuthorizeUrl(application, pkce.Challenge), UriKind.Relative));
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var location = start.Headers.Location!.OriginalString;
        var flow = HttpUtility.ParseQueryString(location[(location.IndexOf('?') + 1)..])["flow"]!;
        var signedIn = await browser.PostAsJsonAsync(new Uri($"/api/v1/login-flows/{flow}/password", UriKind.Relative), new { email = address, password = Password });
        Assert.Equal(HttpStatusCode.OK, signedIn.StatusCode);
        using var next = JsonDocument.Parse(await signedIn.Content.ReadAsStringAsync());
        var back = await browser.GetAsync(new Uri(next.RootElement.GetProperty("redirect_to").GetString()!, UriKind.RelativeOrAbsolute));
        Assert.Equal(HttpStatusCode.Redirect, back.StatusCode);
        var code = HttpUtility.ParseQueryString(back.Headers.Location!.Query)["code"]!;

        var tokens = await browser.PostAsync(new Uri("/connect/token", UriKind.Relative), new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = application,
            ["code"] = code,
            ["redirect_uri"] = Callback,
            ["code_verifier"] = pkce.Verifier,
        }));
        Assert.Equal(HttpStatusCode.OK, tokens.StatusCode);
    }

    [Fact]
    public async Task AnInvitationMailedInProduction_LinksToTheConfiguredScreens_AndToNoOtherAddress()
    {
        // An administrator's call reaches the server at whatever address the caller used (an internal one, from a
        // backend); the person opens the link from the mail, so it goes to the screens' configured address only.
        var unconfigured = new MailRecorder();
        var withoutAddress = server.CreateClientIn("Production", new Dictionary<string, string?> { ["Authway:Admin:ApiKey"] = AdminKey },
            services => services.Replace(ServiceDescriptor.Singleton<IMailSender>(unconfigured)));
        withoutAddress.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", AdminKey);
        var created = await withoutAddress.PostAsJsonAsync(Invitations, new { email = NewAddress() });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.Contains("could not be sent", (await BodyOfAsync(created)).GetProperty("message").GetString(), StringComparison.Ordinal);
        Assert.Empty(unconfigured.Sent);

        var configured = new MailRecorder();
        var withAddress = server.CreateClientIn("Production",
            new Dictionary<string, string?> { ["Authway:Admin:ApiKey"] = AdminKey, ["Authway:Ui:BaseUrl"] = "https://login.example.test/" },
            services => services.Replace(ServiceDescriptor.Singleton<IMailSender>(configured)));
        withAddress.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", AdminKey);
        Assert.Equal(HttpStatusCode.Created, (await withAddress.PostAsJsonAsync(Invitations, new { email = NewAddress() })).StatusCode);
        var (_, mail) = Assert.Single(configured.Sent);
        Assert.Contains("https://login.example.test/invitation/accept?token=", mail.Text, StringComparison.Ordinal);
    }

    private static async Task<string[]> KeyIdsAsync(HttpClient client)
    {
        var jwks = await client.GetAsync(new Uri("/.well-known/jwks", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, jwks.StatusCode);
        using var document = JsonDocument.Parse(await jwks.Content.ReadAsStringAsync());
        return [.. document.RootElement.GetProperty("keys").EnumerateArray().Select(k => k.GetProperty("kid").GetString()!).Order()];
    }
}
