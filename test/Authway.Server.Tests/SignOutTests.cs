using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Web;
using Authway.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Authway.Server.Tests;

/// <summary>What an application may ask about the person once they are signed in, and how they sign out.</summary>
public abstract partial class ServerTests
{
    private const string SignedOut = "https://app.example.test/signed-out";

    [Fact]
    public async Task UserInfo_SaysWhatTheScopesAllow_AboutTheAccountAsItIsNow()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var pkce = Pkce.New();
        var code = await SignInAndGetCodeAsync(server.CreateClient(followRedirects: false), application, address, pkce);
        var tokens = await ExchangeAsync(application, code, pkce.Verifier);
        var accessToken = tokens.Body.GetProperty("access_token").GetString()!;

        // Changed after the token was issued: the answer is what is true now.
        using (var scope = server.Services.CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var person = await users.FindByEmailAsync(address);
            person!.DisplayName = "Renamed Person";
            await users.UpdateAsync(person);
        }

        var response = await UserInfoAsync(accessToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal(Claims(accessToken).GetProperty("sub").GetString(), body.RootElement.GetProperty("sub").GetString());
        Assert.Equal(address, body.RootElement.GetProperty("email").GetString());
        Assert.False(body.RootElement.GetProperty("email_verified").GetBoolean());
        Assert.Equal("Renamed Person", body.RootElement.GetProperty("name").GetString());
    }

    [Fact]
    public async Task UserInfo_AnswersOnlyWhatTheTokenWasGranted()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var pkce = Pkce.New();
        var browser = server.CreateClient(followRedirects: false);
        var flow = await StartAsync(browser, application, pkce.Challenge, scope: "openid");
        var signedIn = await browser.PostAsJsonAsync(new Uri($"/api/v1/login-flows/{flow}/password", UriKind.Relative), new { email = address, password = Password });
        using var next = JsonDocument.Parse(await signedIn.Content.ReadAsStringAsync());
        var back = await browser.GetAsync(new Uri(next.RootElement.GetProperty("redirect_to").GetString()!, UriKind.RelativeOrAbsolute));
        var tokens = await ExchangeAsync(application, HttpUtility.ParseQueryString(back.Headers.Location!.Query)["code"]!, pkce.Verifier);

        var response = await UserInfoAsync(tokens.Body.GetProperty("access_token").GetString()!);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("sub", body.RootElement.EnumerateObject().Select(p => p.Name).Single());
    }

    [Fact]
    public async Task UserInfo_RefusesWhoHoldsNoToken_AndAnAccountThatIsSuspended()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var pkce = Pkce.New();
        var code = await SignInAndGetCodeAsync(server.CreateClient(followRedirects: false), application, address, pkce);
        var accessToken = (await ExchangeAsync(application, code, pkce.Verifier)).Body.GetProperty("access_token").GetString()!;

        Assert.Equal(HttpStatusCode.Unauthorized, (await server.Client.GetAsync(new Uri("/connect/userinfo", UriKind.Relative))).StatusCode);

        Assert.True((await AdminClient(AdminKey).PutAsJsonAsync(UserAt(await PersonIdAsync(address)), new { active = false })).IsSuccessStatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await UserInfoAsync(accessToken)).StatusCode);
    }

    [Fact]
    public async Task SigningOut_EndsTheSession_StopsWhatThePersonWasGiven_AndSendsTheBrowserBackToTheApplication()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var browser = server.CreateClient(followRedirects: false);
        var pkce = Pkce.New();
        var code = await SignInAndGetCodeAsync(browser, application, address, pkce);
        var tokens = await ExchangeAsync(application, code, pkce.Verifier);

        var leaving = await browser.GetAsync(new Uri($"/connect/logout?id_token_hint={Uri.EscapeDataString(tokens.Body.GetProperty("id_token").GetString()!)}&post_logout_redirect_uri={Uri.EscapeDataString(SignedOut)}&state=bye", UriKind.Relative));
        Assert.Equal(HttpStatusCode.Redirect, leaving.StatusCode);
        var location = leaving.Headers.Location!.OriginalString;
        Assert.StartsWith("/logout?flow=", location);
        var flow = HttpUtility.ParseQueryString(location[(location.IndexOf('?') + 1)..])["flow"]!;

        // A sign-in flow is not a sign-out flow, whatever its id is.
        var signInFlow = await StartAsync(server.CreateClient(followRedirects: false), application, Pkce.New().Challenge);
        var wrongKind = await browser.PostAsync(new Uri($"/api/v1/logout-flows/{signInFlow}", UriKind.Relative), null);
        Assert.True(wrongKind.StatusCode == HttpStatusCode.BadRequest, $"{wrongKind.StatusCode}: {await wrongKind.Content.ReadAsStringAsync()}");
        var unknown = await browser.PostAsync(new Uri("/api/v1/logout-flows/not-a-flow", UriKind.Relative), null);
        Assert.True(unknown.StatusCode == HttpStatusCode.BadRequest, $"{unknown.StatusCode}: {await unknown.Content.ReadAsStringAsync()}");

        var done = await browser.PostAsync(new Uri($"/api/v1/logout-flows/{flow}", UriKind.Relative), null);
        Assert.Equal(HttpStatusCode.OK, done.StatusCode);
        using var next = JsonDocument.Parse(await done.Content.ReadAsStringAsync());
        Assert.Equal("redirect", next.RootElement.GetProperty("next").GetString());
        Assert.Equal($"{SignedOut}?state=bye", next.RootElement.GetProperty("redirect_to").GetString());

        // The session is gone: the next request for a code asks the person to sign in.
        var again = await browser.GetAsync(new Uri(AuthorizeUrl(application, Pkce.New().Challenge), UriKind.Relative));
        Assert.StartsWith("/login?flow=", again.Headers.Location!.OriginalString);

        // What they were given is gone with it.
        var refreshed = await RefreshAsync(application, tokens.Body.GetProperty("refresh_token").GetString()!);
        Assert.Equal(HttpStatusCode.BadRequest, refreshed.Status);
        Assert.Equal("invalid_grant", refreshed.Body.GetProperty("error").GetString());
        Assert.Equal(HttpStatusCode.Unauthorized, (await UserInfoAsync(tokens.Body.GetProperty("access_token").GetString()!)).StatusCode);

        // And the flow is spent.
        var twice = await browser.PostAsync(new Uri($"/api/v1/logout-flows/{flow}", UriKind.Relative), null);
        Assert.Equal(HttpStatusCode.Gone, twice.StatusCode);
    }

    [Fact]
    public async Task SigningOut_EndsEverySignInOfTheBrowser_AndNoneOfAnother()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        async Task<JsonElement> SignInAsync(HttpClient at)
        {
            var pkce = Pkce.New();
            return (await ExchangeAsync(application, await SignInAndGetCodeAsync(at, application, address, pkce), pkce.Verifier)).Body;
        }

        var elsewhere = await SignInAsync(server.CreateClient(followRedirects: false));
        var browser = server.CreateClient(followRedirects: false);
        var first = await SignInAsync(browser);

        // Asked to sign in again: a new session in the same browser.
        var pkce = Pkce.New();
        var asked = (await browser.GetAsync(new Uri(AuthorizeUrl(application, pkce.Challenge, prompt: "login"), UriKind.Relative))).Headers.Location!.OriginalString;
        Assert.StartsWith("/login?flow=", asked);
        var signedIn = await browser.PostAsJsonAsync(new Uri($"/api/v1/login-flows/{HttpUtility.ParseQueryString(asked[(asked.IndexOf('?') + 1)..])["flow"]}/password", UriKind.Relative), new { email = address, password = Password });
        using var next = JsonDocument.Parse(await signedIn.Content.ReadAsStringAsync());
        var back = await browser.GetAsync(new Uri(next.RootElement.GetProperty("redirect_to").GetString()!, UriKind.RelativeOrAbsolute));
        var second = (await ExchangeAsync(application, HttpUtility.ParseQueryString(back.Headers.Location!.Query)["code"]!, pkce.Verifier)).Body;

        // Still signed in, the browser is asked for nothing and the application gets its tokens again.
        pkce = Pkce.New();
        back = await browser.GetAsync(new Uri(AuthorizeUrl(application, pkce.Challenge), UriKind.Relative));
        var third = (await ExchangeAsync(application, HttpUtility.ParseQueryString(back.Headers.Location!.Query)["code"]!, pkce.Verifier)).Body;

        // One authorization for each sign-in and application, however often the application asks.
        var subject = Claims(second.GetProperty("access_token").GetString()!).GetProperty("sub").GetString()!;
        using (var scope = server.Services.CreateScope())
        {
            var authorizations = scope.ServiceProvider.GetRequiredService<IOpenIddictAuthorizationManager>();
            var count = 0;
            await foreach (var authorization in authorizations.FindBySubjectAsync(subject))
            {
                count += await authorizations.HasTypeAsync(authorization, AuthorizationTypes.AdHoc) ? 1 : 0;
            }

            Assert.Equal(3, count);
        }

        var leaving = (await browser.GetAsync(new Uri($"/connect/logout?id_token_hint={Uri.EscapeDataString(second.GetProperty("id_token").GetString()!)}", UriKind.Relative))).Headers.Location!.OriginalString;
        var done = await browser.PostAsync(new Uri($"/api/v1/logout-flows/{HttpUtility.ParseQueryString(leaving[(leaving.IndexOf('?') + 1)..])["flow"]}", UriKind.Relative), null);
        Assert.Equal(HttpStatusCode.OK, done.StatusCode);

        foreach (var ended in new[] { first, second, third })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await UserInfoAsync(ended.GetProperty("access_token").GetString()!)).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await RefreshAsync(application, ended.GetProperty("refresh_token").GetString()!)).Status);
        }

        Assert.Equal(HttpStatusCode.OK, (await UserInfoAsync(elsewhere.GetProperty("access_token").GetString()!)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await RefreshAsync(application, elsewhere.GetProperty("refresh_token").GetString()!)).Status);
    }

    [Fact]
    public async Task SigningOut_WithoutSayingWhereTo_EndsOnThePageThatSaysSo()
    {
        var browser = server.CreateClient(followRedirects: false);

        var leaving = await browser.GetAsync(new Uri("/connect/logout", UriKind.Relative));
        Assert.Equal(HttpStatusCode.Redirect, leaving.StatusCode);
        var location = leaving.Headers.Location!.OriginalString;
        var flow = HttpUtility.ParseQueryString(location[(location.IndexOf('?') + 1)..])["flow"]!;

        var done = await browser.PostAsync(new Uri($"/api/v1/logout-flows/{flow}", UriKind.Relative), null);
        using var next = JsonDocument.Parse(await done.Content.ReadAsStringAsync());
        Assert.Equal("/signed-out", next.RootElement.GetProperty("redirect_to").GetString());
    }

    [Fact]
    public async Task SigningOut_ThatNoApplicationAskedFor_EndsNothingUntilThePersonSaysSo()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var browser = server.CreateClient(followRedirects: false);
        await SignInAndGetCodeAsync(browser, application, address, Pkce.New());

        var leaving = await browser.GetAsync(new Uri("/connect/logout", UriKind.Relative));
        var location = leaving.Headers.Location!.OriginalString;
        var step = new Uri($"/api/v1/logout-flows/{HttpUtility.ParseQueryString(location[(location.IndexOf('?') + 1)..])["flow"]}", UriKind.Relative);

        foreach (var unsaid in new HttpContent?[] { null, JsonContent.Create(new { confirmed = false }) })
        {
            using var asked = JsonDocument.Parse(await (await browser.PostAsync(step, unsaid)).Content.ReadAsStringAsync());
            Assert.Equal("confirm", asked.RootElement.GetProperty("next").GetString());
        }

        var still = await browser.GetAsync(new Uri(AuthorizeUrl(application, Pkce.New().Challenge), UriKind.Relative));
        Assert.StartsWith(Callback, still.Headers.Location!.OriginalString);

        using var done = JsonDocument.Parse(await (await browser.PostAsJsonAsync(step, new { confirmed = true })).Content.ReadAsStringAsync());
        Assert.Equal("redirect", done.RootElement.GetProperty("next").GetString());
        var again = await browser.GetAsync(new Uri(AuthorizeUrl(application, Pkce.New().Challenge), UriKind.Relative));
        Assert.StartsWith("/login?flow=", again.Headers.Location!.OriginalString);
    }

    private async Task<HttpResponseMessage> UserInfoAsync(string accessToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/connect/userinfo", UriKind.Relative));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        return await server.Client.SendAsync(request);
    }
}
