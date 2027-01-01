using System.Net;
using System.Net.Http.Json;

namespace Authway.Server.Tests;

/// <summary>Where an application is told to look for the parts of an installation, and where a request nobody can answer ends.</summary>
public abstract partial class ServerTests
{
    private static readonly string[] CodeAndRefresh = ["authorization_code", "refresh_token"];
    private static readonly string[] EverythingAsked = ["openid", "email", "profile", "offline_access"];

    [Fact]
    public async Task TheBootstrapDocument_SaysWhereTheIssuerTheApiAndTheScreensAre()
    {
        var plain = await BodyOfAsync(await server.Client.GetAsync(new Uri("/.well-known/authway-config", UriKind.Relative)));
        var origin = server.Client.BaseAddress!.GetLeftPart(UriPartial.Authority);
        Assert.Equal(origin, plain.GetProperty("issuer").GetString());
        Assert.Equal(origin, plain.GetProperty("api_url").GetString());
        Assert.Equal(origin, plain.GetProperty("auth_ui").GetString());
        Assert.False(string.IsNullOrEmpty(plain.GetProperty("version").GetString()));

        var elsewhere = server.CreateClientWith(new Dictionary<string, string?> { ["Authway:Ui:BaseUrl"] = "https://login.example.test/" });
        var moved = await BodyOfAsync(await elsewhere.GetAsync(new Uri("/.well-known/authway-config", UriKind.Relative)));
        Assert.Equal("https://login.example.test", moved.GetProperty("auth_ui").GetString());
    }

    [Fact]
    public async Task ARequestThatCannotBeAnsweredToTheApplication_EndsAtTheErrorPage_NotAtTheAddressItNamed()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var pkce = Pkce.New();
        var browser = server.CreateClient(followRedirects: false);
        var tokens = await ExchangeAsync(application, await SignInAndGetCodeAsync(browser, application, address, pkce), pkce.Verifier);
        var idToken = tokens.Body.GetProperty("id_token").GetString()!;

        var logout = await browser.GetAsync(new Uri($"/connect/logout?id_token_hint={Uri.EscapeDataString(idToken)}&post_logout_redirect_uri={Uri.EscapeDataString("https://elsewhere.invalid/back")}", UriKind.Relative));
        Assert.Equal(HttpStatusCode.Redirect, logout.StatusCode);
        Assert.Contains("/error?error=invalid_request", logout.Headers.Location!.OriginalString, StringComparison.Ordinal);
        Assert.DoesNotContain("elsewhere.invalid", logout.Headers.Location.OriginalString, StringComparison.Ordinal);

        var authorize = await browser.GetAsync(new Uri($"/connect/authorize?client_id={application}&response_type=code&redirect_uri={Uri.EscapeDataString("https://elsewhere.invalid/cb")}&scope=openid&code_challenge={Pkce.New().Challenge}&code_challenge_method=S256", UriKind.Relative));
        Assert.Equal(HttpStatusCode.Redirect, authorize.StatusCode);
        Assert.Contains("/error?error=invalid_request", authorize.Headers.Location!.OriginalString, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("response_type=code&scope=openid&request=a.b.c", "request_not_supported")]
    [InlineData("response_type=code&scope=openid&request_uri=https%3A%2F%2Fapp.example.test%2Frequest", "request_uri_not_supported")]
    [InlineData("response_type=code&scope=openid%20not-registered", "invalid_scope")]
    [InlineData("response_type=code&scope=openid", "invalid_request")]
    [InlineData("scope=openid", "invalid_request")]
    [InlineData("response_type=unknown&scope=openid", "unsupported_response_type")]
    public async Task AMistakeOfTheApplication_IsToldToTheApplication_AtTheAddressItRegistered(string asked, string error)
    {
        var (application, _) = await RegisterApplicationAndPersonAsync();
        var browser = server.CreateClient(followRedirects: false);

        async Task<string> EndsAtAsync(string redirectUri, string more = "") =>
            (await browser.GetAsync(new Uri($"/connect/authorize?client_id={application}&state=kept&redirect_uri={Uri.EscapeDataString(redirectUri)}&{asked}{more}", UriKind.Relative))).Headers.Location!.OriginalString;

        var told = await EndsAtAsync(Callback);
        Assert.StartsWith($"{Callback}?error={error}&", told, StringComparison.Ordinal);
        Assert.Contains("&state=kept", told, StringComparison.Ordinal);

        // An address the application did not register is not sent anything, and neither is a way of answering that does not exist.
        Assert.Contains("/error?error=", await EndsAtAsync("https://elsewhere.invalid/cb"), StringComparison.Ordinal);
        Assert.Contains("/error?error=", await EndsAtAsync(Callback, "&response_mode=unknown"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ASignOut_WithATokenTheServerDidNotSign_EndsAtTheErrorPage_OneWithATokenThatWasWithdrawnAsks()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var pkce = Pkce.New();
        var browser = server.CreateClient(followRedirects: false);
        var tokens = await ExchangeAsync(application, await SignInAndGetCodeAsync(browser, application, address, pkce), pkce.Verifier);
        var idToken = tokens.Body.GetProperty("id_token").GetString()!;

        async Task<string> LeaveAsync(string hint) =>
            (await browser.GetAsync(new Uri($"/connect/logout?id_token_hint={Uri.EscapeDataString(hint)}&post_logout_redirect_uri={Uri.EscapeDataString(SignedOut)}", UriKind.Relative))).Headers.Location!.OriginalString;

        var signature = idToken.LastIndexOf('.') + 1;
        var forged = string.Concat(idToken.AsSpan(0, signature), idToken[signature] == 'A' ? "B" : "A", idToken.AsSpan(signature + 1));
        Assert.Contains("/error?error=invalid_request", await LeaveAsync(forged), StringComparison.Ordinal);
        Assert.Contains("/error?error=invalid_request", await LeaveAsync("not-a-token"), StringComparison.Ordinal);

        Assert.True((await AdminClient(AdminKey).PutAsJsonAsync(UserAt(await PersonIdAsync(address)), new { active = false })).IsSuccessStatusCode);
        Assert.StartsWith("/logout?flow=", await LeaveAsync(idToken), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ASignOut_WithoutTheIdToken_ReturnsToTheApplicationOnlyWhenTheRequestNamesIt(bool named)
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var browser = server.CreateClient(followRedirects: false);
        await SignInAndGetCodeAsync(browser, application, address, Pkce.New());

        var leaving = (await browser.GetAsync(new Uri($"/connect/logout?post_logout_redirect_uri={Uri.EscapeDataString(SignedOut)}{(named ? $"&client_id={application}" : string.Empty)}", UriKind.Relative))).Headers.Location!.OriginalString;
        Assert.StartsWith("/logout?flow=", leaving, StringComparison.Ordinal);
        var flow = leaving[(leaving.IndexOf('=', StringComparison.Ordinal) + 1)..];
        var done = await BodyOfAsync(await browser.PostAsJsonAsync(new Uri($"/api/v1/logout-flows/{flow}", UriKind.Relative), new { confirmed = true }));
        Assert.EndsWith(named ? SignedOut : "/signed-out", done.GetProperty("redirect_to").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnApplicationThatStopsSkippingConsent_AsksAgain_WhatWasAllowedWhileItDidNotAskIsWithdrawn()
    {
        var admin = AdminClient(AdminKey);
        var created = (await RegisterClientAsync(admin, new
        {
            name = "was the tenants own",
            @public = true,
            skip_consent = true,
            redirect_uris = new[] { Callback },
            allowed_origins = new[] { new Uri(Callback).GetLeftPart(UriPartial.Authority) },
            grant_types = CodeAndRefresh,
            scopes = EverythingAsked,
        })).GetProperty("client");
        var clientId = created.GetProperty("client_id").GetString()!;
        var (_, address) = await NewPersonAsync();
        var browser = server.CreateClient(followRedirects: false);
        await SignInAndGetCodeAsync(browser, clientId, address, Pkce.New());

        var silent = await browser.GetAsync(new Uri(AuthorizeUrl(clientId, Pkce.New().Challenge, prompt: "none"), UriKind.Relative));
        Assert.Contains("code=", silent.Headers.Location!.OriginalString, StringComparison.Ordinal);

        var turned = await admin.PutAsJsonAsync(ClientAt(created.GetProperty("id").GetString()!), new { skip_consent = false });
        Assert.Equal(HttpStatusCode.OK, turned.StatusCode);

        var asked = await browser.GetAsync(new Uri(AuthorizeUrl(clientId, Pkce.New().Challenge, prompt: "none"), UriKind.Relative));
        Assert.Contains("error=consent_required", asked.Headers.Location!.OriginalString, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TheDiscoveryDocument_AdvertisesTheClaimsOfTheContract_AndIsReadableFromAnyPage()
    {
        var response = await server.Client.GetAsync(new Uri("/.well-known/openid-configuration", UriKind.Relative));
        var document = await BodyOfAsync(response);

        Assert.Contains("*", response.Headers.GetValues("Access-Control-Allow-Origin"));
        var claims = document.GetProperty("claims_supported").EnumerateArray().Select(c => c.GetString()).ToList();
        foreach (var claim in new[] { "sub", "tenant_id", "email", "email_verified", "name", "auth_time", "amr" })
        {
            Assert.Contains(claim, claims);
        }

        // Only what a client can use is listed: its secret in the form or as HTTP Basic, no signed assertion.
        Assert.Equal(["client_secret_basic", "client_secret_post"], document.GetProperty("token_endpoint_auth_methods_supported").EnumerateArray().Select(m => m.GetString()).Order());
        Assert.False(document.TryGetProperty("token_endpoint_auth_signing_alg_values_supported", out _));
        Assert.False(document.GetProperty("frontchannel_logout_supported").GetBoolean());
        Assert.False(document.GetProperty("request_uri_parameter_supported").GetBoolean());
        var alias = await server.Client.GetAsync(new Uri("/.well-known/oauth-authorization-server", UriKind.Relative));
        Assert.Equal(await response.Content.ReadAsStringAsync(), await alias.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task TheTokens_SayWhichTenantThePersonBelongsTo_AndHowTheySignedIn()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var pkce = Pkce.New();
        var tokens = await ExchangeAsync(application, await SignInAndGetCodeAsync(server.CreateClient(followRedirects: false), application, address, pkce), pkce.Verifier);

        foreach (var name in new[] { "access_token", "id_token" })
        {
            var claims = Claims(tokens.Body.GetProperty(name).GetString()!);
            Assert.Equal("00000000-0000-0000-0000-000000000001", claims.GetProperty("tenant_id").GetString());
            Assert.Contains("pwd", claims.GetProperty("amr").EnumerateArray().Select(m => m.GetString()));
        }
    }
}
