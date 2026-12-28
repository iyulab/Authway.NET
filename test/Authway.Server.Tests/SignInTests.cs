using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Web;
using Authway.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Authway.Server.Tests;

/// <summary>
/// The sign-in an application starts: it sends the browser to the authorization
/// endpoint, the person answers on the screen the login flow API serves, and the
/// application trades the code it gets back for tokens.
/// </summary>
public abstract partial class ServerTests
{
    private const string Password = "correct-Horse-9";
    private const string Callback = "https://app.example.test/callback";

    [Fact]
    public async Task Authorizing_WithoutASession_OpensAFlow_TheScreenCanAskAbout()
    {
        var application = await RegisterApplicationAsync();
        var browser = server.CreateClient(followRedirects: false);

        var start = await browser.GetAsync(new Uri(AuthorizeUrl(application, Pkce.New().Challenge, loginHint: "person@example.test", locales: "ko en"), UriKind.Relative));
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var location = start.Headers.Location!.OriginalString;
        Assert.StartsWith("/login?flow=", location);
        var flow = HttpUtility.ParseQueryString(location[(location.IndexOf('?') + 1)..])["flow"]!;
        Assert.True(flow.Length >= 24, "the flow id is not guessable");

        var screen = await browser.GetAsync(new Uri($"/api/v1/login-flows/{Uri.EscapeDataString(flow)}", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, screen.StatusCode);
        using var body = JsonDocument.Parse(await screen.Content.ReadAsStringAsync());
        var form = body.RootElement;
        Assert.Equal("form", form.GetProperty("next").GetString());
        Assert.Equal(flow, form.GetProperty("flow").GetString());
        Assert.Equal("Application under test", form.GetProperty("client_name").GetString());
        Assert.Equal(application, form.GetProperty("client").GetProperty("client_id").GetString());
        Assert.Equal(["email", "passkey"], form.GetProperty("client").GetProperty("sign_in_methods").EnumerateArray().Select(m => m.GetString()!).ToArray());
        Assert.Contains("openid", form.GetProperty("requested_scope").EnumerateArray().Select(s => s.GetString()));
        var hints = form.GetProperty("hints");
        Assert.Equal("person@example.test", hints.GetProperty("login_hint").GetString());
        Assert.Equal("ko,en", string.Join(',', hints.GetProperty("ui_locales").EnumerateArray().Select(l => l.GetString())));
    }

    [Fact]
    public async Task AFlowThatDoesNotExist_IsRefused_ThePlainWay()
    {
        var response = await server.Client.GetAsync(new Uri("/api/v1/login-flows/not-a-flow", UriKind.Relative));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("about:blank", body.RootElement.GetProperty("type").GetString());
        Assert.Equal("Bad Request", body.RootElement.GetProperty("title").GetString());
        Assert.Equal(400, body.RootElement.GetProperty("status").GetInt32());
        Assert.Equal("invalid_flow", body.RootElement.GetProperty("code").GetString());
        Assert.False(string.IsNullOrWhiteSpace(body.RootElement.GetProperty("detail").GetString()));
    }

    [Fact]
    public async Task APasswordThatIsNotRight_IsRefused_WhoeverTheAddressBelongsTo()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var browser = server.CreateClient(followRedirects: false);
        var flow = await StartAsync(browser, application, Pkce.New().Challenge);

        var wrongPassword = await browser.PostAsJsonAsync(new Uri($"/api/v1/login-flows/{flow}/password", UriKind.Relative), new { email = address, password = "not-the-password" });
        var unknownAddress = await browser.PostAsJsonAsync(new Uri($"/api/v1/login-flows/{flow}/password", UriKind.Relative), new { email = $"nobody-{Guid.NewGuid():N}@example.test", password = Password });

        Assert.Equal(HttpStatusCode.Unauthorized, wrongPassword.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, unknownAddress.StatusCode);
        var first = await wrongPassword.Content.ReadAsStringAsync();
        Assert.Equal(first, await unknownAddress.Content.ReadAsStringAsync());
        using var body = JsonDocument.Parse(first);
        Assert.Equal("invalid_credentials", body.RootElement.GetProperty("code").GetString());

        // The flow is still open: the person may try again.
        var screen = await browser.GetAsync(new Uri($"/api/v1/login-flows/{flow}", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, screen.StatusCode);
    }

    [Fact]
    public async Task SigningIn_ReturnsTheBrowserToTheApplication_WithACodeThatBuysTokens()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var browser = server.CreateClient(followRedirects: false);
        var pkce = Pkce.New();
        var flow = await StartAsync(browser, application, pkce.Challenge);

        var signedIn = await browser.PostAsJsonAsync(new Uri($"/api/v1/login-flows/{flow}/password", UriKind.Relative), new { email = address, password = Password, remember = false });
        Assert.Equal(HttpStatusCode.OK, signedIn.StatusCode);
        using var next = JsonDocument.Parse(await signedIn.Content.ReadAsStringAsync());
        Assert.Equal("redirect", next.RootElement.GetProperty("next").GetString());
        var resume = next.RootElement.GetProperty("redirect_to").GetString()!;
        Assert.EndsWith("/connect/authorize?", resume[..(resume.IndexOf('?', StringComparison.Ordinal) + 1)], StringComparison.Ordinal);
        Assert.StartsWith("http", resume, StringComparison.Ordinal);

        // The browser goes back to the authorization endpoint, now with a session, and is sent on to the application.
        var back = await browser.GetAsync(new Uri(resume, UriKind.RelativeOrAbsolute));
        Assert.Equal(HttpStatusCode.Redirect, back.StatusCode);
        var returned = back.Headers.Location!;
        Assert.StartsWith(Callback, returned.OriginalString);
        var query = HttpUtility.ParseQueryString(returned.Query);
        Assert.Equal("state-123", query["state"]);
        var code = query["code"]!;

        // The flow ended with the sign-in: its id says so, and cannot sign anyone in again.
        var ended = await browser.GetAsync(new Uri($"/api/v1/login-flows/{flow}", UriKind.Relative));
        Assert.Equal(HttpStatusCode.Gone, ended.StatusCode);
        using var endedBody = JsonDocument.Parse(await ended.Content.ReadAsStringAsync());
        Assert.Equal("flow_expired", endedBody.RootElement.GetProperty("code").GetString());

        var tokens = await ExchangeAsync(application, code, pkce.Verifier);
        Assert.Equal(HttpStatusCode.OK, tokens.Status);
        var access = Claims(tokens.Body.GetProperty("access_token").GetString()!);
        Assert.Equal(address, access.GetProperty("email").GetString());
        Assert.True(Guid.TryParse(access.GetProperty("sub").GetString(), out _), "the subject is the account's id");
        var identity = Claims(tokens.Body.GetProperty("id_token").GetString()!);
        Assert.Equal(access.GetProperty("sub").GetString(), identity.GetProperty("sub").GetString());
        Assert.Equal(address, identity.GetProperty("email").GetString());
        Assert.False(identity.GetProperty("email_verified").GetBoolean());
        Assert.Equal("Person Under Test", identity.GetProperty("name").GetString());
        Assert.InRange(identity.GetProperty("auth_time").GetInt64(), DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 120, DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 5);
        var audience = identity.GetProperty("aud");
        Assert.Equal(application, audience.ValueKind == JsonValueKind.Array ? audience.EnumerateArray().Select(a => a.GetString()).Single() : audience.GetString());

        // The code is good once.
        var again = await ExchangeAsync(application, code, pkce.Verifier);
        Assert.Equal(HttpStatusCode.BadRequest, again.Status);
        Assert.Equal("invalid_grant", again.Body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task ACodeIsNotWorthAnything_ToWhoeverDoesNotHoldTheVerifier()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var browser = server.CreateClient(followRedirects: false);
        var code = await SignInAndGetCodeAsync(browser, application, address, Pkce.New());

        var stolen = await ExchangeAsync(application, code, Pkce.New().Verifier);

        Assert.Equal(HttpStatusCode.BadRequest, stolen.Status);
        Assert.Equal("invalid_grant", stolen.Body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task ARefreshToken_BuysNewTokens_UntilTheAccountIsSuspended()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var browser = server.CreateClient(followRedirects: false);
        var pkce = Pkce.New();
        var code = await SignInAndGetCodeAsync(browser, application, address, pkce);
        var first = await ExchangeAsync(application, code, pkce.Verifier);
        var refreshToken = first.Body.GetProperty("refresh_token").GetString()!;

        var renewed = await RefreshAsync(application, refreshToken);
        Assert.Equal(HttpStatusCode.OK, renewed.Status);
        Assert.Equal(address, Claims(renewed.Body.GetProperty("access_token").GetString()!).GetProperty("email").GetString());

        Assert.True((await AdminClient(AdminKey).PutAsJsonAsync(UserAt(await PersonIdAsync(address)), new { active = false })).IsSuccessStatusCode);
        var suspended = await RefreshAsync(application, renewed.Body.GetProperty("refresh_token").GetString()!);
        Assert.Equal(HttpStatusCode.BadRequest, suspended.Status);
        Assert.Equal("invalid_grant", suspended.Body.GetProperty("error").GetString());
    }

    /// <summary>Types wrong passwords for a person's address, as anybody may, until the account takes none.</summary>
    private async Task LockOutAsync(string address)
    {
        await TypeWrongPasswordsAsync(address);
        Assert.True(await WithDatabaseAsync(db => db.Users.Where(u => u.Email == address).Select(u => u.LockoutEnd != null).SingleAsync()));
    }

    private async Task TypeWrongPasswordsAsync(string address)
    {
        var browser = server.CreateClient(followRedirects: false);
        var flow = await StartAsync(browser, await RegisterApplicationAsync(), Pkce.New().Challenge);
        for (var attempt = 0; attempt < 5; attempt++)
        {
            var wrong = await browser.PostAsJsonAsync(new Uri($"/api/v1/login-flows/{flow}/password", UriKind.Relative), new { email = address, password = "not-the-password" });
            Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        }
    }

    [Fact]
    public async Task WrongPasswordsTypedByAnybody_LockThePasswordSignIn_AndNotWhatThePersonAlreadyHas()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var tokens = await SignInTokensAsync(application, address);
        await LockOutAsync(address);

        var browser = server.CreateClient(followRedirects: false);
        var flow = await StartAsync(browser, application, Pkce.New().Challenge);
        var right = await browser.PostAsJsonAsync(new Uri($"/api/v1/login-flows/{flow}/password", UriKind.Relative), new { email = address, password = Password });
        Assert.Equal(HttpStatusCode.Unauthorized, right.StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await UserInfoAsync(tokens.GetProperty("access_token").GetString()!)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await RefreshAsync(application, tokens.GetProperty("refresh_token").GetString()!)).Status);
        // Nor does the administrator see an account that was turned off.
        var user = await BodyOfAsync(await AdminClient(AdminKey).GetAsync(UserAt(await PersonIdAsync(address))));
        Assert.True(user.GetProperty("user").GetProperty("active").GetBoolean());
    }

    [Fact]
    public async Task Authorizing_WithoutASession_WhenTheApplicationAsksNotToBeAsked_IsAnErrorBackToIt()
    {
        var application = await RegisterApplicationAsync();
        var browser = server.CreateClient(followRedirects: false);

        var response = await browser.GetAsync(new Uri(AuthorizeUrl(application, Pkce.New().Challenge, prompt: "none"), UriKind.Relative));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(Callback, response.Headers.Location!.OriginalString);
        var query = HttpUtility.ParseQueryString(response.Headers.Location.Query);
        Assert.Equal("login_required", query["error"]);
        Assert.Equal("state-123", query["state"]);
    }

    [Fact]
    public async Task AskingToSignInAgain_ShowsTheFormEvenWithASession_AndOnlyTheNewSignInEndsTheFlow()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var browser = server.CreateClient(followRedirects: false);
        var first = Pkce.New();
        var firstCode = await SignInAndGetCodeAsync(browser, application, address, first);
        var firstAt = Claims((await ExchangeAsync(application, firstCode, first.Verifier)).Body.GetProperty("id_token").GetString()!).GetProperty("auth_time").GetInt64();
        await Task.Delay(1500);

        var second = Pkce.New();
        var again = await browser.GetAsync(new Uri(AuthorizeUrl(application, second.Challenge, prompt: "login"), UriKind.Relative));
        Assert.Equal(HttpStatusCode.Redirect, again.StatusCode);
        var location = again.Headers.Location!.OriginalString;
        Assert.StartsWith("/login?flow=", location);
        var flow = HttpUtility.ParseQueryString(location[(location.IndexOf('?') + 1)..])["flow"]!;

        // The session that was there is not what the application asked for: the person is shown the form.
        var screen = await browser.GetAsync(new Uri($"/api/v1/login-flows/{flow}", UriKind.Relative));
        using var form = JsonDocument.Parse(await screen.Content.ReadAsStringAsync());
        Assert.Equal("form", form.RootElement.GetProperty("next").GetString());

        // Their answer is, and the request that comes back no longer asks them again.
        var signedIn = await browser.PostAsJsonAsync(new Uri($"/api/v1/login-flows/{flow}/password", UriKind.Relative), new { email = address, password = Password });
        using var next = JsonDocument.Parse(await signedIn.Content.ReadAsStringAsync());
        var resume = next.RootElement.GetProperty("redirect_to").GetString()!;
        Assert.DoesNotContain("prompt=login", resume);
        var back = await browser.GetAsync(new Uri(resume, UriKind.RelativeOrAbsolute));
        Assert.Equal(HttpStatusCode.Redirect, back.StatusCode);
        var code = HttpUtility.ParseQueryString(back.Headers.Location!.Query)["code"]!;
        var secondAt = Claims((await ExchangeAsync(application, code, second.Verifier)).Body.GetProperty("id_token").GetString()!).GetProperty("auth_time").GetInt64();
        Assert.True(secondAt > firstAt, "the ID token says when the person signed in, and that was just now");
    }

    [Fact]
    public async Task MaxAge_AsksAgainOnlyOfASessionThatIsOlderThanThat()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var browser = server.CreateClient(followRedirects: false);
        await SignInAndGetCodeAsync(browser, application, address, Pkce.New());
        await Task.Delay(1500);

        var recent = await browser.GetAsync(new Uri(AuthorizeUrl(application, Pkce.New().Challenge, maxAge: "3600"), UriKind.Relative));
        Assert.Equal(HttpStatusCode.Redirect, recent.StatusCode);
        Assert.StartsWith(Callback, recent.Headers.Location!.OriginalString);

        var tooOld = await browser.GetAsync(new Uri(AuthorizeUrl(application, Pkce.New().Challenge, maxAge: "0"), UriKind.Relative));
        Assert.Equal(HttpStatusCode.Redirect, tooOld.StatusCode);
        Assert.StartsWith("/login?flow=", tooOld.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task ALoopbackRedirect_IsValidAtAnyPort_AndOnlyThere()
    {
        // RFC 8252 §7.3: a native application cannot know its port before it starts, so the loopback address it
        // registered is the address at any port — and nothing else is: not another path, not another address.
        var clientId = $"native-{Guid.NewGuid():N}";
        using (var scope = server.Services.CreateScope())
        {
            var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            await applications.CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = clientId,
                ClientType = ClientTypes.Public,
                ConsentType = ConsentTypes.Implicit,
                DisplayName = "Native application under test",
                RedirectUris = { new Uri("http://127.0.0.1/native-callback") },
                Permissions =
                {
                    Permissions.Endpoints.Authorization,
                    Permissions.Endpoints.Token,
                    Permissions.GrantTypes.AuthorizationCode,
                    Permissions.ResponseTypes.Code,
                    Permissions.Scopes.Email,
                    Permissions.Scopes.Profile,
                },
                Requirements = { Requirements.Features.ProofKeyForCodeExchange },
            });
        }

        var browser = server.CreateClient(followRedirects: false);
        async Task<bool> OpensTheLoginScreenAsync(string redirectUri)
        {
            var query = $"client_id={clientId}&response_type=code&scope=openid&state=s&redirect_uri={Uri.EscapeDataString(redirectUri)}&code_challenge={Pkce.New().Challenge}&code_challenge_method=S256";
            var response = await browser.GetAsync(new Uri($"/connect/authorize?{query}", UriKind.Relative));
            return response.StatusCode == HttpStatusCode.Redirect && response.Headers.Location!.OriginalString.Contains("flow=", StringComparison.Ordinal);
        }

        Assert.True(await OpensTheLoginScreenAsync("http://127.0.0.1/native-callback"));
        Assert.True(await OpensTheLoginScreenAsync("http://127.0.0.1:53682/native-callback"));
        Assert.False(await OpensTheLoginScreenAsync("http://127.0.0.1:53682/somewhere-else"));
        Assert.False(await OpensTheLoginScreenAsync("http://[::1]:53682/native-callback"));
        Assert.False(await OpensTheLoginScreenAsync("http://localhost:53682/native-callback"));
        Assert.False(await OpensTheLoginScreenAsync("https://127.0.0.1:53682/native-callback"));
    }

    private async Task<string> RegisterApplicationAsync(string consent = ConsentTypes.Implicit)
    {
        using var scope = server.Services.CreateScope();
        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var clientId = $"app-{Guid.NewGuid():N}";
        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = ClientTypes.Public,
            ConsentType = consent,
            DisplayName = "Application under test",
            RedirectUris = { new Uri(Callback) },
            PostLogoutRedirectUris = { new Uri(SignedOut) },
            Permissions =
            {
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.EndSession,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Scopes.Email,
                Permissions.Scopes.Profile,
                Permissions.Prefixes.Scope + Scopes.OfflineAccess,
                Permissions.Prefixes.Scope + "groups",
                Permissions.Prefixes.Scope + "roles",
            },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
        };
        await applications.CreateAsync(descriptor);
        return clientId;
    }

    private async Task<(string Application, string Address)> RegisterApplicationAndPersonAsync(string consent = ConsentTypes.Implicit)
    {
        var application = await RegisterApplicationAsync(consent);
        using var scope = server.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var address = $"person-{Guid.NewGuid():N}@example.test";
        var created = await users.CreateAsync(new ApplicationUser { UserName = address, Email = address, DisplayName = "Person Under Test" }, Password);
        Assert.True(created.Succeeded, string.Join(", ", created.Errors.Select(e => e.Description)));
        return (application, address);
    }

    private static string AuthorizeUrl(string clientId, string challenge, string? prompt = null, string? loginHint = null, string? locales = null, string? maxAge = null, string scope = "openid email profile offline_access", string redirectUri = Callback)
    {
        var query = new Dictionary<string, string?>
        {
            ["client_id"] = clientId,
            ["response_type"] = "code",
            ["redirect_uri"] = redirectUri,
            ["scope"] = scope,
            ["state"] = "state-123",
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256",
            ["prompt"] = prompt,
            ["login_hint"] = loginHint,
            ["ui_locales"] = locales,
            ["max_age"] = maxAge,
        };
        return "/connect/authorize?" + string.Join('&', query.Where(p => p.Value is not null).Select(p => $"{p.Key}={Uri.EscapeDataString(p.Value!)}"));
    }

    /// <summary>The application sends the browser to the authorization endpoint; the flow id it is sent on to comes back.</summary>
    private static async Task<string> StartAsync(HttpClient browser, string clientId, string challenge, string scope = "openid email profile offline_access", string redirectUri = Callback)
    {
        var start = await browser.GetAsync(new Uri(AuthorizeUrl(clientId, challenge, scope: scope, redirectUri: redirectUri), UriKind.Relative));
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var location = start.Headers.Location!.OriginalString;
        return HttpUtility.ParseQueryString(location[(location.IndexOf('?') + 1)..])["flow"]!;
    }

    private static async Task<string> SignInAndGetCodeAsync(HttpClient browser, string clientId, string address, Pkce pkce, string scope = "openid email profile offline_access", string redirectUri = Callback)
    {
        var flow = await StartAsync(browser, clientId, pkce.Challenge, scope, redirectUri);
        var signedIn = await browser.PostAsJsonAsync(new Uri($"/api/v1/login-flows/{flow}/password", UriKind.Relative), new { email = address, password = Password });
        Assert.Equal(HttpStatusCode.OK, signedIn.StatusCode);
        using var next = JsonDocument.Parse(await signedIn.Content.ReadAsStringAsync());
        var back = await browser.GetAsync(new Uri(next.RootElement.GetProperty("redirect_to").GetString()!, UriKind.RelativeOrAbsolute));
        Assert.Equal(HttpStatusCode.Redirect, back.StatusCode);
        return HttpUtility.ParseQueryString(back.Headers.Location!.Query)["code"]!;
    }

    private Task<(HttpStatusCode Status, JsonElement Body)> ExchangeAsync(string clientId, string code, string verifier, string redirectUri = Callback) =>
        TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = clientId,
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = verifier,
        });

    private Task<(HttpStatusCode Status, JsonElement Body)> RefreshAsync(string clientId, string refreshToken) =>
        TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = clientId,
            ["refresh_token"] = refreshToken,
        });

    private async Task<(HttpStatusCode Status, JsonElement Body)> TokenAsync(Dictionary<string, string> form)
    {
        var response = await server.Client.PostAsync(new Uri("/connect/token", UriKind.Relative), new FormUrlEncodedContent(form));
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return (response.StatusCode, document.RootElement.Clone());
    }

    private static JsonElement Claims(string jwt)
    {
        using var document = JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.Split('.')[1]));
        return document.RootElement.Clone();
    }

    private sealed record Pkce(string Verifier, string Challenge)
    {
        public static Pkce New()
        {
            var verifier = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
            return new Pkce(verifier, Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))));
        }
    }
}
