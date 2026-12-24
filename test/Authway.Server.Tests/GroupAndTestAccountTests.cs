using System.Net;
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
/// The groups of the installation's people, and the accounts for trying applications as one of them. What each call
/// answers is held to the contract by the shared conformance scenarios; here is what they cannot see.
/// </summary>
public abstract partial class ServerTests
{
    private const string AskingForGroups = "openid email offline_access groups";

    private HttpClient WithTestAccounts() => server.CreateClientWith(new Dictionary<string, string?>
    {
        ["Authway:Admin:ApiKey"] = AdminKey,
        ["Authway:TestAccounts:Enabled"] = "true",
    });

    private static HttpRequestMessage AsAdministrator(HttpMethod method, string path, object? body = null)
    {
        var request = new HttpRequestMessage(method, new Uri(path, UriKind.Relative)) { Content = body is null ? null : JsonContent.Create(body) };
        request.Headers.Authorization = new("Bearer", AdminKey);
        return request;
    }

    private static async Task<HttpResponseMessage> DescribeAsync(HttpClient installation, string key, object body) =>
        await installation.SendAsync(AsAdministrator(HttpMethod.Put, $"/api/v1/test-accounts/{key}", body));

    /// <summary>Signs the browser in as the test account and returns the tokens the application gets.</summary>
    private static async Task<JsonElement> TokensOfTestAccountAsync(HttpClient browser, string application, string key)
    {
        var pkce = Pkce.New();
        var flow = await StartAsync(browser, application, pkce.Challenge, AskingForGroups);
        var chosen = await browser.PostAsJsonAsync(new Uri($"/api/v1/login-flows/{flow}/test-account", UriKind.Relative), new { key });
        Assert.Equal(HttpStatusCode.OK, chosen.StatusCode);
        var back = await browser.GetAsync(new Uri((await BodyOfAsync(chosen)).GetProperty("redirect_to").GetString()!));
        Assert.Equal(HttpStatusCode.Redirect, back.StatusCode);
        // Exchanged where it was issued: another installation of the tests may not have test accounts on.
        var exchanged = await browser.PostAsync(new Uri("/connect/token", UriKind.Relative), new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = application,
            ["code"] = HttpUtility.ParseQueryString(back.Headers.Location!.Query)["code"]!,
            ["redirect_uri"] = Callback,
            ["code_verifier"] = pkce.Verifier,
        }));
        Assert.Equal(HttpStatusCode.OK, exchanged.StatusCode);
        return await BodyOfAsync(exchanged);
    }

    private static string[] GroupsIn(JsonElement tokens, string token) =>
        [.. Claims(tokens.GetProperty(token).GetString()!).GetProperty("groups").EnumerateArray().Select(g => g.GetString()!)];

    [Fact]
    public async Task Groups_ARefreshedTokenAndUserInfoSayWhatIsSoNow()
    {
        var admin = AdminClient(AdminKey);
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var inNone = await SignInTokensAsync(application, address, AskingForGroups);
        Assert.Empty(GroupsIn(inNone, "id_token"));

        var group = (await BodyOfAsync(await admin.PostAsJsonAsync(new Uri("/api/v1/groups", UriKind.Relative), new { name = $"Team {Guid.NewGuid():N}" }))).GetProperty("id").GetString()!;
        var member = new Uri($"/api/v1/groups/{group}/members/{await PersonIdAsync(address)}", UriKind.Relative);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.PutAsync(member, null)).StatusCode);

        var (_, inOne) = await RefreshAsync(application, inNone.GetProperty("refresh_token").GetString()!);
        Assert.Equal([group], GroupsIn(inOne, "access_token"));
        Assert.Equal([group], GroupsIn(inOne, "id_token"));

        // Taken out, the next refresh says so: an application here has no event to hear it from.
        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync(member)).StatusCode);
        Assert.Equal(0, (await BodyOfAsync(await UserInfoAsync(inOne.GetProperty("access_token").GetString()!))).GetProperty("groups").GetArrayLength());
        var (_, inNoneAgain) = await RefreshAsync(application, inOne.GetProperty("refresh_token").GetString()!);
        Assert.Empty(GroupsIn(inNoneAgain, "access_token"));
    }

    [Fact]
    public async Task Groups_TwoAtOnceDoNotGetOneName()
    {
        var admin = AdminClient(AdminKey);
        var name = $"Crew {Guid.NewGuid():N}";
        var answers = await Task.WhenAll(new[] { name, name.ToUpperInvariant(), name.ToLowerInvariant() }
            .Select(n => admin.PostAsJsonAsync(new Uri("/api/v1/groups", UriKind.Relative), new { name = n })));
        Assert.Single(answers, a => a.StatusCode == HttpStatusCode.Created);
        Assert.Equal(2, answers.Count(a => a.StatusCode == HttpStatusCode.Conflict));
    }

    [Fact]
    public async Task Groups_TheNamesLongestAreKept()
    {
        // The contract counts characters; each of these is two UTF-16 units.
        var name = string.Concat(Enumerable.Repeat("\U0001F9F0", 68)) + Guid.NewGuid().ToString("N");
        var admin = AdminClient(AdminKey);
        var made = await admin.PostAsJsonAsync(new Uri("/api/v1/groups", UriKind.Relative), new { name });
        Assert.Equal(HttpStatusCode.Created, made.StatusCode);
        Assert.Equal(name, (await BodyOfAsync(made)).GetProperty("name").GetString());
        await AssertRefusedAsync(await admin.PostAsJsonAsync(new Uri("/api/v1/groups", UriKind.Relative), new { name = name + "x" }), HttpStatusCode.BadRequest, "invalid_request");
    }

    [Fact]
    public async Task Groups_AManagerPutsSomeoneInWithARecentSignIn_AndTakesThemOutWithoutOne()
    {
        var admin = AdminClient(AdminKey);
        Task<HttpResponseMessage> LetAsync(bool edit) => admin.PutAsJsonAsync(TheTenant, new { settings = new { people_managers_edit_groups = edit } });
        var group = (await BodyOfAsync(await admin.PostAsJsonAsync(new Uri("/api/v1/groups", UriKind.Relative), new { name = $"Shift {Guid.NewGuid():N}" }))).GetProperty("id").GetString()!;
        var (_, address, token) = await ManagerAsync();
        var member = PeopleAt($"/{await PersonIdAsync(address)}/groups/{group}");
        try
        {
            Assert.Equal(HttpStatusCode.OK, (await LetAsync(true)).StatusCode);
            Assert.Equal(HttpStatusCode.NoContent, (await AsAsync(token, HttpMethod.Put, member)).StatusCode);

            // The same token a while later, when it is still good.
            var later = server.CreateClientWith(new Dictionary<string, string?>(), services => services.Replace(ServiceDescriptor.Singleton<TimeProvider>(new Later(TimeSpan.FromMinutes(11)))));
            later.DefaultRequestHeaders.Authorization = new("Bearer", token);
            await AssertRefusedAsync(await later.PutAsync(member, null), HttpStatusCode.Unauthorized, "insufficient_user_authentication");
            Assert.Equal(HttpStatusCode.NoContent, (await later.DeleteAsync(member)).StatusCode);
        }
        finally
        {
            await LetAsync(false);
            await MarkAsync(address, false);
        }
    }

    private sealed class Later(TimeSpan by) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => base.GetUtcNow() + by;
    }

    [Fact]
    public async Task TestAccounts_ServedWithoutTheOption_AreNotUsed()
    {
        var installation = WithTestAccounts();
        var application = await RegisterApplicationAsync();
        var key = $"viewer-{Guid.NewGuid().ToString("N")[..8]}";
        Assert.Equal(HttpStatusCode.OK, (await DescribeAsync(installation, key, new { name = "Vera Viewer" })).StatusCode);
        var tokens = await TokensOfTestAccountAsync(installation, application, key);
        Assert.Equal("test", Claims(tokens.GetProperty("id_token").GetString()!).GetProperty("amr")[0].GetString());

        // The same database, served by an installation without the option.
        var (status, refused) = await RefreshAsync(application, tokens.GetProperty("refresh_token").GetString()!);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", refused.GetProperty("error").GetString());
        Assert.Equal(HttpStatusCode.Unauthorized, (await UserInfoAsync(tokens.GetProperty("access_token").GetString()!)).StatusCode);
        var flow = await StartAsync(server.CreateClient(followRedirects: false), application, Pkce.New().Challenge);
        var form = await BodyOfAsync(await server.Client.GetAsync(new Uri($"/api/v1/login-flows/{flow}", UriKind.Relative)));
        Assert.False(form.TryGetProperty("test_accounts", out _));
    }

    [Fact]
    public async Task TestAccounts_ARefusedDescriptionLeavesNothingOfItself()
    {
        var installation = WithTestAccounts();
        var tag = Guid.NewGuid().ToString("N")[..8];
        var refused = await DescribeAsync(installation, $"half-{tag}", new { name = "Half", groups = new[] { $"Made {tag}", new string('x', 101) } });
        await AssertRefusedAsync(refused, HttpStatusCode.BadRequest, "invalid_request");

        using var scope = server.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthwayDbContext>();
        Assert.False(await db.Users.AnyAsync(u => u.Email == $"half-{tag}@test-accounts.invalid"));
        Assert.False(await db.Groups.AnyAsync(g => g.Name == $"Made {tag}"));
    }

    [Fact]
    public async Task TestAccounts_CarryNoClaimsAPersonWouldNot()
    {
        var refused = await DescribeAsync(WithTestAccounts(), "claimed", new { name = "Claimed", claims = new { role = "admin" } });
        await AssertRefusedAsync(refused, HttpStatusCode.BadRequest, "invalid_request");
        Assert.Equal("claims", (await BodyOfAsync(refused)).GetProperty("field").GetString());
    }

    [Fact]
    public async Task TestAccounts_AreMailedNothing_AndNothingAddsAWayIn()
    {
        var recorder = new MailRecorder();
        var installation = server.CreateClientWith(
            new Dictionary<string, string?> { ["Authway:Admin:ApiKey"] = AdminKey, ["Authway:TestAccounts:Enabled"] = "true" },
            services => services.Replace(ServiceDescriptor.Singleton<IMailSender>(recorder)));
        var key = $"mailed-{Guid.NewGuid().ToString("N")[..8]}";
        var address = $"{key}@example.test";
        Assert.Equal(HttpStatusCode.OK, (await DescribeAsync(installation, key, new { name = "Mailed", email = address, email_verified = false })).StatusCode);
        foreach (var path in new[] { ForgotPassword, SendVerification })
        {
            Assert.Equal(HttpStatusCode.OK, (await installation.PostAsJsonAsync(path, new { email = address })).StatusCode);
        }

        // Somebody who does get mail, asked for last: what the queue did with the others is done by then.
        var (_, person) = await RegisterApplicationAndPersonAsync();
        await installation.PostAsJsonAsync(ForgotPassword, new { email = person });
        Assert.Equal(person, (await MailedAsync(recorder)).Recipient);
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("Stagin")]
    public void TestAccounts_WhereTheyMayNotBe_TheServerDoesNotStart(string environment) =>
        Assert.ThrowsAny<Exception>(() => server.CreateClientIn(environment, new Dictionary<string, string?> { ["Authway:TestAccounts:Enabled"] = "true" }));
}
