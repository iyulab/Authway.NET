using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Authway.Data;
using Authway.Server.Mail;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Authway.Server.Tests;

/// <summary>
/// The people of the company's email domains sign up by themselves, by a link that proves the address; everyone else is
/// invited by an administrator. Naming the domains is all an installation has to do for it.
/// </summary>
public abstract partial class ServerTests
{
    private static readonly Dictionary<string, string?> CompanyDomains = new() { ["Authway:Signup:Domains"] = "example.test, company.test", ["Authway:Admin:ApiKey"] = AdminKey };

    private static readonly string[] OtherDomains = ["Other.test"];

    private static Uri SignUpAt(string flow) => new($"/api/v1/login-flows/{flow}/sign-up", UriKind.Relative);

    /// <summary>A browser of an installation that names its company's domains, and the administrator's client of the same one.</summary>
    private HttpClient CompanyClient(MailRecorder recorder, bool admin = false)
    {
        var client = server.CreateClientWith(CompanyDomains, services => services.Replace(ServiceDescriptor.Singleton<IMailSender>(recorder)));
        if (admin)
        {
            client.DefaultRequestHeaders.Authorization = new("Bearer", AdminKey);
        }

        return client;
    }

    private static async Task<HttpResponseMessage> AskToSignUpAsync(HttpClient browser, string application, string email) =>
        await browser.PostAsJsonAsync(SignUpAt(await StartAsync(browser, application, Pkce.New().Challenge)), new { email });

    [Fact]
    public async Task APersonOfTheCompanyDomain_SignsUpByALink_AndSignsIn_WithNobodyApproving()
    {
        var recorder = new MailRecorder();
        var browser = CompanyClient(recorder);
        var application = await RegisterApplicationAsync();
        var email = NewAddress();

        var form = await BodyOfAsync(await browser.GetAsync(new Uri($"/api/v1/login-flows/{await StartAsync(browser, application, Pkce.New().Challenge)}", UriKind.Relative)));
        Assert.Equal("domains", form.GetProperty("signup_mode").GetString());
        Assert.Equal(["example.test", "company.test"], form.GetProperty("signup_domains").EnumerateArray().Select(d => d.GetString()!));
        Assert.True(form.GetProperty("signup_link").GetBoolean());

        var asked = await AskToSignUpAsync(browser, application, email);
        Assert.Equal(HttpStatusCode.OK, asked.StatusCode);
        Assert.Equal("email_sent", (await BodyOfAsync(asked)).GetProperty("next").GetString());
        var (recipient, message) = await MailedAsync(recorder);
        Assert.Equal(email, recipient);
        Assert.DoesNotContain("invited you", message.Text, StringComparison.Ordinal);
        var token = TokenIn(message);

        // Asking makes no account; the link does, and it says nobody invited the person.
        Assert.Null(await FindAccountAsync(email));
        var shown = (await BodyOfAsync(await browser.GetAsync(ByToken(token)))).GetProperty("invitation");
        Assert.True(shown.GetProperty("self_requested").GetBoolean());

        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsJsonAsync(AcceptAt, new { token, password = Password, name = "New Colleague" })).StatusCode);
        Assert.True((await FindAccountAsync(email))!.EmailConfirmed);
        Assert.False(string.IsNullOrEmpty(await SignInAndGetCodeAsync(server.CreateClient(followRedirects: false), application, email, Pkce.New())));
    }

    [Fact]
    public async Task EveryAddress_IsAnsweredTheSame_ButOnlyTheCompanysIsMailed()
    {
        var recorder = new MailRecorder();
        var browser = CompanyClient(recorder);
        var (application, known) = await RegisterApplicationAndPersonAsync();

        var outside = await AskToSignUpAsync(browser, application, $"someone-{Guid.NewGuid():N}@elsewhere.test");
        var subdomain = await AskToSignUpAsync(browser, application, $"someone-{Guid.NewGuid():N}@sub.example.test");
        await AssertNothingMailedAsync(recorder);

        // One who has an account is sent the way back in to it, not a second account.
        var existing = await AskToSignUpAsync(browser, application, known);
        var (recipient, message) = await MailedAsync(recorder);
        Assert.Equal(known, recipient);
        Assert.Contains("/reset-password?token=", message.Text, StringComparison.Ordinal);

        var answer = await existing.Content.ReadAsStringAsync();
        Assert.Equal(answer, await outside.Content.ReadAsStringAsync());
        Assert.Equal(answer, await subdomain.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task OneAddress_IsSentAFewLinksOnly()
    {
        var recorder = new MailRecorder();
        var browser = CompanyClient(recorder);
        var application = await RegisterApplicationAsync();
        var email = NewAddress();
        for (var i = 0; i < 5; i++)
        {
            Assert.Equal(HttpStatusCode.OK, (await AskToSignUpAsync(browser, application, email)).StatusCode);
        }

        await MailedAsync(recorder, 3);
        await AssertNothingMailedAsync(recorder, 3);

        // What was never used is not kept once it has run out.
        using var scope = server.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthwayDbContext>();
        await db.Invitations.Where(i => i.Email == email).ExecuteUpdateAsync(set => set.SetProperty(i => i.ExpiresAt, DateTimeOffset.UtcNow.AddDays(-1)));
        await AskToSignUpAsync(browser, application, NewAddress());
        await MailedAsync(recorder, 4);
        Assert.False(await db.Invitations.AnyAsync(i => i.Email == email));
    }

    [Fact]
    public async Task ALinkAskedFor_IsNoInvitationOfTheAdministrators_AndAPartnerIsInvited()
    {
        var recorder = new MailRecorder();
        var admin = CompanyClient(recorder, admin: true);
        var application = await RegisterApplicationAsync();
        var email = NewAddress();
        await AskToSignUpAsync(CompanyClient(recorder), application, email);
        await MailedAsync(recorder);

        Assert.DoesNotContain(email, await admin.GetStringAsync(Invitations), StringComparison.Ordinal);
        // It is not in the way of inviting the same person, either.
        Assert.Equal(HttpStatusCode.Created, (await admin.PostAsJsonAsync(Invitations, new { email })).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await admin.PostAsJsonAsync(Invitations, new { email = $"partner-{Guid.NewGuid():N}@elsewhere.test" })).StatusCode);
    }

    [Fact]
    public async Task WithNoDomainNamed_OrNoMail_NobodySignsUp()
    {
        var application = await RegisterApplicationAsync();
        await AssertRefusedAsync(await AskToSignUpAsync(RecordingClient(new MailRecorder()), application, NewAddress()), HttpStatusCode.Forbidden, "signup_closed");

        // The domains are named, but no mail can prove an address.
        var silent = server.CreateClientWith(CompanyDomains);
        var form = await BodyOfAsync(await silent.GetAsync(new Uri($"/api/v1/login-flows/{await StartAsync(silent, application, Pkce.New().Challenge)}", UriKind.Relative)));
        Assert.Equal("closed", form.GetProperty("signup_mode").GetString());
        Assert.False(form.TryGetProperty("signup_link", out _));
        await AssertRefusedAsync(await AskToSignUpAsync(silent, application, NewAddress()), HttpStatusCode.Forbidden, "signup_closed");
    }

    [Fact]
    public async Task AnAdministrator_ChangesWhoSignsUp_AndALinkSentBeforeNoLongerMakesAnAccount()
    {
        var recorder = new MailRecorder();
        var admin = CompanyClient(recorder, admin: true);
        var browser = CompanyClient(recorder);
        var application = await RegisterApplicationAsync();
        var email = NewAddress();
        try
        {
            var before = (await BodyOfAsync(await admin.GetAsync(TheTenant))).GetProperty("settings");
            Assert.Equal("domains", before.GetProperty("signup_mode").GetString());
            Assert.Equal("any", before.GetProperty("invite_scope").GetString());

            await AskToSignUpAsync(browser, application, email);
            var token = TokenIn((await MailedAsync(recorder)).Message);

            var closed = await admin.PutAsJsonAsync(TheTenant, new { settings = new { signup_mode = "closed", invite_scope = "domains" } });
            Assert.Equal(HttpStatusCode.OK, closed.StatusCode);
            await AssertRefusedAsync(await browser.PostAsJsonAsync(AcceptAt, new { token, password = Password }), HttpStatusCode.BadRequest, "email_domain_not_allowed");
            Assert.Null(await FindAccountAsync(email));
            await AssertRefusedAsync(await AskToSignUpAsync(browser, application, email), HttpStatusCode.Forbidden, "signup_closed");

            // The scope of invitations is a setting of its own.
            var partner = $"partner-{Guid.NewGuid():N}@elsewhere.test";
            await AssertRefusedAsync(await admin.PostAsJsonAsync(Invitations, new { email = partner }), HttpStatusCode.BadRequest, "email_domain_not_allowed", "email");
            Assert.Equal(HttpStatusCode.Created, (await admin.PostAsJsonAsync(Invitations, new { email = NewAddress() })).StatusCode);

            // Domains an administrator names take the place of the configured ones.
            var renamed = await BodyOfAsync(await admin.PutAsJsonAsync(TheTenant, new { settings = new { allowed_domains = OtherDomains } }));
            Assert.Equal(["other.test"], renamed.GetProperty("settings").GetProperty("allowed_domains").EnumerateArray().Select(d => d.GetString()!));
            Assert.Equal("domains", renamed.GetProperty("settings").GetProperty("signup_mode").GetString());
        }
        finally
        {
            Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync(TheTenant, new { settings = new { } })).StatusCode);
        }
    }

    [Fact]
    public async Task SavingTheSettingsAsTheyAre_DoesNotKeepTheDomainsFromBeingNamedLater()
    {
        // No domain is named; a console reads the settings and saves them with something else changed.
        var admin = AdminClient(AdminKey);
        var settings = (await BodyOfAsync(await admin.GetAsync(TheTenant))).GetProperty("settings");
        Assert.Equal("closed", settings.GetProperty("signup_mode").GetString());
        Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync(TheTenant, new { settings })).StatusCode);

        var named = (await BodyOfAsync(await CompanyClient(new MailRecorder(), admin: true).GetAsync(TheTenant))).GetProperty("settings");
        Assert.Equal("domains", named.GetProperty("signup_mode").GetString());
        Assert.Equal(2, named.GetProperty("allowed_domains").GetArrayLength());
    }

    [Theory]
    [InlineData("""{"signup_mode":"open"}""", "settings.signup_mode")]
    [InlineData("""{"invite_scope":"none"}""", "settings.invite_scope")]
    [InlineData("""{"signup_mode":7}""", "settings.signup_mode")]
    [InlineData("""{"allowed_domains":["not a domain"]}""", "settings.allowed_domains")]
    [InlineData("""{"allowed_domains":"example.test"}""", "settings.allowed_domains")]
    [InlineData("""{"signup_mode":"domains"}""", "settings.allowed_domains")]
    [InlineData("""{"invite_scope":"domains","allowed_domains":[]}""", "settings.allowed_domains")]
    public async Task ASettingThatCannotBe_IsRefused_NamingIt(string settings, string field)
    {
        var admin = AdminClient(AdminKey);
        var refused = await admin.PutAsJsonAsync(TheTenant, new { settings = JsonElement.Parse(settings) });
        await AssertRefusedAsync(refused, HttpStatusCode.BadRequest, "invalid_request", field);
    }

    private async Task<ApplicationUser?> FindAccountAsync(string email)
    {
        using var scope = server.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>().FindByEmailAsync(email);
    }
}
