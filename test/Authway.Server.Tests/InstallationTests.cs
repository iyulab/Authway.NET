using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Authway.Data;
using Authway.Server.Mail;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Authway.Server.Tests;

/// <summary>
/// The settings page and the administrators who use it: who may, that the last one stays, where mail goes out, and the
/// way back into an account that no mail can reach. The installation is shared: each test puts back what it changed.
/// </summary>
public abstract partial class ServerTests
{
    private static readonly string[] CompanyDomain = ["Company.Example"];

    private static Uri InstallationAt(string path = "") => new($"/api/v1/installation{path}", UriKind.Relative);

    private async Task MarkAdministratorAsync(string address, bool administrator)
    {
        var marked = await AdminClient(AdminKey).PutAsJsonAsync(new Uri($"/api/v1/users/{await PersonIdAsync(address)}", UriKind.Relative), new { administrator });
        Assert.Equal(HttpStatusCode.OK, marked.StatusCode);
        Assert.Equal(administrator, (await BodyOfAsync(marked)).GetProperty("user").GetProperty("administrator").GetBoolean());
    }

    /// <summary>A person, and the token the account screen holds for them.</summary>
    private async Task<(string Application, string Address, string Id, string Token)> PersonOnTheirAccountScreenAsync(bool administrator = false)
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var token = await AccountScreenTokenAsync(application, address);
        if (administrator)
        {
            await MarkAdministratorAsync(address, true);
        }

        return (application, address, await PersonIdAsync(address), token);
    }

    /// <summary>The installation as nobody changed it on the page, whatever the test did.</summary>
    private async Task ResetInstallationAsync(params string[] administrators)
    {
        using var scope = server.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthwayDbContext>();
        string[] kept = ["mail", "name", "allowed_domains", "signup_mode", "invite_scope", "signup_approval", "signup_contact"];
        await db.Settings.Where(s => kept.Contains(s.Name)).ExecuteDeleteAsync();
        await db.Users.Where(u => administrators.Contains(u.Email)).ExecuteUpdateAsync(set => set.SetProperty(u => u.Administrator, false));
    }

    private static async Task<HttpResponseMessage> CallAsync(HttpClient client, string token, HttpMethod method, Uri uri, object? body = null)
    {
        using var request = new HttpRequestMessage(method, uri);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Content = body is null ? null : JsonContent.Create(body);
        return await client.SendAsync(request);
    }

    private async Task<JsonElement> InstallationAsync(string token) => await BodyOfAsync(await AsAsync(token, HttpMethod.Get, InstallationAt()));

    private async Task<string> VersionOfAsync(string token, string part) => (await InstallationAsync(token)).GetProperty(part).GetProperty("version").GetString()!;

    [Fact]
    public async Task Settings_AreAnAdministrators_OnTheirAccountScreen()
    {
        var (application, address, id, token) = await PersonOnTheirAccountScreenAsync();
        try
        {
            await AssertRefusedAsync(await server.Client.GetAsync(InstallationAt()), HttpStatusCode.Unauthorized, "unauthorized");
            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Get, InstallationAt()), HttpStatusCode.Forbidden, "administrator_required");

            await MarkAsync(address, true);
            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Get, InstallationAt()), HttpStatusCode.Forbidden, "administrator_required");
            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Put, PeopleAt($"/{id}"), new { administrator = true }), HttpStatusCode.Forbidden, "administrator_required");
            await MarkAsync(address, false);

            await MarkAdministratorAsync(address, true);
            await AssertAuditedAsync("user.administrator_named", id);
            var settings = await InstallationAsync(token);
            Assert.Equal(id, settings.GetProperty("me").GetProperty("id").GetString());
            var me = Assert.Single(settings.GetProperty("administrators").EnumerateArray(), a => a.GetProperty("id").GetString() == id);
            Assert.True(me.GetProperty("last").GetBoolean());

            // An administrator looks after the people without the mark for it, and applications are told so.
            Assert.Equal(HttpStatusCode.OK, (await AsAsync(token, HttpMethod.Get, PeopleAt())).StatusCode);
            var tokens = await SignInTokensAsync(application, address);
            var access = tokens.GetProperty("access_token").GetString()!;
            Assert.True((await BodyOfAsync(await AsAsync(access, HttpMethod.Get, new Uri("/connect/userinfo", UriKind.Relative)))).GetProperty("people_manager").GetBoolean());

            // Their token at an application changes nothing here.
            await AssertRefusedAsync(await AsAsync(access, HttpMethod.Get, InstallationAt()), HttpStatusCode.Forbidden, "account_application_required");
        }
        finally
        {
            await ResetInstallationAsync(address);
        }
    }

    [Fact]
    public async Task Administrators_AreOutOfAPeopleManagersReach()
    {
        var (_, administrator, id, administratorToken) = await PersonOnTheirAccountScreenAsync(administrator: true);
        var (_, manager, token) = await ManagerAsync();
        try
        {
            var refused = new (HttpMethod Method, string Path, object? Body)[]
            {
                (HttpMethod.Put, $"/{id}", new { active = false }),
                (HttpMethod.Put, $"/{id}", new { active = true }),
                (HttpMethod.Put, $"/{id}", new { people_manager = true }),
                (HttpMethod.Put, $"/{id}", new { people_manager = false }),
                (HttpMethod.Delete, $"/{id}", null),
                (HttpMethod.Delete, $"/{id}/sessions", null),
                (HttpMethod.Post, $"/{id}/password-reset", null),
            };
            foreach (var (method, path, body) in refused)
            {
                await AssertRefusedAsync(await AsAsync(token, method, PeopleAt(path), body), HttpStatusCode.Forbidden, "administrators_account");
            }

            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Put, PeopleAt($"/{id}"), new { administrator = false }), HttpStatusCode.Forbidden, "administrator_required");
            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Post, PeopleAt($"/{id}/recovery-link")), HttpStatusCode.Forbidden, "administrator_required");

            // The row says why, and the administrator's session goes on.
            var row = await PersonInListAsync(token, administrator);
            Assert.True(row.GetProperty("administrator").GetBoolean());
            Assert.True(row.GetProperty("last_administrator").GetBoolean());
            Assert.False((await BodyOfAsync(await AsAsync(token, HttpMethod.Get, PeopleAt("/organization")))).GetProperty("administrator").GetBoolean());
            Assert.Equal(HttpStatusCode.OK, (await AsAsync(administratorToken, HttpMethod.Get, InstallationAt())).StatusCode);

            // While an administrator looks after the people, the last people manager may go.
            Assert.Equal(HttpStatusCode.OK, (await AsAsync(administratorToken, HttpMethod.Put, PeopleAt($"/{await PersonIdAsync(manager)}"), new { people_manager = false })).StatusCode);
        }
        finally
        {
            await MarkAsync(manager, false);
            await ResetInstallationAsync(administrator);
        }
    }

    [Fact]
    public async Task Administrators_TheLastActiveOneStays()
    {
        var (_, first, firstId, firstToken) = await PersonOnTheirAccountScreenAsync(administrator: true);
        var (_, second, secondId, secondToken) = await PersonOnTheirAccountScreenAsync();
        try
        {
            // The people manager's mark does not stand in for it.
            await MarkAsync(first, true);
            foreach (var body in new object[] { new { administrator = false }, new { active = false } })
            {
                await AssertRefusedAsync(await AsAsync(firstToken, HttpMethod.Put, PeopleAt($"/{firstId}"), body), HttpStatusCode.Conflict, "last_administrator");
            }

            await AssertRefusedAsync(await AsAsync(firstToken, HttpMethod.Delete, PeopleAt($"/{firstId}")), HttpStatusCode.Conflict, "last_administrator");
            await MarkAsync(first, false);

            Assert.Equal(HttpStatusCode.OK, (await AsAsync(firstToken, HttpMethod.Put, PeopleAt($"/{secondId}"), new { administrator = true })).StatusCode);
            await AssertAuditedAsync("user.administrator_named", secondId);

            // Each removing the other at once leaves one.
            var answers = await Task.WhenAll(
                AsAsync(firstToken, HttpMethod.Put, PeopleAt($"/{secondId}"), new { administrator = false }),
                AsAsync(secondToken, HttpMethod.Put, PeopleAt($"/{firstId}"), new { administrator = false }));
            Assert.Single(answers, a => a.StatusCode == HttpStatusCode.OK);
            Assert.Single(answers, a => a.StatusCode is HttpStatusCode.Conflict or HttpStatusCode.Forbidden);
            using var scope = server.Services.CreateScope();
            Assert.Equal(1, await scope.ServiceProvider.GetRequiredService<AuthwayDbContext>().Users.CountAsync(u => u.Administrator));
        }
        finally
        {
            await MarkAsync(first, false);
            await ResetInstallationAsync(first, second);
        }
    }

    [Fact]
    public async Task Administrators_AreNamedOnlyByWhoeverIsOneStill()
    {
        var (_, address, id, _) = await PersonOnTheirAccountScreenAsync(administrator: true);
        var (_, second, secondId, _) = await PersonOnTheirAccountScreenAsync(administrator: true);
        var (_, _, person, _) = await PersonOnTheirAccountScreenAsync();
        try
        {
            // Let in as an administrator, and left a people manager before the change was made.
            await MarkAsync(address, true);
            using var scope = server.Services.CreateScope();
            var people = scope.ServiceProvider.GetRequiredService<People>();
            var asking = (await people.FindAsync(Guid.Parse(id)))!;
            await MarkAdministratorAsync(address, false);
            Assert.True(asking.Administrator);
            Assert.Equal(PeopleChange.NotAdministrator, await people.SetAdministratorAsync(asking, Guid.Parse(person), true));
            Assert.Equal(PeopleChange.NotAdministrator, await people.SetAdministratorAsync(asking, Guid.Parse(secondId), false));
            Assert.False((await people.FindAsync(Guid.Parse(person)))!.Administrator);
        }
        finally
        {
            await MarkAsync(address, false);
            await ResetInstallationAsync(address, second);
        }
    }

    [Fact]
    public async Task Settings_TheNameIsSaved_ByWhomeverReadItLast()
    {
        var (_, address, _, token) = await PersonOnTheirAccountScreenAsync(administrator: true);
        try
        {
            await ResetInstallationAsync();
            var before = (await InstallationAsync(token)).GetProperty("name");
            Assert.Equal(JsonValueKind.Null, before.GetProperty("name").ValueKind);
            Assert.Equal("Default", before.GetProperty("shown").GetString());
            var version = before.GetProperty("version").GetString();

            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Put, InstallationAt("/name"), new { version, name = " x " }), HttpStatusCode.BadRequest, "invalid_request", "name");
            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Put, InstallationAt("/name"), new { name = "한강건설" }), HttpStatusCode.Conflict, "settings_changed");
            var saved = await AsAsync(token, HttpMethod.Put, InstallationAt("/name"), new { version, name = " 한강건설 " });
            Assert.Equal(HttpStatusCode.OK, saved.StatusCode);
            Assert.Equal("한강건설", (await BodyOfAsync(saved)).GetProperty("name").GetProperty("name").GetString());
            Assert.Equal("한강건설", (await BodyOfAsync(await AsAsync(token, HttpMethod.Get, PeopleAt("/organization")))).GetProperty("name").GetString());

            // A save from before it, and two at once.
            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Put, InstallationAt("/name"), new { version, name = "다른 이름" }), HttpStatusCode.Conflict, "settings_changed");
            version = await VersionOfAsync(token, "name");
            var both = await Task.WhenAll(
                AsAsync(token, HttpMethod.Put, InstallationAt("/name"), new { version, name = "첫째" }),
                AsAsync(token, HttpMethod.Put, InstallationAt("/name"), new { version, name = "둘째" }));
            Assert.Single(both, a => a.StatusCode == HttpStatusCode.OK);
            Assert.Single(both, a => a.StatusCode == HttpStatusCode.Conflict);
        }
        finally
        {
            await ResetInstallationAsync(address);
        }
    }

    [Fact]
    public async Task Settings_Mail_IsSavedByATestMessage_AndEveryScreenFollows()
    {
        var (_, address, id, token) = await PersonOnTheirAccountScreenAsync(administrator: true);
        await using var mail = new MailServer();
        object Own(string version, string from = "no-reply@example.test") => new { version, mode = "own", host = "LOCALHOST ", port = mail.Port, encryption = "none", user = "", from };
        try
        {
            var start = await InstallationAsync(token);
            Assert.Equal("none", start.GetProperty("mail").GetProperty("mode").GetString());
            Assert.Equal(JsonValueKind.Null, start.GetProperty("mail").GetProperty("installed").ValueKind);
            Assert.False(start.GetProperty("signup").GetProperty("available").GetBoolean());
            var version = start.GetProperty("mail").GetProperty("version").GetString()!;
            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Put, InstallationAt("/mail"), new { version, mode = "installed" }), HttpStatusCode.BadRequest, "invalid_request", "mode");

            // What the server refuses is not saved, and says so.
            mail.Answers["RCPT"] = "550 5.1.1 No such user";
            var refused = await AsAsync(token, HttpMethod.Put, InstallationAt("/mail"), Own(version));
            var why = await BodyOfAsync(refused);
            await AssertRefusedAsync(refused, HttpStatusCode.Conflict, "mail_not_accepted");
            Assert.Equal("recipient_refused", why.GetProperty("reason").GetString());
            Assert.Equal("550 5.1.1 No such user", why.GetProperty("server_said").GetString());
            Assert.Equal("none", (await InstallationAsync(token)).GetProperty("mail").GetProperty("mode").GetString());
            mail.Answers.Clear();

            var saved = await AsAsync(token, HttpMethod.Put, InstallationAt("/mail"), Own(version));
            Assert.Equal(HttpStatusCode.OK, saved.StatusCode);
            var own = (await BodyOfAsync(saved)).GetProperty("mail").GetProperty("own");
            Assert.Equal("localhost", own.GetProperty("host").GetString());
            Assert.False(own.GetProperty("has_password").GetBoolean());
            Assert.Contains($"RCPT TO:<{address}>", mail.Heard);
            Assert.True((await BodyOfAsync(await AsAsync(token, HttpMethod.Get, PeopleAt("/organization")))).GetProperty("sends_mail").GetBoolean());

            // An invitation goes out by it now, and its link is not handed over.
            var sent = mail.Taken.Count;
            var invited = await BodyOfAsync(await AsAsync(token, HttpMethod.Post, PeopleAt("/invitations"), new { email = NewAddress() }));
            Assert.False(invited.TryGetProperty("accept_url", out _));
            Assert.Equal(sent + 1, mail.Taken.Count);

            // Connecting mail did not open sign-up; an administrator does, and turning mail off closes it for good.
            var settings = await InstallationAsync(token);
            var signup = settings.GetProperty("signup");
            Assert.Equal((true, "closed"), (signup.GetProperty("available").GetBoolean(), signup.GetProperty("signup_mode").GetString()));
            var open = await AsAsync(token, HttpMethod.Put, InstallationAt("/signup"), new
            {
                version = signup.GetProperty("version").GetString(), signup_mode = "domains", signup_approval = "admin", invite_scope = "any", allowed_domains = CompanyDomain, signup_contact = "",
            });
            Assert.Equal(HttpStatusCode.OK, open.StatusCode);
            signup = (await BodyOfAsync(open)).GetProperty("signup");
            Assert.Equal(("domains", "admin", "company.example"), (signup.GetProperty("signup_mode").GetString(), signup.GetProperty("signup_approval").GetString(), signup.GetProperty("allowed_domains")[0].GetString()));

            Assert.Equal(HttpStatusCode.OK, (await AsAsync(token, HttpMethod.Put, InstallationAt("/mail"), new { version = await VersionOfAsync(token, "mail"), mode = "none" })).StatusCode);
            Assert.False((await InstallationAsync(token)).GetProperty("signup").GetProperty("available").GetBoolean());
            Assert.Equal(HttpStatusCode.OK, (await AsAsync(token, HttpMethod.Put, InstallationAt("/mail"), Own(await VersionOfAsync(token, "mail")))).StatusCode);
            signup = (await InstallationAsync(token)).GetProperty("signup");
            Assert.Equal((true, "closed"), (signup.GetProperty("available").GetBoolean(), signup.GetProperty("signup_mode").GetString()));
            Assert.Equal("company.example", signup.GetProperty("allowed_domains")[0].GetString());

            // Who changed what is recorded, and a refused try.
            using var scope = server.Services.CreateScope();
            var entries = await scope.ServiceProvider.GetRequiredService<AuthwayDbContext>().AuditLogs.Where(e => e.Action == "installation.mail_changed" && e.ActorId == Guid.Parse(id)).ToListAsync();
            Assert.Equal("recipient_refused", Assert.Single(entries, e => !e.Success).ErrorMsg);
            Assert.Contains(entries, e => e.Success && e.Details.Contains("\"host\"", StringComparison.Ordinal) && !e.Details.Contains("localhost", StringComparison.Ordinal));
        }
        finally
        {
            await ResetInstallationAsync(address);
        }
    }

    [Fact]
    public async Task Settings_Mail_IsNotSaved_ByWhoeverStoppedBeingAnAdministratorMeanwhile()
    {
        var (_, address, _, token) = await PersonOnTheirAccountScreenAsync(administrator: true);
        var (_, second, _, secondToken) = await PersonOnTheirAccountScreenAsync(administrator: true);
        await using var mail = new MailServer { BeforeTaking = () => MarkAdministratorAsync(address, false) };
        try
        {
            var version = await VersionOfAsync(token, "mail");
            await AssertRefusedAsync(
                await AsAsync(token, HttpMethod.Put, InstallationAt("/mail"), new { version, mode = "own", host = "localhost", port = mail.Port, encryption = "none", user = "", from = "no-reply@example.test" }),
                HttpStatusCode.Forbidden, "administrator_required");
            Assert.Single(mail.Taken);
            Assert.Equal((version, "none"), (await VersionOfAsync(secondToken, "mail"), (await InstallationAsync(secondToken)).GetProperty("mail").GetProperty("mode").GetString()));
        }
        finally
        {
            await ResetInstallationAsync(address, second);
        }
    }

    [Fact]
    public async Task Settings_Mail_APasswordStaysWithItsServer()
    {
        var (_, address, _, token) = await PersonOnTheirAccountScreenAsync(administrator: true);
        using var certificate = MailServer.SelfSigned();
        await using var mail = new MailServer { Certificate = certificate, Offers = ["AUTH PLAIN"] };
        try
        {
            using (var scope = server.Services.CreateScope())
            {
                var kept = scope.ServiceProvider.GetRequiredService<MailConnections>()
                    .Sealed(new MailConnection("localhost", mail.Port, MailEncryption.StartTls, "authway", "correct horse", new System.Net.Mail.MailAddress("no-reply@example.test")));
                Assert.DoesNotContain("correct horse", kept, StringComparison.Ordinal);
                await scope.ServiceProvider.GetRequiredService<InstallationSettings>().SetMailAsync(kept);
            }

            var answer = await AsAsync(token, HttpMethod.Get, InstallationAt());
            Assert.DoesNotContain("correct horse", await answer.Content.ReadAsStringAsync(), StringComparison.Ordinal);
            var shown = (await BodyOfAsync(answer)).GetProperty("mail");
            Assert.True(shown.GetProperty("own").GetProperty("has_password").GetBoolean());
            var version = shown.GetProperty("version").GetString();

            Task<HttpResponseMessage> SaveAsync(string host = "localhost", int? port = null, string encryption = "starttls", string user = "authway", string? password = null) =>
                AsAsync(token, HttpMethod.Put, InstallationAt("/mail"), new { version, mode = "own", host, port = port ?? mail.Port, encryption, user, password, from = "no-reply@example.test" });

            await AssertRefusedAsync(await SaveAsync(host: "127.0.0.1"), HttpStatusCode.BadRequest, "password_required", "password");
            await AssertRefusedAsync(await SaveAsync(port: mail.Port == 2525 ? 2526 : 2525), HttpStatusCode.BadRequest, "password_required", "password");
            await AssertRefusedAsync(await SaveAsync(encryption: "tls"), HttpStatusCode.BadRequest, "password_required", "password");
            await AssertRefusedAsync(await SaveAsync(user: "another"), HttpStatusCode.BadRequest, "password_required", "password");
            await AssertRefusedAsync(await SaveAsync(encryption: "none", password: "correct horse"), HttpStatusCode.BadRequest, "encryption_required", "encryption");
            Assert.Empty(mail.Heard);

            // For the same server and user it is the one kept; this one's certificate nobody vouches for, so it is not said.
            var refused = await SaveAsync();
            Assert.Equal("certificate_invalid", (await BodyOfAsync(refused)).GetProperty("reason").GetString());
            Assert.DoesNotContain(mail.Heard, l => l.Contains("AUTH", StringComparison.Ordinal));
            Assert.Equal(version, await VersionOfAsync(token, "mail"));
        }
        finally
        {
            await ResetInstallationAsync(address);
        }
    }

    [Fact]
    public async Task Settings_Mail_TheInstallersConnection_IsShownByItsSenderAlone()
    {
        var (_, address, _, token) = await PersonOnTheirAccountScreenAsync(administrator: true);
        await using var mail = new MailServer();
        var installed = server.CreateClientWith(new Dictionary<string, string?>
        {
            ["Authway:Mail:Smtp:Host"] = "localhost",
            ["Authway:Mail:Smtp:Port"] = mail.Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["Authway:Mail:Smtp:User"] = "relay-user",
            ["Authway:Mail:From"] = "Authway <installed@example.test>",
            ["Authway:Limits:MailTriesPer15Minutes"] = "2",
        });
        try
        {
            var answer = await (await CallAsync(installed, token, HttpMethod.Get, InstallationAt())).Content.ReadAsStringAsync();
            Assert.DoesNotContain("relay-user", answer, StringComparison.Ordinal);
            var settings = JsonElement.Parse(answer).GetProperty("mail");
            Assert.Equal(("installed", "Authway <installed@example.test>"), (settings.GetProperty("mode").GetString(), settings.GetProperty("installed").GetProperty("from").GetString()));
            var version = settings.GetProperty("version").GetString();

            // The page's choice wins over the server's until it chooses that one again.
            var off = await BodyOfAsync(await CallAsync(installed, token, HttpMethod.Put, InstallationAt("/mail"), new { version, mode = "none" }));
            Assert.Equal("none", off.GetProperty("mail").GetProperty("mode").GetString());
            Assert.False((await BodyOfAsync(await CallAsync(installed, token, HttpMethod.Get, PeopleAt("/organization")))).GetProperty("sends_mail").GetBoolean());

            // A try that is refused counts as well.
            mail.Offers = ["AUTH PLAIN"];
            mail.Answers["AUTH"] = "535 5.7.8 No";
            version = off.GetProperty("mail").GetProperty("version").GetString();
            Assert.Equal("credentials_refused", (await BodyOfAsync(await CallAsync(installed, token, HttpMethod.Put, InstallationAt("/mail"), new { version, mode = "installed" }))).GetProperty("reason").GetString());
            mail.Answers.Clear();
            var back = await CallAsync(installed, token, HttpMethod.Put, InstallationAt("/mail"), new { version, mode = "installed" });
            Assert.Equal(HttpStatusCode.OK, back.StatusCode);
            version = (await BodyOfAsync(back)).GetProperty("mail").GetProperty("version").GetString();
            await AssertRefusedAsync(await CallAsync(installed, token, HttpMethod.Put, InstallationAt("/mail"), new { version, mode = "installed" }), HttpStatusCode.TooManyRequests, "too_many_requests");
        }
        finally
        {
            await ResetInstallationAsync(address);
        }
    }

    [Fact]
    public async Task Settings_Signup_TakesOnlyCompanyDomains_AndOnlyWithMail()
    {
        var (_, address, _, token) = await PersonOnTheirAccountScreenAsync(administrator: true);
        try
        {
            var version = await VersionOfAsync(token, "signup");
            Task<HttpResponseMessage> SaveAsync(string mode = "closed", string scope = "any", string contact = "", params string[] domains) =>
                AsAsync(token, HttpMethod.Put, InstallationAt("/signup"), new { version, signup_mode = mode, signup_approval = "auto", invite_scope = scope, allowed_domains = domains, signup_contact = contact });

            var open = await SaveAsync(domains: ["company.example", "GMAIL.com"]);
            Assert.Equal("gmail.com", (await BodyOfAsync(open)).GetProperty("domain").GetString());
            await AssertRefusedAsync(open, HttpStatusCode.BadRequest, "public_mail_domain", "allowed_domains");
            await AssertRefusedAsync(await SaveAsync(domains: ["not a domain"]), HttpStatusCode.BadRequest, "invalid_request", "allowed_domains");
            await AssertRefusedAsync(await SaveAsync(scope: "domains"), HttpStatusCode.BadRequest, "domain_required", "allowed_domains");
            await AssertRefusedAsync(await SaveAsync(mode: "domains"), HttpStatusCode.BadRequest, "domain_required", "allowed_domains");
            await AssertRefusedAsync(await SaveAsync(mode: "domains", domains: ["company.example"]), HttpStatusCode.Conflict, "mail_required", "signup_mode");
            await AssertRefusedAsync(await SaveAsync(contact: "two\nlines"), HttpStatusCode.BadRequest, "invalid_request", "signup_contact");

            var saved = await SaveAsync(scope: "domains", contact: "총무팀 내선 1234", domains: ["company.example"]);
            Assert.Equal(HttpStatusCode.OK, saved.StatusCode);
            var signup = (await BodyOfAsync(saved)).GetProperty("signup");
            Assert.Equal(("closed", "domains", "총무팀 내선 1234"), (signup.GetProperty("signup_mode").GetString(), signup.GetProperty("invite_scope").GetString(), signup.GetProperty("signup_contact").GetString()));
            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Post, PeopleAt("/invitations"), new { email = NewAddress() }), HttpStatusCode.BadRequest, "email_domain_not_allowed", "email");
        }
        finally
        {
            await ResetInstallationAsync(address);
        }
    }

    [Fact]
    public async Task ARecoveryLink_LetsThePersonBackIn_AndTakesAwayEveryOtherWay()
    {
        var (_, administrator, administratorId, token) = await PersonOnTheirAccountScreenAsync(administrator: true);
        var (application, address, id, personToken) = await PersonOnTheirAccountScreenAsync();
        try
        {
            using (var scope = server.Services.CreateScope())
            {
                await scope.ServiceProvider.GetRequiredService<AuthwayDbContext>().Users.Where(u => u.Email == address).ExecuteUpdateAsync(set => set.SetProperty(u => u.EmailConfirmed, true));
            }

            await AddStoredPasskeyAsync(address, [7, .. Guid.NewGuid().ToByteArray()]);
            async Task<string> MakeAsync()
            {
                var made = await AsAsync(token, HttpMethod.Post, PeopleAt($"/{id}/recovery-link"));
                Assert.Equal(HttpStatusCode.Created, made.StatusCode);
                var body = await BodyOfAsync(made);
                Assert.InRange(body.GetProperty("expires_at").GetDateTimeOffset(), DateTimeOffset.UtcNow.AddHours(23), DateTimeOffset.UtcNow.AddHours(25));
                return TokenOf(body.GetProperty("url").GetString()!);
            }

            // The newer replaces the earlier, and nothing changes until it is used — but the person sees that it was made.
            var earlier = await MakeAsync();
            var link = await MakeAsync();
            await AssertRefusedAsync(await server.Client.GetAsync(ResetCheck(earlier)), HttpStatusCode.BadRequest, "token_expired");
            Assert.True((await BodyOfAsync(await server.Client.GetAsync(ResetCheck(link)))).GetProperty("recovery").GetBoolean());
            var profile = await BodyOfAsync(await AsAsync(personToken, HttpMethod.Get, OwnProfile));
            Assert.Equal(JsonValueKind.Null, profile.GetProperty("recovery_link").GetProperty("used_at").ValueKind);
            Assert.Equal("Person Under Test", profile.GetProperty("recovery_link").GetProperty("made_by").GetString());
            var elsewhere = (await SignInTokensAsync(application, address)).GetProperty("access_token").GetString()!;
            Assert.False((await BodyOfAsync(await AsAsync(elsewhere, HttpMethod.Get, OwnProfile))).TryGetProperty("recovery_link", out _));
            Assert.True(await PasswordWorksAsync(address, Password));

            Assert.Equal(HttpStatusCode.OK, (await server.Client.PostAsJsonAsync(ResetPassword, new { token = link, new_password = NewPassword })).StatusCode);
            await AssertRefusedAsync(await server.Client.PostAsJsonAsync(ResetPassword, new { token = link, new_password = NewPassword }), HttpStatusCode.BadRequest, "token_expired");
            Assert.True(await PasswordWorksAsync(address, NewPassword));
            await AssertRefusedAsync(await AsAsync(personToken, HttpMethod.Get, OwnProfile), HttpStatusCode.Unauthorized, "unauthorized");
            await AssertAuditedAsync("user.recovery_link_created", id);
            await AssertAuditedAsync("user.recovered", id);

            using var after = server.Services.CreateScope();
            var db = after.ServiceProvider.GetRequiredService<AuthwayDbContext>();
            Assert.False((await db.Users.AsNoTracking().SingleAsync(u => u.Email == address)).EmailConfirmed);
            Assert.False(await db.Passkeys.AnyAsync(p => p.UserId == Guid.Parse(id)));
            Assert.True(await db.AuditLogs.AnyAsync(e => e.Action == "user.recovery_link_created" && e.ResourceId == id && e.ActorId == Guid.Parse(administratorId)));

            // What the person is shown is the newest link, not the one that was used. A name too long to keep gives way to the address.
            var renamed = await AdminClient(AdminKey).PutAsJsonAsync(new Uri($"/api/v1/users/{administratorId}", UriKind.Relative), new { name = new string('가', 400) });
            Assert.Equal(HttpStatusCode.OK, renamed.StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await server.Client.PostAsJsonAsync(ResetPassword, new { token = await MakeAsync(), new_password = Password })).StatusCode);
            await MakeAsync();
            personToken = await AccountScreenTokenAsync(application, address);
            profile = await BodyOfAsync(await AsAsync(personToken, HttpMethod.Get, OwnProfile));
            Assert.Equal(JsonValueKind.Null, profile.GetProperty("recovery_link").GetProperty("used_at").ValueKind);
            Assert.Equal(administrator, profile.GetProperty("recovery_link").GetProperty("made_by").GetString());
        }
        finally
        {
            await ResetInstallationAsync(administrator);
        }
    }

    private sealed class Stopped : TimeProvider
    {
        public DateTimeOffset At { get; set; }

        public override DateTimeOffset GetUtcNow() => At;
    }

    [Fact]
    public async Task ARecoveryLink_EndsWithWhatItStoodOn()
    {
        var (_, administrator, administratorId, token) = await PersonOnTheirAccountScreenAsync(administrator: true);
        var (_, second, secondId, secondToken) = await PersonOnTheirAccountScreenAsync(administrator: true);
        var (_, address, id, _) = await PersonOnTheirAccountScreenAsync();
        await using var mail = new MailServer();
        async Task<string> MakeAsync(string by) =>
            TokenOf((await BodyOfAsync(await AsAsync(by, HttpMethod.Post, PeopleAt($"/{id}/recovery-link")))).GetProperty("url").GetString()!);

        // Whoever answers to a link as it ends may have read the clock just before.
        var clock = new Stopped();
        var before = server.CreateClientWith(new Dictionary<string, string?>(), services => services.Replace(ServiceDescriptor.Singleton<TimeProvider>(clock)));
        async Task AssertEndedAsync(string link)
        {
            await AssertRefusedAsync(await before.GetAsync(ResetCheck(link)), HttpStatusCode.BadRequest, "token_expired");
            await AssertRefusedAsync(await server.Client.GetAsync(ResetCheck(link)), HttpStatusCode.BadRequest, "token_expired");
            await AssertRefusedAsync(await server.Client.PostAsJsonAsync(ResetPassword, new { token = link, new_password = NewPassword }), HttpStatusCode.BadRequest, "token_expired");
        }

        try
        {
            // Suspended, by another administrator or with the administration key: lifting it brings no link back.
            var link = await MakeAsync(secondToken);
            clock.At = DateTimeOffset.UtcNow;
            foreach (var active in new[] { false, true })
            {
                Assert.Equal(HttpStatusCode.OK, (await AsAsync(token, HttpMethod.Put, PeopleAt($"/{secondId}"), new { active })).StatusCode);
                await AssertEndedAsync(link);
            }

            link = await MakeAsync(token);
            clock.At = DateTimeOffset.UtcNow;
            foreach (var active in new[] { false, true })
            {
                Assert.Equal(HttpStatusCode.OK, (await AdminClient(AdminKey).PutAsJsonAsync(new Uri($"/api/v1/users/{administratorId}", UriKind.Relative), new { active })).StatusCode);
                await AssertEndedAsync(link);
            }

            // Mail that is sent takes its place, and goes on doing so when it is turned off again.
            var third = await PersonOnTheirAccountScreenAsync(administrator: true);
            administrator = third.Address;
            link = await MakeAsync(third.Token);
            clock.At = DateTimeOffset.UtcNow;
            Assert.Equal(HttpStatusCode.OK, (await server.Client.GetAsync(ResetCheck(link))).StatusCode);
            var mailing = server.CreateClientWith(new Dictionary<string, string?>(), services => services.Replace(ServiceDescriptor.Singleton<IMailSender>(new MailRecorder())));
            await AssertRefusedAsync(await mailing.GetAsync(ResetCheck(link)), HttpStatusCode.BadRequest, "token_expired");
            Assert.Equal(HttpStatusCode.OK, (await AsAsync(third.Token, HttpMethod.Put, InstallationAt("/mail"), new
            {
                version = await VersionOfAsync(third.Token, "mail"), mode = "own", host = "localhost", port = mail.Port, encryption = "none", user = "", from = "no-reply@example.test",
            })).StatusCode);
            await AssertEndedAsync(link);
            Assert.Equal(HttpStatusCode.OK, (await AsAsync(third.Token, HttpMethod.Put, InstallationAt("/mail"), new { version = await VersionOfAsync(third.Token, "mail"), mode = "none" })).StatusCode);
            await AssertEndedAsync(link);
            Assert.True(await PasswordWorksAsync(address, Password));
        }
        finally
        {
            using (var scope = server.Services.CreateScope())
            {
                await scope.ServiceProvider.GetRequiredService<AuthwayDbContext>().Users.Where(u => u.Id == Guid.Parse(administratorId)).ExecuteUpdateAsync(set => set.SetProperty(u => u.Administrator, false));
            }

            await ResetInstallationAsync(administrator, second);
        }
    }

    [Fact]
    public async Task ARecoveryLink_IsMadeOnlyWhereNoMailIsSent_ByAnAdministratorJustSignedIn()
    {
        var (_, administrator, administratorId, token) = await PersonOnTheirAccountScreenAsync(administrator: true);
        var (_, second, secondId, secondToken) = await PersonOnTheirAccountScreenAsync(administrator: true);
        var (_, _, id, personToken) = await PersonOnTheirAccountScreenAsync();
        Uri At(string person) => PeopleAt($"/{person}/recovery-link");
        try
        {
            await AssertRefusedAsync(await AsAsync(personToken, HttpMethod.Post, At(id)), HttpStatusCode.Forbidden, "people_manager_required");
            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Post, At(administratorId)), HttpStatusCode.Conflict, "own_account");
            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Post, At(Guid.NewGuid().ToString())), HttpStatusCode.NotFound, "not_found");

            var mailing = server.CreateClientWith(new Dictionary<string, string?>(), services => services.Replace(ServiceDescriptor.Singleton<IMailSender>(new MailRecorder())));
            await AssertRefusedAsync(await CallAsync(mailing, token, HttpMethod.Post, At(id)), HttpStatusCode.Conflict, "mail_available");

            var later = server.CreateClientWith(new Dictionary<string, string?>(), services => services.Replace(ServiceDescriptor.Singleton<TimeProvider>(new Later(TimeSpan.FromMinutes(11)))));
            foreach (var (method, uri, body) in new (HttpMethod, Uri, object?)[]
            {
                (HttpMethod.Post, At(id), null),
                (HttpMethod.Put, InstallationAt("/mail"), new { mode = "none" }),
                (HttpMethod.Put, PeopleAt($"/{id}"), new { administrator = true }),
            })
            {
                await AssertRefusedAsync(await CallAsync(later, token, method, uri, body), HttpStatusCode.Unauthorized, "insufficient_user_authentication");
            }

            // The links an administrator made end with the mark, and with a password the person chose meanwhile.
            var made = TokenOf((await BodyOfAsync(await AsAsync(secondToken, HttpMethod.Post, At(id)))).GetProperty("url").GetString()!);
            Assert.Equal(HttpStatusCode.OK, (await AsAsync(token, HttpMethod.Put, PeopleAt($"/{secondId}"), new { administrator = false })).StatusCode);
            await AssertRefusedAsync(await server.Client.GetAsync(ResetCheck(made)), HttpStatusCode.BadRequest, "token_expired");

            made = TokenOf((await BodyOfAsync(await AsAsync(token, HttpMethod.Post, At(id)))).GetProperty("url").GetString()!);
            Assert.Equal(HttpStatusCode.OK, (await AsAsync(personToken, HttpMethod.Post, new Uri("/api/v1/users/password", UriKind.Relative), new { current_password = Password, new_password = NewPassword })).StatusCode);
            await AssertRefusedAsync(await server.Client.GetAsync(ResetCheck(made)), HttpStatusCode.BadRequest, "token_expired");
        }
        finally
        {
            await ResetInstallationAsync(administrator, second);
        }
    }
}
