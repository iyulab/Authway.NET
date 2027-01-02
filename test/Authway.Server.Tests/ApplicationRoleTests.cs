using System.Data.Common;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Authway.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;

namespace Authway.Server.Tests;

/// <summary>
/// The roles applications declare, who has them, and asking whether somebody may. What each call answers is held to the
/// contract by the shared conformance scenarios; here is what they cannot see.
/// </summary>
public abstract partial class ServerTests
{
    private const string AskingForRoles = "openid email offline_access roles";

    private static readonly Uri OwnRoles = new("/api/v1/application/roles", UriKind.Relative);

    private static readonly object[] EditorAndViewer =
    [
        new { key = "editor", permissions = new[] { new { resource = "order", action = "write" } } },
        new { key = "viewer" },
    ];

    private static Uri ApplicationsAt(string path = "") => new($"/api/v1/applications{path}", UriKind.Relative);

    /// <summary>An application that declares an editor and a viewer, with the clients named by their <c>client_id</c>.</summary>
    private async Task<string> NewApplicationAsync(HttpClient admin, string[]? audience = null, params string[] clients)
    {
        var made = await admin.PostAsJsonAsync(ApplicationsAt(), new { name = $"Shop {Guid.NewGuid():N}", audience = audience ?? [] });
        Assert.True(made.StatusCode == HttpStatusCode.Created, await made.Content.ReadAsStringAsync());
        var id = (await BodyOfAsync(made)).GetProperty("id").GetString()!;
        Assert.Equal(HttpStatusCode.OK, (await DeclareAsync(admin, id, EditorAndViewer)).StatusCode);
        foreach (var client in clients)
        {
            Assert.Equal(HttpStatusCode.NoContent, (await admin.PutAsync(ApplicationsAt($"/{id}/clients/{await ApplicationIdAsync(client)}"), null)).StatusCode);
        }

        return id;
    }

    private static Task<HttpResponseMessage> DeclareAsync(HttpClient admin, string application, params object[] roles) =>
        admin.PutAsJsonAsync(ApplicationsAt($"/{application}/roles"), new { roles });

    private static Uri RoleOf(string application, string role, string person) => ApplicationsAt($"/{application}/roles/{role}/users/{person}");

    private static async Task GiveAsync(HttpClient admin, string application, string role, string person) =>
        Assert.Equal(HttpStatusCode.NoContent, (await admin.PutAsync(RoleOf(application, role, person), null)).StatusCode);

    private static async Task<int> CountAsync(HttpClient admin, string application, string member) =>
        (await BodyOfAsync(await admin.GetAsync(ApplicationsAt($"/{application}")))).GetProperty(member).GetInt32();

    private static async Task<int> AssignedAsync(HttpClient admin, string application) =>
        (await BodyOfAsync(await admin.GetAsync(ApplicationsAt($"/{application}/assignments")))).GetProperty("total").GetInt32();

    private static string[] RolesIn(JsonElement tokens, string token) =>
        [.. Claims(tokens.GetProperty(token).GetString()!).GetProperty("roles").EnumerateArray().Select(r => r.GetString()!)];

    private static AuthenticationHeaderValue Basic(string clientId, string secret) =>
        new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Uri.EscapeDataString(clientId)}:{Uri.EscapeDataString(secret)}")));

    /// <summary>Asks as the backend whether the person may write an order: null when they may, else why not.</summary>
    private static async Task<string?> WhyNotAsync(HttpClient installation, (string ClientId, string Secret) backend, string person)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("/access/v1/evaluation", UriKind.Relative))
        {
            Content = JsonContent.Create(new { subject = new { type = "user", id = person }, action = new { name = "write" }, resource = new { type = "order", id = "1" } }),
        };
        request.Headers.Authorization = Basic(backend.ClientId, backend.Secret);
        var response = await installation.SendAsync(request);
        Assert.True(response.StatusCode == HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        var answer = await BodyOfAsync(response);
        return answer.GetProperty("decision").GetBoolean() ? null : answer.GetProperty("context").GetProperty("reason").GetString();
    }

    [Fact]
    public async Task Roles_GoWithTheAccountTheGroupTheClientAndTheApplication()
    {
        var admin = AdminClient(AdminKey);
        var (client, address) = await RegisterApplicationAndPersonAsync();
        var application = await NewApplicationAsync(admin, null, client);
        var person = await PersonIdAsync(address);
        var group = (await BodyOfAsync(await admin.PostAsJsonAsync(new Uri("/api/v1/groups", UriKind.Relative), new { name = $"Editors {Guid.NewGuid():N}" }))).GetProperty("id").GetString()!;
        await GiveAsync(admin, application, "editor", person);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.PutAsync(ApplicationsAt($"/{application}/roles/editor/groups/{group}"), null)).StatusCode);
        Assert.Equal(2, await AssignedAsync(admin, application));

        Assert.True((await admin.DeleteAsync(UserAt(person))).IsSuccessStatusCode);
        Assert.Equal(1, await AssignedAsync(admin, application));
        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync(new Uri($"/api/v1/groups/{group}", UriKind.Relative))).StatusCode);
        Assert.Equal(0, await AssignedAsync(admin, application));
        // Nobody has it any more, so it can be left out.
        Assert.Equal(HttpStatusCode.OK, (await DeclareAsync(admin, application, new { key = "viewer" })).StatusCode);

        Assert.True((await admin.DeleteAsync(ClientAt(await ApplicationIdAsync(client)))).IsSuccessStatusCode);
        Assert.Equal(0, await CountAsync(admin, application, "client_count"));

        // An application that goes takes its roles and who has them; its clients and the people stay.
        var (kept, colleague) = await RegisterApplicationAndPersonAsync();
        var audience = new[] { $"https://{Guid.NewGuid():N}.example.test" };
        var other = await NewApplicationAsync(admin, audience, kept);
        await GiveAsync(admin, other, "viewer", await PersonIdAsync(colleague));
        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync(ApplicationsAt($"/{other}"))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync(ApplicationsAt($"/{other}/roles"))).StatusCode);
        var held = await BodyOfAsync(await admin.GetAsync(new Uri($"/api/v1/users/{await PersonIdAsync(colleague)}/roles", UriKind.Relative)));
        Assert.Equal(0, held.GetProperty("applications").GetArrayLength());
        await NewApplicationAsync(admin, audience, kept);
    }

    [Fact]
    public async Task Roles_TheCaseOfAKeyAndOfAResourceServerCounts()
    {
        var admin = AdminClient(AdminKey);
        var (client, address) = await RegisterApplicationAndPersonAsync();
        var person = await PersonIdAsync(address);
        var name = Guid.NewGuid().ToString("N");
        var application = await NewApplicationAsync(admin, [$"api-{name}"], client);
        await NewApplicationAsync(admin, [$"API-{name}"]);

        await AssertRefusedAsync(await admin.PutAsync(RoleOf(application, "Editor", person), null), HttpStatusCode.NotFound, "not_found");
        await GiveAsync(admin, application, "editor", person);
        await AssertRefusedAsync(await DeclareAsync(admin, application, new { key = "Editor" }, new { key = "viewer" }), HttpStatusCode.Conflict, "role_assigned");
        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync(RoleOf(application, "editor", person))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await DeclareAsync(admin, application, new { key = "Editor" }, new { key = "viewer" })).StatusCode);
        await GiveAsync(admin, application, "Editor", person);

        await RegisterForResourceServersAsync(client, $"api-{name}");
        Assert.Equal(["Editor"], RolesIn(await SignInTokensAsync(client, address, AskingForRoles), "access_token"));
        // The other application's resource server.
        await RegisterForResourceServersAsync(client, $"API-{name}");
        var elsewhere = await SignInTokensAsync(client, address, AskingForRoles);
        Assert.Equal(["Editor"], RolesIn(elsewhere, "id_token"));
        Assert.False(Claims(elsewhere.GetProperty("access_token").GetString()!).TryGetProperty("roles", out _));
    }

    [Fact]
    public async Task Roles_GivingOneAndLeavingItOutAtOnce_TheSecondIsRefused()
    {
        var admin = AdminClient(AdminKey);
        var (_, address) = await RegisterApplicationAndPersonAsync();
        var person = await PersonIdAsync(address);
        var application = await NewApplicationAsync(admin);
        var id = Guid.Parse(application);

        var declared = await OvertakenAsync(() => DeclareAsync(admin, application, new { key = "viewer" }), async db =>
        {
            db.RoleAssignments.Add(new RoleAssignment { Id = Guid.NewGuid(), ApplicationId = id, RoleKey = "editor", UserId = Guid.Parse(person), AssignedAt = DateTimeOffset.UtcNow });
            await db.SaveChangesAsync();
        });
        await AssertRefusedAsync(declared, HttpStatusCode.Conflict, "role_assigned");
        Assert.Equal(2, await CountAsync(admin, application, "role_count"));

        var given = await OvertakenAsync(() => admin.PutAsync(RoleOf(application, "viewer", person), null),
            db => db.ApplicationRoles.Where(r => r.ApplicationId == id && r.Key == "viewer").ExecuteDeleteAsync());
        await AssertRefusedAsync(given, HttpStatusCode.NotFound, "not_found");
        Assert.Equal(1, await AssignedAsync(admin, application));
    }

    [Fact]
    public async Task Roles_AnAccountDeletedWhileItIsGivenOne_IsAnsweredAsNoAccount()
    {
        var admin = AdminClient(AdminKey);
        var (_, address) = await RegisterApplicationAndPersonAsync();
        var person = await PersonIdAsync(address);
        var application = await NewApplicationAsync(admin);
        var given = await WithDatabaseAsync(async db =>
        {
            // Deleting an account does not wait for the changes of the directory, nor they for it.
            await using var transaction = await db.Database.BeginTransactionAsync();
            await db.Users.Where(u => u.Id == Guid.Parse(person)).ExecuteDeleteAsync();
            var answer = admin.PutAsync(RoleOf(application, "editor", person), null);
            await Task.Delay(1500);
            await transaction.CommitAsync();
            return await answer;
        });
        await AssertRefusedAsync(given, HttpStatusCode.NotFound, "not_found");
        Assert.Equal(0, await AssignedAsync(admin, application));
    }

    [Fact]
    public async Task Roles_OneRoleGivenManyTimesAtOnce_IsGivenOnce()
    {
        var admin = AdminClient(AdminKey);
        var (_, address) = await RegisterApplicationAndPersonAsync();
        var person = await PersonIdAsync(address);
        var application = await NewApplicationAsync(admin);
        await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => GiveAsync(admin, application, "editor", person)));
        Assert.Equal(1, await AssignedAsync(admin, application));
    }

    [Theory]
    [InlineData("""{"roles":[{"key":"a","key":"b"}]}""", null)]
    [InlineData("""{"roles":[{"key":"a"}],"more":1}""", "more")]
    [InlineData("""{"roles":[{"key":"a","permissions":[{"resource":"o","action":"r","when":{"max_age":null}}]}]}""", "roles[0].permissions[0].when.max_age")]
    [InlineData("""{"roles":[{"key":"a","permissions":[{"resource":"o","action":"r","when":{"account_kind":""}}]}]}""", "roles[0].permissions[0].when.account_kind")]
    [InlineData("""{"roles":[{"key":"a","permissions":[{"resource":"o","action":"r","when":{"mfa":"yes"}}]}]}""", "roles[0].permissions[0].when.mfa")]
    [InlineData("""{"roles":[{"key":"a\n"}]}""", "roles[0].key")]
    [InlineData("""{"roles":[{"key":"\ud800"}]}""", null)]
    [InlineData("""{"roles":[{"key":"a","name":"\ud800"}]}""", null)]
    [InlineData("""{"roles":[{"key":"a","\ud800":1}]}""", null)]
    [InlineData("""{"\ud800":1,"roles":[]}""", null)]
    public async Task Roles_ADeclarationThatCouldBeReadTwoWays_IsRefused(string declaration, string? field)
    {
        var admin = AdminClient(AdminKey);
        var application = await NewApplicationAsync(admin);
        using var content = new StringContent(declaration, Encoding.UTF8, "application/json");
        await AssertRefusedAsync(await admin.PutAsync(ApplicationsAt($"/{application}/roles"), content), HttpStatusCode.BadRequest, "invalid_request", field);
        Assert.Equal(2, await CountAsync(admin, application, "role_count"));
    }

    [Fact]
    public async Task Roles_APeopleManagerPutsNobodyInAGroupThatCarriesOne()
    {
        var admin = AdminClient(AdminKey);
        Task<HttpResponseMessage> LetAsync(bool edit) => admin.PutAsJsonAsync(TheTenant, new { settings = new { people_managers_edit_groups = edit } });
        var application = await NewApplicationAsync(admin);
        var group = (await BodyOfAsync(await admin.PostAsJsonAsync(new Uri("/api/v1/groups", UriKind.Relative), new { name = $"Editors {Guid.NewGuid():N}" }))).GetProperty("id").GetString()!;
        Assert.Equal(HttpStatusCode.NoContent, (await admin.PutAsync(ApplicationsAt($"/{application}/roles/editor/groups/{group}"), null)).StatusCode);
        var (_, address, token) = await ManagerAsync();
        var person = await PersonIdAsync(address);
        var member = PeopleAt($"/{person}/groups/{group}");
        try
        {
            Assert.Equal(HttpStatusCode.OK, (await LetAsync(true)).StatusCode);
            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Put, member), HttpStatusCode.Forbidden, "group_carries_roles");

            // Out is no way to a role.
            Assert.Equal(HttpStatusCode.NoContent, (await admin.PutAsync(new Uri($"/api/v1/groups/{group}/members/{person}", UriKind.Relative), null)).StatusCode);
            Assert.Equal(HttpStatusCode.NoContent, (await AsAsync(token, HttpMethod.Delete, member)).StatusCode);

            // Opened by who may give the role, and by no role that is given later.
            Task<HttpResponseMessage> GiveItAsync(string role, string? body) => admin.PutAsync(ApplicationsAt($"/{application}/roles/{role}/groups/{group}"), body is null ? null : new StringContent(body, Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.NoContent, (await GiveItAsync("editor", """{"managers_may_add":true}""")).StatusCode);
            Assert.Equal(HttpStatusCode.NoContent, (await GiveItAsync("editor", null)).StatusCode);
            Assert.Equal(HttpStatusCode.NoContent, (await AsAsync(token, HttpMethod.Put, member)).StatusCode);
            Assert.True((await BodyOfAsync(await admin.GetAsync(ApplicationsAt($"/{application}/assignments")))).GetProperty("assignments")[0].GetProperty("managers_may_add").GetBoolean());
            Assert.Equal(HttpStatusCode.NoContent, (await GiveItAsync("viewer", "{}")).StatusCode);
            Assert.Equal(HttpStatusCode.NoContent, (await AsAsync(token, HttpMethod.Delete, member)).StatusCode);
            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Put, member), HttpStatusCode.Forbidden, "group_carries_roles");
            await AssertRefusedAsync(await GiveItAsync("viewer", """{"managers_may_add":null}"""), HttpStatusCode.BadRequest, "invalid_request", "managers_may_add");
            var changes = (await BodyOfAsync(await admin.GetAsync(new Uri("/api/v1/audit/logs?action=role.managers_may_add_changed", UriKind.Relative)))).GetProperty("logs");
            Assert.Single(changes.EnumerateArray(), l => l.GetProperty("resource_id").GetString() == application);
        }
        finally
        {
            await LetAsync(false);
            await MarkAsync(address, false);
        }
    }

    /// <summary>While it is on, no role can be read.</summary>
    private sealed class RolesOutOfReach : DbCommandInterceptor
    {
        public bool On { get; set; }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(DbCommand command, CommandEventData eventData, InterceptionResult<DbDataReader> result, CancellationToken cancellationToken = default) =>
            On && command.CommandText.Contains("role_assignments", StringComparison.Ordinal) ? throw new TimeoutException("The database does not answer.") : ValueTask.FromResult(result);
    }

    [Fact]
    public async Task Roles_WhenTheyCannotBeRead_NoTokenIsIssued_AndTheRefreshTokenIsNotSpent()
    {
        var outOfReach = new RolesOutOfReach();
        var installation = server.CreateClientWith(
            new Dictionary<string, string?> { ["Authway:Admin:ApiKey"] = AdminKey },
            services => services.ConfigureDbContext<AuthwayDbContext>(options => options.AddInterceptors(outOfReach)));
        var admin = AdminClient(AdminKey);
        var (client, address) = await RegisterApplicationAndPersonAsync();
        var backend = await RegisterMachineAsync(admin);
        var application = await NewApplicationAsync(admin, null, client, backend.ClientId);
        await GiveAsync(admin, application, "editor", await PersonIdAsync(address));
        var tokens = await SignInTokensAsync(client, address, AskingForRoles);

        Task<HttpResponseMessage> RenewAsync() => installation.PostAsync(new Uri("/connect/token", UriKind.Relative), new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = client,
            ["refresh_token"] = tokens.GetProperty("refresh_token").GetString()!,
        }));
        outOfReach.On = true;
        Assert.Equal(HttpStatusCode.InternalServerError, (await RenewAsync()).StatusCode);

        // Neither is a question answered: the caller takes it for no.
        using var question = new HttpRequestMessage(HttpMethod.Post, new Uri("/access/v1/evaluation", UriKind.Relative))
        {
            Content = JsonContent.Create(new { subject = new { type = "user", id = await PersonIdAsync(address) }, action = new { name = "write" }, resource = new { type = "order", id = "1" } }),
        };
        question.Headers.Authorization = Basic(backend.ClientId, backend.Secret);
        await AssertRefusedAsync(await installation.SendAsync(question), HttpStatusCode.InternalServerError, "internal_server_error");

        outOfReach.On = false;
        var renewed = await RenewAsync();
        Assert.Equal(HttpStatusCode.OK, renewed.StatusCode);
        Assert.Equal(["editor"], RolesIn(await BodyOfAsync(renewed), "id_token"));
    }

    [Fact]
    public async Task Roles_AProgramsTokenSaysThem_AndNoneOnceItsKindOfAccountIsOff()
    {
        var admin = AdminClient(AdminKey);
        Task<HttpResponseMessage> AllowAsync(bool programs) => admin.PutAsJsonAsync(TheTenant, new { settings = new { automation_accounts = programs } });
        Assert.Equal(HttpStatusCode.OK, (await AllowAsync(true)).StatusCode);
        var client = await RegisterApplicationAsync();
        var backend = await RegisterMachineAsync(admin);
        var application = await NewApplicationAsync(admin, null, client, backend.ClientId);
        var made = await BodyOfAsync(await admin.PostAsJsonAsync(Users, new { email = $"{Guid.NewGuid():N}@example.com", name = "A program", account_kind = "automation" }));
        var program = made.GetProperty("user").GetProperty("id").GetString()!;
        await GiveAsync(admin, application, "editor", program);

        async Task<HttpResponseMessage> TokenOfAsync()
        {
            var ticket = await BodyOfAsync(await admin.PostAsJsonAsync(new Uri($"/api/v1/users/{program}/sign-in-tickets", UriKind.Relative), new { client_id = client }));
            return await GrantAsync(TokenExchange, client, ("subject_token", ticket.GetProperty("ticket").GetString()!), ("subject_token_type", SignInTicketType), ("scope", "openid roles"));
        }

        var token = await BodyOfAsync(await TokenOfAsync());
        Assert.Equal(["editor"], RolesIn(token, "access_token"));
        Assert.Null(await WhyNotAsync(server.Client, (backend.ClientId, backend.Secret), program));
        try
        {
            Assert.Equal(HttpStatusCode.OK, (await AllowAsync(false)).StatusCode);
            Assert.Equal("not_permitted", await WhyNotAsync(server.Client, (backend.ClientId, backend.Secret), program));
            Assert.Equal(HttpStatusCode.Unauthorized, (await UserInfoAsync(token.GetProperty("access_token").GetString()!)).StatusCode);
        }
        finally
        {
            await AllowAsync(true);
        }
    }

    [Fact]
    public async Task Roles_AllowNothingToWhomNoTokenWouldBeIssued()
    {
        var installation = WithTestAccounts();
        var admin = AdminClient(AdminKey);
        var machine = await RegisterMachineAsync(admin);
        var backend = (machine.ClientId, machine.Secret);
        var application = await NewApplicationAsync(admin, null, machine.ClientId);

        // Served without the option, a test account is nobody.
        var key = $"editor-{Guid.NewGuid().ToString("N")[..8]}";
        Assert.Equal(HttpStatusCode.OK, (await DescribeAsync(installation, key, new { name = "Eda Editor" })).StatusCode);
        var tester = await WithDatabaseAsync(db => db.TestAccounts.Where(t => t.Key == key).Select(t => t.UserId).SingleAsync());
        await GiveAsync(admin, application, "editor", tester.ToString());
        Assert.Null(await WhyNotAsync(installation, backend, tester.ToString()));
        Assert.Equal("not_permitted", await WhyNotAsync(server.Client, backend, tester.ToString()));

        var (_, address) = await RegisterApplicationAndPersonAsync();
        var person = await PersonIdAsync(address);
        await GiveAsync(admin, application, "editor", person);
        Assert.Null(await WhyNotAsync(server.Client, backend, person));
        await LockOutAsync(address);
        Assert.Null(await WhyNotAsync(server.Client, backend, person));
        Assert.True((await admin.PutAsJsonAsync(UserAt(person), new { active = false })).IsSuccessStatusCode);
        Assert.Equal("not_permitted", await WhyNotAsync(server.Client, backend, person));
    }

    [Fact]
    public async Task Roles_ATestAccountMeetsAConditionThatAsksForAPerson_AndNoneThatAsksForAProgram()
    {
        var installation = WithTestAccounts();
        var admin = AdminClient(AdminKey);
        var machine = await RegisterMachineAsync(admin);
        var backend = (machine.ClientId, machine.Secret);
        var application = await NewApplicationAsync(admin, null, machine.ClientId);
        var key = $"writer-{Guid.NewGuid().ToString("N")[..8]}";
        Assert.Equal(HttpStatusCode.OK, (await DescribeAsync(installation, key, new { name = "Wanda Writer" })).StatusCode);
        var tester = (await WithDatabaseAsync(db => db.TestAccounts.Where(t => t.Key == key).Select(t => t.UserId).SingleAsync())).ToString();
        await GiveAsync(admin, application, "editor", tester);
        foreach (var (kind, why) in new (string, string?)[] { ("person", null), ("automation", "account_kind") })
        {
            var editor = new { key = "editor", permissions = new[] { new { resource = "order", action = "write", when = new { account_kind = kind } } } };
            Assert.Equal(HttpStatusCode.OK, (await DeclareAsync(admin, application, editor)).StatusCode);
            Assert.Equal(why, await WhyNotAsync(installation, backend, tester));
        }
    }

    [Fact]
    public async Task Roles_WhoDeclaresAndGivesThem_IsWrittenDown_AndNothingWhenNothingChanged()
    {
        var admin = AdminClient(AdminKey);
        var machine = await RegisterMachineAsync(admin);
        var application = await NewApplicationAsync(admin, null, machine.ClientId);
        var (_, address) = await RegisterApplicationAndPersonAsync();
        var person = await PersonIdAsync(address);
        for (var time = 0; time < 2; time++)
        {
            await GiveAsync(admin, application, "editor", person);
            using var own = new HttpRequestMessage(HttpMethod.Put, OwnRoles) { Content = JsonContent.Create(new { roles = new object[] { new { key = "editor" }, new { key = "auditor" } } }) };
            own.Headers.Authorization = Basic(machine.ClientId, machine.Secret);
            Assert.Equal(HttpStatusCode.OK, (await server.Client.SendAsync(own)).StatusCode);
        }

        var given = Assert.Single(await AuditEntriesAsync(admin, $"action=role.assigned&resource_id={application}"));
        Assert.Contains(person, given.ToString(), StringComparison.Ordinal);
        Assert.Contains("editor", given.ToString(), StringComparison.Ordinal);
        var declared = await AuditEntriesAsync(admin, $"action=application.roles_declared&resource_id={application}");
        Assert.Equal(["api_key", "client"], declared.Select(d => d.GetProperty("actor_type").GetString()!).Order(StringComparer.Ordinal));
        var byItself = declared.Single(d => d.GetProperty("actor_type").GetString() == "client").ToString();
        Assert.Contains("auditor", byItself, StringComparison.Ordinal);
        Assert.Contains(machine.ClientId, byItself, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Roles_WrongCredentialsAreAnsweredOnlySoOften_RightOnesAsOftenAsTheyCome()
    {
        var limited = server.CreateClientWith(new Dictionary<string, string?> { ["Authway:Admin:ApiKey"] = AdminKey, ["Authway:Limits:SignInPerMinute"] = "3" });
        var machine = await RegisterMachineAsync(AdminClient(AdminKey));
        await NewApplicationAsync(AdminClient(AdminKey), null, machine.ClientId);
        async Task<HttpStatusCode> ReadAsync(string secret)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, OwnRoles);
            request.Headers.Authorization = Basic(machine.ClientId, secret);
            return (await limited.SendAsync(request)).StatusCode;
        }

        for (var time = 0; time < 6; time++)
        {
            Assert.Equal(HttpStatusCode.OK, await ReadAsync(machine.Secret));
        }

        for (var time = 0; time < 3; time++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, await ReadAsync("wrong"));
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, await ReadAsync("wrong"));
        // Nor is the guess that is right told from the others.
        Assert.Equal(HttpStatusCode.TooManyRequests, await ReadAsync(machine.Secret));
    }

    [Fact]
    public async Task Roles_TextNoDatabaseHolds_IsRefusedOrNotFound()
    {
        var limited = server.CreateClientWith(new Dictionary<string, string?> { ["Authway:Limits:SignInPerMinute"] = "2" });
        var admin = AdminClient(AdminKey);
        var machine = await RegisterMachineAsync(admin);
        var application = await NewApplicationAsync(admin, null, machine.ClientId);
        async Task<HttpStatusCode> ReadAsync(string id, string secret)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, OwnRoles);
            request.Headers.Authorization = Basic(id, secret);
            return (await limited.SendAsync(request)).StatusCode;
        }

        // Wrong credentials like any others, so they count.
        Assert.Equal(HttpStatusCode.Unauthorized, await ReadAsync("a\0b", machine.Secret));
        Assert.Equal(HttpStatusCode.Unauthorized, await ReadAsync(machine.ClientId, "a\0b"));
        Assert.Equal(HttpStatusCode.TooManyRequests, await ReadAsync(machine.ClientId, "wrong"));

        foreach (var question in new[]
        {
            """{"subject":{"type":"user","id":"\ud800"},"action":{"name":"write"},"resource":{"type":"order","id":"1"}}""",
            """{"subject":{"type":"user","id":"x","properties":{"amr":["\ud800"]}},"action":{"name":"write"},"resource":{"type":"order","id":"1"}}""",
        })
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("/access/v1/evaluation", UriKind.Relative)) { Content = new StringContent(question, Encoding.UTF8, "application/json") };
            request.Headers.Authorization = Basic(machine.ClientId, machine.Secret);
            await AssertRefusedAsync(await server.Client.SendAsync(request), HttpStatusCode.BadRequest, "invalid_request");
        }

        foreach (var described in new[] { """{"name":"\ud800"}""", """{"name":"Shop","audience":["\ud800"]}""", """{"name":"Shop","description":"a\u0000b"}""" })
        {
            using var content = new StringContent(described, Encoding.UTF8, "application/json");
            await AssertRefusedAsync(await admin.PostAsync(ApplicationsAt(), content), HttpStatusCode.BadRequest, "invalid_request");
        }

        foreach (var nobody in new[] { "?q=%00", $"/{application}/assignments?role=%00" })
        {
            Assert.Equal(0, (await BodyOfAsync(await admin.GetAsync(ApplicationsAt(nobody)))).GetProperty("total").GetInt32());
        }

        var groups = await BodyOfAsync(await admin.GetAsync(new Uri("/api/v1/groups?q=%00", UriKind.Relative)));
        Assert.Equal(0, groups.GetProperty("total").GetInt32());
    }

    [Fact]
    public async Task Roles_ASecretThatWasReplaced_IsRefusedAtOnce()
    {
        var admin = AdminClient(AdminKey);
        var machine = await RegisterMachineAsync(admin);
        await NewApplicationAsync(admin, null, machine.ClientId);
        async Task<HttpStatusCode> ReadAsync(string secret)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, OwnRoles);
            request.Headers.Authorization = Basic(machine.ClientId, secret);
            return (await server.Client.SendAsync(request)).StatusCode;
        }

        Assert.Equal(HttpStatusCode.OK, await ReadAsync(machine.Secret));
        Assert.True((await admin.PostAsync(ClientAt(machine.Id, "/regenerate-secret"), null)).IsSuccessStatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, await ReadAsync(machine.Secret));
    }
}
