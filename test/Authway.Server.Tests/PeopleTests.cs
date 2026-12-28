using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Authway.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Authway.Server.Tests;

/// <summary>
/// The people page: a person marked as a people manager looks after the installation's other people, with the account
/// screen's token and no other, and the last manager stays. What each call answers is held to the contract by the
/// shared conformance scenarios; here is what they cannot see.
/// </summary>
public abstract partial class ServerTests
{
    private static Uri PeopleAt(string path = "") => new($"/api/v1/people{path}", UriKind.Relative);

    private async Task MarkAsync(string address, bool manager)
    {
        var marked = await AdminClient(AdminKey).PutAsJsonAsync(new Uri($"/api/v1/users/{await PersonIdAsync(address)}", UriKind.Relative), new { people_manager = manager });
        Assert.Equal(HttpStatusCode.OK, marked.StatusCode);
        Assert.Equal(manager, (await BodyOfAsync(marked)).GetProperty("user").GetProperty("people_manager").GetBoolean());
    }

    /// <summary>A people manager, and the token the account screen holds for them. Unmark them after the test: the installation is shared.</summary>
    private async Task<(string Application, string Address, string Token)> ManagerAsync()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var token = await AccountScreenTokenAsync(application, address);
        await MarkAsync(address, true);
        return (application, address, token);
    }

    private async Task<JsonElement> PersonInListAsync(string token, string address)
    {
        var listed = await BodyOfAsync(await AsAsync(token, HttpMethod.Get, PeopleAt($"?q={Uri.EscapeDataString(address)}")));
        return listed.GetProperty("people").EnumerateArray().Single(p => p.GetProperty("email").GetString() == address);
    }

    [Fact]
    public async Task People_TwoManagersRemovingEachOtherAtOnce_LeaveOne()
    {
        var (_, first, firstToken) = await ManagerAsync();
        var (_, second, secondToken) = await ManagerAsync();
        try
        {
            var answers = await Task.WhenAll(
                AsAsync(firstToken, HttpMethod.Put, PeopleAt($"/{await PersonIdAsync(second)}"), new { people_manager = false }),
                AsAsync(secondToken, HttpMethod.Put, PeopleAt($"/{await PersonIdAsync(first)}"), new { people_manager = false }));
            // The later one is refused as the last manager's, or for no longer being asked by one.
            Assert.Single(answers, a => a.StatusCode == HttpStatusCode.OK);
            Assert.Single(answers, a => a.StatusCode is HttpStatusCode.Conflict or HttpStatusCode.Forbidden);

            using var scope = server.Services.CreateScope();
            Assert.Equal(1, await scope.ServiceProvider.GetRequiredService<AuthwayDbContext>().Users.CountAsync(u => u.PeopleManager));
        }
        finally
        {
            await MarkAsync(first, false);
            await MarkAsync(second, false);
        }
    }

    [Fact]
    public async Task People_AreFoundByWhatIsTyped_NotByAPattern_InPages()
    {
        var (_, address, token) = await ManagerAsync();
        var admin = AdminClient(AdminKey);
        var tag = Guid.NewGuid().ToString("N")[..8];
        try
        {
            foreach (var name in new[] { $"{tag} B 100%", $"{tag} a [x]", $"{tag} C_d" })
            {
                Assert.Equal(HttpStatusCode.Created, (await admin.PostAsJsonAsync(new Uri("/api/v1/users", UriKind.Relative), new { email = NewAddress(), name })).StatusCode);
            }

            async Task<string[]> NamesAsync(string query)
            {
                var body = await BodyOfAsync(await AsAsync(token, HttpMethod.Get, PeopleAt(query)));
                return [.. body.GetProperty("people").EnumerateArray().Select(p => p.GetProperty("name").GetString()!)];
            }

            Assert.Equal([$"{tag} a [x]", $"{tag} B 100%", $"{tag} C_d"], await NamesAsync($"?q={tag}"));
            Assert.Equal([$"{tag} B 100%"], await NamesAsync($"?q={tag}&limit=1&offset=1"));
            Assert.Equal([$"{tag} B 100%"], await NamesAsync($"?q={Uri.EscapeDataString($"{tag} b 100%")}"));
            Assert.Empty(await NamesAsync($"?q={Uri.EscapeDataString($"{tag}%")}"));
            Assert.Equal([$"{tag} a [x]"], await NamesAsync($"?q={Uri.EscapeDataString($"{tag} a [")}"));
            Assert.Empty(await NamesAsync($"?q={tag}&state=suspended"));
            Assert.Empty(await NamesAsync("?q=%00"));

            // Whoever asks comes first, and is shown as having signed in.
            var everyone = await BodyOfAsync(await AsAsync(token, HttpMethod.Get, PeopleAt("?limit=1")));
            var me = Assert.Single(everyone.GetProperty("people").EnumerateArray());
            Assert.Equal(address, me.GetProperty("email").GetString());
            Assert.True(me.GetProperty("last_people_manager").GetBoolean());
            Assert.Equal(JsonValueKind.String, me.GetProperty("last_login_at").ValueKind);
        }
        finally
        {
            await MarkAsync(address, false);
        }
    }

    [Fact]
    public async Task People_AnAccountAProgramOperates_IsNotOneOfThem()
    {
        var (_, address, token) = await ManagerAsync();
        try
        {
            Guid program;
            using (var scope = server.Services.CreateScope())
            {
                var account = new ApplicationUser { UserName = NewAddress(), AccountKind = AccountKinds.Automation };
                account.Email = account.UserName;
                Assert.True((await scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>().CreateAsync(account)).Succeeded);
                program = account.Id;
            }

            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Put, PeopleAt($"/{program}"), new { active = false }), HttpStatusCode.NotFound, "not_found");
            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Delete, PeopleAt($"/{program}")), HttpStatusCode.NotFound, "not_found");
            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Delete, PeopleAt($"/{program}/sessions")), HttpStatusCode.NotFound, "not_found");
            await AssertRefusedAsync(
                await AdminClient(AdminKey).PutAsJsonAsync(new Uri($"/api/v1/users/{program}", UriKind.Relative), new { people_manager = true }),
                HttpStatusCode.Conflict, "cannot_manage_people", "people_manager");
        }
        finally
        {
            await MarkAsync(address, false);
        }
    }

    [Fact]
    public async Task People_WithoutMail_TheManagerHandsTheLinkOver_WhichDoesNotProveTheAddress()
    {
        var (_, address, token) = await ManagerAsync();
        try
        {
            Assert.False((await BodyOfAsync(await AsAsync(token, HttpMethod.Get, PeopleAt("/organization")))).GetProperty("sends_mail").GetBoolean());

            var newcomer = NewAddress();
            var invited = await AsAsync(token, HttpMethod.Post, PeopleAt("/invitations"), new { email = newcomer });
            Assert.Equal(HttpStatusCode.Created, invited.StatusCode);
            var link = (await BodyOfAsync(invited)).GetProperty("accept_url").GetString()!;
            Assert.Equal("invited", (await PersonInListAsync(token, newcomer)).GetProperty("state").GetString());
            Assert.Equal(HttpStatusCode.OK, (await server.Client.PostAsJsonAsync(AcceptAt, new { token = TokenOf(link), password = Password })).StatusCode);

            var id = await PersonIdAsync(newcomer);
            var account = (await BodyOfAsync(await AdminClient(AdminKey).GetAsync(new Uri($"/api/v1/users/{id}", UriKind.Relative)))).GetProperty("user");
            Assert.False(account.GetProperty("email_verified").GetBoolean());
            Assert.Equal(JsonValueKind.Null, account.GetProperty("last_login_at").ValueKind);

            await AssertRefusedAsync(await AsAsync(token, HttpMethod.Post, PeopleAt($"/{id}/password-reset")), HttpStatusCode.Conflict, "mail_unavailable");

            // Recorded as the manager's doing.
            using var scope = server.Services.CreateScope();
            var manager = Guid.Parse(await PersonIdAsync(address));
            Assert.True(await scope.ServiceProvider.GetRequiredService<AuthwayDbContext>().AuditLogs.AnyAsync(e => e.Action == "invitation.created" && e.ActorId == manager));
        }
        finally
        {
            await MarkAsync(address, false);
        }
    }

    [Fact]
    public async Task People_ASuspendedManager_IsNotOne_AndTheirTokenStops()
    {
        var (_, first, firstToken) = await ManagerAsync();
        var (_, second, secondToken) = await ManagerAsync();
        try
        {
            Assert.Equal(HttpStatusCode.OK, (await AsAsync(firstToken, HttpMethod.Put, PeopleAt($"/{await PersonIdAsync(second)}"), new { active = false })).StatusCode);
            await AssertRefusedAsync(await AsAsync(secondToken, HttpMethod.Get, PeopleAt()), HttpStatusCode.Unauthorized, "unauthorized");
            await AssertAuditedAsync("user.suspended", await PersonIdAsync(second));

            // The suspended one does not count: the other is the last.
            foreach (var body in new object[] { new { active = false }, new { people_manager = false } })
            {
                await AssertRefusedAsync(await AsAsync(firstToken, HttpMethod.Put, PeopleAt($"/{await PersonIdAsync(first)}"), body), HttpStatusCode.Conflict, "last_people_manager");
            }

            await AssertRefusedAsync(await AsAsync(firstToken, HttpMethod.Delete, PeopleAt($"/{await PersonIdAsync(first)}")), HttpStatusCode.Conflict, "last_people_manager");
        }
        finally
        {
            await MarkAsync(first, false);
            await MarkAsync(second, false);
        }
    }
}
