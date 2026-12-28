using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;

namespace Authway.Server.Tests;

/// <summary>
/// An access token for a sign-in ticket. What the exchange answers is held to the contract by the shared conformance
/// scenarios; here is what they cannot see: what it leaves of the other grants, and in the audit log.
/// </summary>
public abstract partial class ServerTests
{
    private const string TokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange";
    private const string SignInTicketType = "urn:authway:params:oauth:token-type:sign-in-ticket";

    private async Task<HttpResponseMessage> GrantAsync(string grant, string client, params (string Name, string Value)[] more) =>
        await server.Client.PostAsync(new Uri("/connect/token", UriKind.Relative), new FormUrlEncodedContent(
            more.Select(m => KeyValuePair.Create(m.Name, m.Value)).Append(KeyValuePair.Create("grant_type", grant)).Append(KeyValuePair.Create("client_id", client))));

    private static async Task AssertOAuthErrorAsync(HttpResponseMessage response, string error) =>
        Assert.Equal(error, (await BodyOfAsync(response)).GetProperty("error").GetString());

    [Fact]
    public async Task TicketExchange_TakesAProgramsTicketAndSaysSoInTheAuditLog()
    {
        var admin = AdminClient(AdminKey);
        var (application, _) = await RegisterApplicationAndPersonAsync();
        var allowed = await admin.PutAsJsonAsync(new Uri("/api/v1/tenants/00000000-0000-0000-0000-000000000001", UriKind.Relative), new { settings = new { automation_accounts = true } });
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        var made = await admin.PostAsJsonAsync(new Uri("/api/v1/users", UriKind.Relative), new { email = $"{Guid.NewGuid():N}@example.com", name = "A program", account_kind = "automation" });
        Assert.Equal(HttpStatusCode.Created, made.StatusCode);
        var id = (await BodyOfAsync(made)).GetProperty("user").GetProperty("id").GetString()!;
        var issued = await admin.PostAsJsonAsync(new Uri($"/api/v1/users/{id}/sign-in-tickets", UriKind.Relative), new { client_id = application });
        Assert.Equal(HttpStatusCode.Created, issued.StatusCode);
        var ticket = (await BodyOfAsync(issued)).GetProperty("ticket").GetString()!;

        // Wrong passwords typed for its address do not count against an account that has none to guess.
        await TypeWrongPasswordsAsync((await BodyOfAsync(made)).GetProperty("user").GetProperty("email").GetString()!);
        Assert.Equal(0, await WithDatabaseAsync(db => db.Users.Where(u => u.Id == Guid.Parse(id)).Select(u => u.AccessFailedCount).SingleAsync()));
        Assert.Null(await WithDatabaseAsync(db => db.Users.Where(u => u.Id == Guid.Parse(id)).Select(u => u.LockoutEnd).SingleAsync()));

        var answer = await GrantAsync(TokenExchange, application, ("subject_token", ticket), ("subject_token_type", SignInTicketType));
        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        Assert.Equal("automation", Claims((await BodyOfAsync(answer)).GetProperty("access_token").GetString()!).GetProperty("account_kind").GetString());

        var log = await BodyOfAsync(await admin.GetAsync(new Uri($"/api/v1/audit/logs?action=user.sign_in_ticket_exchanged&limit=100", UriKind.Relative)));
        Assert.Contains(id, log.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task TicketExchange_LeavesEveryOtherGrantToTheApplicationsRegistration()
    {
        var (application, _) = await RegisterApplicationAndPersonAsync();
        var (service, secret) = await RegisterServiceAsync();

        // Another type of subject is no ticket, and a service signs nobody in.
        await AssertOAuthErrorAsync(
            await GrantAsync(TokenExchange, application, ("subject_token", "x"), ("subject_token_type", "urn:ietf:params:oauth:token-type:access_token")), "invalid_request");
        await AssertOAuthErrorAsync(
            await GrantAsync(TokenExchange, service, ("client_secret", secret), ("subject_token", "x"), ("subject_token_type", SignInTicketType)), "unauthorized_client");
        // What an application is not registered for stays closed to it.
        var (other, otherSecret) = await RegisterServiceAsync(grant: OpenIddict.Abstractions.OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode);
        await AssertOAuthErrorAsync(await RequestTokenAsync(other, otherSecret), "unauthorized_client");
        Assert.False((await GrantAsync("client_credentials", application)).IsSuccessStatusCode);
    }
}
