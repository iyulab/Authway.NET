using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace Authway.Server.Tests;

/// <summary>
/// The account screen: an application links a person to it, and it signs them in with its own client, which Authway
/// registers the first time it is asked for and which no administrator changes.
/// </summary>
public abstract partial class ServerTests
{
    private const string AccountCallback = "http://localhost/account/callback";

    private async Task<JsonElement> AccountEntryAsync(string clientId)
    {
        var entry = await server.Client.GetAsync(new Uri($"/api/v1/account-entry?client_id={Uri.EscapeDataString(clientId)}", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, entry.StatusCode);
        return await BodyOfAsync(entry);
    }

    /// <summary>An access token the account screen holds for the person.</summary>
    private async Task<string> AccountScreenTokenAsync(string application, string address)
    {
        var account = (await AccountEntryAsync(application)).GetProperty("client_id").GetString()!;
        var pkce = Pkce.New();
        var code = await SignInAndGetCodeAsync(server.CreateClient(followRedirects: false), account, address, pkce, "openid email profile", AccountCallback);
        var (status, body) = await ExchangeAsync(account, code, pkce.Verifier, AccountCallback);
        Assert.Equal(HttpStatusCode.OK, status);
        return body.GetProperty("access_token").GetString()!;
    }

    [Fact]
    public async Task AccountEntry_RegistersTheAccountScreensClientOnce_AndNamesTheApplication()
    {
        var (application, _) = await RegisterApplicationAndPersonAsync();

        var first = await AccountEntryAsync(application);
        var account = first.GetProperty("client_id").GetString()!;
        Assert.Equal(AccountCallback, first.GetProperty("redirect_uri").GetString());
        Assert.Equal("openid email profile", first.GetProperty("scope").GetString());
        Assert.False(string.IsNullOrEmpty(first.GetProperty("app").GetProperty("name").GetString()));
        Assert.Equal(account, (await AccountEntryAsync(application)).GetProperty("client_id").GetString());

        await AssertRefusedAsync(await server.Client.GetAsync(new Uri("/api/v1/account-entry", UriKind.Relative)), HttpStatusCode.BadRequest, "invalid_request", "client_id");
        await AssertRefusedAsync(await server.Client.GetAsync(new Uri("/api/v1/account-entry?client_id=nobody", UriKind.Relative)), HttpStatusCode.NotFound, "unknown_client");
        // The account screen links to nothing of its own.
        await AssertRefusedAsync(await server.Client.GetAsync(new Uri($"/api/v1/account-entry?client_id={account}", UriKind.Relative)), HttpStatusCode.NotFound, "unknown_client");
    }

    [Fact]
    public async Task WhatTheAccountScreenAsksForAndIsNotOffered_IsNotFound_AndNeverARefusedToken()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var token = await AccountScreenTokenAsync(application, address);
        foreach (var asked in new[] { "connections", "delegations", "email-change" })
        {
            var answer = await AsAsync(token, HttpMethod.Get, new Uri($"/api/v1/users/{asked}", UriKind.Relative));
            Assert.Equal(HttpStatusCode.NotFound, answer.StatusCode);
        }
    }

    [Fact]
    public async Task TheAccountScreensClient_TakesItsAddressFromConfiguration_NeverFromTheRequest()
    {
        var (application, _) = await RegisterApplicationAndPersonAsync();
        Assert.Equal(AccountCallback, (await AccountEntryAsync(application)).GetProperty("redirect_uri").GetString());

        // Anyone may ask, naming any host: the client's redirect stays where it is.
        using (var forged = new HttpRequestMessage(HttpMethod.Get, new Uri($"/api/v1/account-entry?client_id={application}", UriKind.Relative)))
        {
            forged.Headers.Host = "attacker.example";
            var answer = await BodyOfAsync(await server.Client.SendAsync(forged));
            Assert.Equal(AccountCallback, answer.GetProperty("redirect_uri").GetString());
        }

        Assert.Equal([AccountCallback], await AccountRedirectsAsync());

        // A configured address is the screens' address: the client is brought to it.
        var configured = server.CreateClientWith(new Dictionary<string, string?> { ["Authway:Ui:BaseUrl"] = "https://login.example.test/" });
        var moved = await BodyOfAsync(await configured.GetAsync(new Uri($"/api/v1/account-entry?client_id={application}", UriKind.Relative)));
        Assert.Equal("https://login.example.test/account/callback", moved.GetProperty("redirect_uri").GetString());
        Assert.Equal(["https://login.example.test/account/callback"], await AccountRedirectsAsync());

        // Back to this server's address, for the other tests.
        await BodyOfAsync(await server.CreateClientWith(new Dictionary<string, string?> { ["Authway:Ui:BaseUrl"] = "http://localhost" })
            .GetAsync(new Uri($"/api/v1/account-entry?client_id={application}", UriKind.Relative)));
    }

    private async Task<string[]> AccountRedirectsAsync()
    {
        var listed = await BodyOfAsync(await AdminClient(AdminKey).GetAsync(new Uri("/api/v1/clients?limit=100", UriKind.Relative)));
        return listed.GetProperty("clients").EnumerateArray()
            .Single(c => c.GetProperty("system").GetBoolean())
            .GetProperty("redirect_uris").EnumerateArray().Select(u => u.GetString()!).ToArray();
    }

    [Fact]
    public async Task TheAccountScreensClient_IsAuthways_AndNotChangedOrTaken()
    {
        var (application, _) = await RegisterApplicationAndPersonAsync();
        var account = (await AccountEntryAsync(application)).GetProperty("client_id").GetString()!;
        var admin = AdminClient(AdminKey);

        var listed = await BodyOfAsync(await admin.GetAsync(new Uri("/api/v1/clients?limit=100", UriKind.Relative)));
        var system = listed.GetProperty("clients").EnumerateArray().Single(c => c.GetProperty("client_id").GetString() == account);
        Assert.True(system.GetProperty("system").GetBoolean());
        var id = system.GetProperty("id").GetString();

        await AssertRefusedAsync(await admin.PutAsJsonAsync(new Uri($"/api/v1/clients/{id}", UriKind.Relative), new { name = "Mine now" }), HttpStatusCode.Conflict, "system_client");
        await AssertRefusedAsync(await admin.DeleteAsync(new Uri($"/api/v1/clients/{id}", UriKind.Relative)), HttpStatusCode.Conflict, "system_client");
        await AssertRefusedAsync(await admin.PostAsync(new Uri($"/api/v1/clients/{id}/regenerate-secret", UriKind.Relative), null), HttpStatusCode.Conflict, "system_client");
        await AssertRefusedAsync(
            await admin.PostAsJsonAsync(new Uri("/api/v1/clients", UriKind.Relative), new { tenant_id = TenantId, client_id = account, client_secret = "a-secret-of-some-length-0123456789", name = "Impostor", @public = false, grant_types = ClientCredentials, scopes = Openid }),
            HttpStatusCode.Conflict, "client_id_taken", "client_id");
    }

    [Fact]
    public async Task TheAccountScreen_SignsAPersonIn_WithoutAConsentScreen()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var token = await AccountScreenTokenAsync(application, address);

        var status = await BodyOfAsync(await AsAsync(token, HttpMethod.Get, new Uri("/api/v1/users/mfa/status", UriKind.Relative)));
        Assert.False(status.GetProperty("enabled").GetBoolean());
        Assert.Equal(0, status.GetProperty("recovery_codes_left").GetInt32());
        await AssertRefusedAsync(await server.Client.GetAsync(new Uri("/api/v1/users/mfa/status", UriKind.Relative)), HttpStatusCode.Unauthorized, "unauthorized");
    }

    [Fact]
    public async Task NoTicketIsIssuedForTheAccountScreen()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var account = (await AccountEntryAsync(application)).GetProperty("client_id").GetString()!;

        var refused = await AdminClient(AdminKey).PostAsJsonAsync(new Uri($"/api/v1/users/{await PersonIdAsync(address)}/sign-in-tickets", UriKind.Relative), new { client_id = account });
        await AssertRefusedAsync(refused, HttpStatusCode.BadRequest, "invalid_client", "client_id");
    }
}
