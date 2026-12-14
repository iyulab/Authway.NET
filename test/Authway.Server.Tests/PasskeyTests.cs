using System.Net;
using System.Net.Http.Json;
using System.Text;
using Authway.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Authway.Server.Tests;

/// <summary>
/// An account's passkeys: registered and removed on the account screen only, never the account's last way in; an
/// administrator removes one a person lost; and a passkey is a way in of its own, so the account gets no more tickets.
/// What the device answers is checked by Identity and run end to end by the shared conformance scenarios.
/// </summary>
public abstract partial class ServerTests
{
    private static readonly Uri OwnPasskeys = new("/api/v1/users/passkeys", UriKind.Relative);

    private static readonly string[] PasskeysOnly = ["passkey"];

    private static UserPasskeyInfo AStoredPasskey(byte[] credentialId) =>
        new(credentialId, [2, 4], DateTimeOffset.UtcNow, 0, null, true, false, false, [1], [1]) { Name = "Stored" };

    private async Task AddStoredPasskeyAsync(string address, byte[] credentialId)
    {
        using var scope = server.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        Assert.True((await users.AddOrUpdatePasskeyAsync((await users.FindByEmailAsync(address))!, AStoredPasskey(credentialId))).Succeeded);
    }

    private async Task<string[]> PasskeyIdsAsync(string token)
    {
        var listed = await BodyOfAsync(await AsAsync(token, HttpMethod.Get, OwnPasskeys));
        return [.. listed.GetProperty("passkeys").EnumerateArray().Select(p => p.GetProperty("id").GetString()!)];
    }

    [Fact]
    public async Task Passkeys_TheAccountsStoreKeepsThem_InTheTableWithTheirOwnIds()
    {
        using var scope = server.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        Assert.True(users.SupportsUserPasskey);

        var user = new ApplicationUser { UserName = "store-passkey@example.test", Email = "store-passkey@example.test" };
        Assert.True((await users.CreateAsync(user)).Succeeded);
        byte[] credentialId = [1, 3, 5, 7, 9];
        Assert.True((await users.AddOrUpdatePasskeyAsync(user, AStoredPasskey(credentialId))).Succeeded);

        Assert.Equal(user.Id, (await users.FindByPasskeyIdAsync(credentialId))?.Id);
        var db = scope.ServiceProvider.GetRequiredService<AuthwayDbContext>();
        Assert.NotEqual(Guid.Empty, (await db.Passkeys.SingleAsync(p => p.UserId == user.Id)).Id);
    }

    [Fact]
    public async Task Passkeys_AreManagedWithTheAccountScreensToken_AndNoOtherApplications()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var elsewhere = (await SignInTokensAsync(application, address)).GetProperty("access_token").GetString()!;

        foreach (var (method, path) in new[]
        {
            (HttpMethod.Get, "/api/v1/users/passkeys"),
            (HttpMethod.Post, "/api/v1/users/passkeys/register/begin"),
            (HttpMethod.Post, "/api/v1/users/passkeys/register/finish"),
            (HttpMethod.Delete, $"/api/v1/users/passkeys/{Guid.NewGuid()}"),
        })
        {
            await AssertRefusedAsync(await AsAsync(elsewhere, method, new Uri(path, UriKind.Relative), new { ceremony_id = "x", credential = new { } }),
                HttpStatusCode.Forbidden, "account_application_required");
        }

        await AssertRefusedAsync(await server.Client.GetAsync(OwnPasskeys), HttpStatusCode.Unauthorized, "unauthorized");
    }

    [Fact]
    public async Task Passkeys_ARegistrationAsksForADiscoverableVerifiedPasskey_AndItsCeremonyIsTakenOnce()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var token = await AccountScreenTokenAsync(application, address);
        byte[] stored = [7, 7, 7];
        await AddStoredPasskeyAsync(address, stored);

        var begun = await BodyOfAsync(await AsAsync(token, HttpMethod.Post, new Uri("/api/v1/users/passkeys/register/begin", UriKind.Relative)));
        var options = begun.GetProperty("options");
        Assert.Equal("localhost", options.GetProperty("rp").GetProperty("id").GetString());
        Assert.Equal("required", options.GetProperty("authenticatorSelection").GetProperty("residentKey").GetString());
        Assert.Equal("required", options.GetProperty("authenticatorSelection").GetProperty("userVerification").GetString());
        Assert.Equal("none", options.GetProperty("attestation").GetString());
        // The user handle is the account's id; the passkey the account has is named so the device offers no second one.
        var id = await PersonIdAsync(address);
        Assert.Equal(id, Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(options.GetProperty("user").GetProperty("id").GetString()!)));
        Assert.Equal([WebEncoders.Base64UrlEncode(stored)],
            options.GetProperty("excludeCredentials").EnumerateArray().Select(c => c.GetProperty("id").GetString()!).ToArray());

        var finish = new Uri("/api/v1/users/passkeys/register/finish", UriKind.Relative);
        var ceremony = begun.GetProperty("ceremony_id").GetString();
        var answer = new { ceremony_id = ceremony, credential = new { id = "AAAA", rawId = "AAAA", type = "public-key", response = new { } } };
        await AssertRefusedAsync(await AsAsync(token, HttpMethod.Post, finish, answer), HttpStatusCode.BadRequest, "passkey_rejected");
        await AssertRefusedAsync(await AsAsync(token, HttpMethod.Post, finish, answer), HttpStatusCode.BadRequest, "ceremony_expired");
        await AssertRefusedAsync(await AsAsync(token, HttpMethod.Post, finish, new { ceremony_id = ceremony }), HttpStatusCode.BadRequest, "invalid_request");
    }

    [Fact]
    public async Task Passkeys_TheAccountsLastWayInIsNotRemoved_AndAnotherIs()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var token = await AccountScreenTokenAsync(application, address);
        await AddStoredPasskeyAsync(address, [1, 1, 1]);
        using (var scope = server.Services.CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            Assert.True((await users.RemovePasswordAsync((await users.FindByEmailAsync(address))!)).Succeeded);
        }

        var only = Assert.Single(await PasskeyIdsAsync(token));
        await AssertRefusedAsync(await AsAsync(token, HttpMethod.Delete, new Uri($"/api/v1/users/passkeys/{only}", UriKind.Relative)),
            HttpStatusCode.Conflict, "last_sign_in_method");
        await AssertRefusedAsync(await AsAsync(token, HttpMethod.Delete, new Uri($"/api/v1/users/passkeys/{Guid.NewGuid()}", UriKind.Relative)),
            HttpStatusCode.NotFound, "not_found");

        await AddStoredPasskeyAsync(address, [2, 2, 2]);
        Assert.Equal(HttpStatusCode.OK, (await AsAsync(token, HttpMethod.Delete, new Uri($"/api/v1/users/passkeys/{only}", UriKind.Relative))).StatusCode);
        Assert.DoesNotContain(only, await PasskeyIdsAsync(token));
        await AssertAuditedAsync("user.passkey_removed", await PersonIdAsync(address));
    }

    [Fact]
    public async Task Passkeys_AnAdministratorRemovesALostOne_AndTheAccountsSessionsEnd()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var token = await AccountScreenTokenAsync(application, address);
        await AddStoredPasskeyAsync(address, [3, 3, 3]);
        var id = await PersonIdAsync(address);

        var admin = AdminClient(AdminKey);
        var listed = await BodyOfAsync(await admin.GetAsync(new Uri($"/api/v1/users/{id}/passkeys", UriKind.Relative)));
        var lost = Assert.Single(listed.GetProperty("passkeys").EnumerateArray()).GetProperty("id").GetString();

        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync(new Uri($"/api/v1/users/{id}/passkeys/{lost}", UriKind.Relative))).StatusCode);
        await AssertRefusedAsync(await admin.DeleteAsync(new Uri($"/api/v1/users/{id}/passkeys/{lost}", UriKind.Relative)), HttpStatusCode.NotFound, "not_found");
        await AssertRefusedAsync(await admin.GetAsync(new Uri($"/api/v1/users/{Guid.NewGuid()}/passkeys", UriKind.Relative)), HttpStatusCode.NotFound, "not_found");
        await AssertRefusedAsync(await AsAsync(token, HttpMethod.Get, OwnPasskeys), HttpStatusCode.Unauthorized, "unauthorized");
        await AssertAuditedAsync("user.passkey_revoked", id);
    }

    [Fact]
    public async Task Passkeys_APersonWithOneHasAWayIn_AndGetsNoTicket()
    {
        var application = await RegisterApplicationAsync();
        var address = $"no-password-{Guid.NewGuid():N}@example.test";
        string id;
        using (var scope = server.Services.CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = new ApplicationUser { UserName = address, Email = address };
            Assert.True((await users.CreateAsync(user)).Succeeded);
            id = user.Id.ToString();
        }

        var tickets = new Uri($"/api/v1/users/{id}/sign-in-tickets", UriKind.Relative);
        Assert.Equal(HttpStatusCode.Created, (await AdminClient(AdminKey).PostAsJsonAsync(tickets, new { client_id = application })).StatusCode);

        await AddStoredPasskeyAsync(address, [4, 4, 4]);
        await AssertRefusedAsync(await AdminClient(AdminKey).PostAsJsonAsync(tickets, new { client_id = application }), HttpStatusCode.Forbidden, "ticket_not_allowed");
    }

    private async Task AssertAuditedAsync(string action, string accountId)
    {
        using var scope = server.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthwayDbContext>();
        for (var i = 0; i < 20; i++)
        {
            if (await db.AuditLogs.AnyAsync(e => e.Action == action && e.ResourceId == accountId))
            {
                return;
            }

            await Task.Delay(100);
        }

        Assert.Fail($"{action} was not recorded for {accountId}.");
    }

    [Fact]
    public async Task Passkeys_AreOfferedWhereThePasswordFormIs_AndASignInNamesNoOne()
    {
        var (application, _) = await RegisterApplicationAndPersonAsync();
        var browser = server.CreateClient(followRedirects: false);
        var flow = await StartAsync(browser, application, Pkce.New().Challenge);

        var screen = await BodyOfAsync(await browser.GetAsync(new Uri($"/api/v1/login-flows/{flow}", UriKind.Relative)));
        Assert.Equal(["email", "passkey"], screen.GetProperty("client").GetProperty("sign_in_methods").EnumerateArray().Select(m => m.GetString()!).ToArray());

        var begun = await BodyOfAsync(await browser.PostAsync(new Uri($"/api/v1/login-flows/{flow}/passkey/begin", UriKind.Relative), null));
        var options = begun.GetProperty("options");
        Assert.Equal("localhost", options.GetProperty("rpId").GetString());
        Assert.Equal("required", options.GetProperty("userVerification").GetString());
        Assert.Empty(options.TryGetProperty("allowCredentials", out var named) ? named.EnumerateArray() : default);
    }

    [Fact]
    public async Task Passkeys_ASignInCeremonyIsTakenOnceAndForItsFlow_AndEveryWrongAnswerGetsOneRefusal()
    {
        var (application, _) = await RegisterApplicationAndPersonAsync();
        var browser = server.CreateClient(followRedirects: false);
        var one = await StartAsync(browser, application, Pkce.New().Challenge);
        var other = await StartAsync(browser, application, Pkce.New().Challenge);
        Uri Finish(string flow) => new($"/api/v1/login-flows/{flow}/passkey/finish", UriKind.Relative);

        var begun = await BodyOfAsync(await browser.PostAsync(new Uri($"/api/v1/login-flows/{one}/passkey/begin", UriKind.Relative), null));
        var answer = new { ceremony_id = begun.GetProperty("ceremony_id").GetString(), credential = new { id = "AAAA", type = "public-key", response = new { } } };
        await AssertRefusedAsync(await browser.PostAsJsonAsync(Finish(other), answer), HttpStatusCode.BadRequest, "ceremony_expired");
        await AssertRefusedAsync(await browser.PostAsJsonAsync(Finish(one), answer), HttpStatusCode.BadRequest, "ceremony_expired");

        begun = await BodyOfAsync(await browser.PostAsync(new Uri($"/api/v1/login-flows/{one}/passkey/begin", UriKind.Relative), null));
        answer = answer with { ceremony_id = begun.GetProperty("ceremony_id").GetString() };
        await AssertRefusedAsync(await browser.PostAsJsonAsync(Finish(one), answer), HttpStatusCode.Unauthorized, "passkey_rejected");
    }

    [Fact]
    public async Task Passkeys_AClientThatNamesOnlyPasskeys_HasNoPasswordForm()
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        var admin = AdminClient(AdminKey);
        var updated = await admin.PutAsJsonAsync(new Uri($"/api/v1/clients/{await ApplicationIdAsync(application)}", UriKind.Relative),
            new { enabled_auth_providers = PasskeysOnly, allowed_origins = AppOrigin });
        Assert.True(updated.StatusCode == HttpStatusCode.OK, await updated.Content.ReadAsStringAsync());

        var browser = server.CreateClient(followRedirects: false);
        var flow = await StartAsync(browser, application, Pkce.New().Challenge);
        var screen = await BodyOfAsync(await browser.GetAsync(new Uri($"/api/v1/login-flows/{flow}", UriKind.Relative)));
        Assert.Equal(["passkey"], screen.GetProperty("client").GetProperty("sign_in_methods").EnumerateArray().Select(m => m.GetString()!).ToArray());
        await AssertRefusedAsync(await browser.PostAsJsonAsync(new Uri($"/api/v1/login-flows/{flow}/password", UriKind.Relative), new { email = address, password = Password }),
            HttpStatusCode.Forbidden, "sign_in_method_not_allowed");
    }
}
