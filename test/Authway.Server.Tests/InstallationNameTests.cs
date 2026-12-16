using System.Net;
using System.Net.Http.Json;

namespace Authway.Server.Tests;

/// <summary>
/// The installation's one tenant has the name an administrator gives it: people see it where they are invited
/// (the invitation screen and its mail), not a name nobody chose.
/// </summary>
public abstract partial class ServerTests
{
    private static Uri TheTenant => new($"/api/v1/tenants/{TenantId}", UriKind.Relative);

    [Fact]
    public async Task TheInstallation_IsNamedByAnAdministrator_AndInvitationsCarryTheName()
    {
        var recorder = new MailRecorder();
        var admin = AdminClientRecording(recorder);
        try
        {
            var renamed = await admin.PutAsJsonAsync(TheTenant, new { name = "  Acme Works  " });
            Assert.Equal(HttpStatusCode.OK, renamed.StatusCode);
            Assert.Equal("Acme Works", (await BodyOfAsync(renamed)).GetProperty("name").GetString());
            Assert.Equal("Acme Works", (await BodyOfAsync(await admin.GetAsync(TheTenant))).GetProperty("name").GetString());
            var listed = await BodyOfAsync(await admin.GetAsync(new Uri("/api/v1/tenants", UriKind.Relative)));
            Assert.Equal("Acme Works", listed.EnumerateArray().Single().GetProperty("name").GetString());

            var (_, email, token) = await InviteAsync(admin, recorder);
            var mail = recorder.Sent.Last(m => m.Recipient == email).Message;
            Assert.Contains("Acme Works", mail.Text, StringComparison.Ordinal);
            var shown = await BodyOfAsync(await server.Client.GetAsync(ByToken(token)));
            Assert.Equal("Acme Works", shown.GetProperty("invitation").GetProperty("tenant_name").GetString());

            // Settings alone leave the name as it is.
            var settings = (await BodyOfAsync(await admin.GetAsync(TheTenant))).GetProperty("settings");
            var settingsOnly = await admin.PutAsJsonAsync(TheTenant, new { settings });
            Assert.Equal("Acme Works", (await BodyOfAsync(settingsOnly)).GetProperty("name").GetString());
        }
        finally
        {
            Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync(TheTenant, new { name = "Default" })).StatusCode);
        }
    }

    [Theory]
    [InlineData("x")]
    [InlineData("   ")]
    public async Task ANameTooShort_IsRefused_WithTheFieldNamed(string name)
    {
        var admin = AdminClient(AdminKey);
        await AssertRefusedAsync(await admin.PutAsJsonAsync(TheTenant, new { name }), HttpStatusCode.BadRequest, "invalid_request", "name");
    }

    [Fact]
    public async Task ANameThatIsNotText_IsRefused()
    {
        var admin = AdminClient(AdminKey);
        await AssertRefusedAsync(await admin.PutAsJsonAsync(TheTenant, new { name = 42 }), HttpStatusCode.BadRequest, "invalid_request", "name");
        await AssertRefusedAsync(await admin.PutAsJsonAsync(TheTenant, new { name = new string('a', 256) }), HttpStatusCode.BadRequest, "invalid_request", "name");
    }
}
