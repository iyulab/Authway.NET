using System.Net;
using System.Net.Http.Json;

namespace Authway.Server.Tests;

/// <summary>
/// An installation that sends no mail (no mail server configured) still invites people: the administrator is given
/// the link the mail would have carried, once, where the invitation is made — the token is kept only as a hash, so it
/// cannot be shown again. An installation that sends mail never hands the link out: whoever accepts proves the address.
/// </summary>
public abstract partial class ServerTests
{
    private static Uri ResendAt(string id) => new($"/api/v1/invitations/{id}/resend", UriKind.Relative);

    private static string TokenOf(string acceptUrl)
    {
        var query = new Uri(acceptUrl).Query.TrimStart('?').Split('&').Single(p => p.StartsWith("token=", StringComparison.Ordinal));
        return Uri.UnescapeDataString(query["token=".Length..]);
    }

    [Fact]
    public async Task WithoutMail_TheAdministratorIsGivenTheLink_AndItWorks()
    {
        var admin = AdminClient(AdminKey);
        var email = NewAddress();

        var created = await admin.PostAsJsonAsync(Invitations, new { email });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var body = await BodyOfAsync(created);
        var link = body.GetProperty("accept_url").GetString()!;
        Assert.Contains("/invitation/accept?token=", link, StringComparison.Ordinal);

        var shown = await BodyOfAsync(await server.Client.GetAsync(ByToken(TokenOf(link))));
        Assert.Equal(email, shown.GetProperty("invitation").GetProperty("email").GetString());

        // Asking again makes a new link, given once more; the old one stops working.
        var id = body.GetProperty("invitation").GetProperty("id").GetString()!;
        var resent = await BodyOfAsync(await admin.PostAsJsonAsync(ResendAt(id), new { }));
        var again = resent.GetProperty("accept_url").GetString()!;
        Assert.NotEqual(link, again);
        Assert.Equal(HttpStatusCode.NotFound, (await server.Client.GetAsync(ByToken(TokenOf(link)))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await server.Client.PostAsJsonAsync(AcceptAt, new { token = TokenOf(again), password = Password })).StatusCode);

        // The link is not part of what the invitation is afterwards.
        var read = await BodyOfAsync(await admin.GetAsync(new Uri($"/api/v1/invitations/{id}", UriKind.Relative)));
        Assert.False(read.GetProperty("invitation").TryGetProperty("accept_url", out _));
    }

    [Fact]
    public async Task WithMail_TheLinkIsMailed_AndNotGivenToTheAdministrator()
    {
        var recorder = new MailRecorder();
        var admin = AdminClientRecording(recorder);
        var email = NewAddress();

        var created = await admin.PostAsJsonAsync(Invitations, new { email });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var body = await BodyOfAsync(created);
        Assert.False(body.TryGetProperty("accept_url", out _));
        Assert.Contains(recorder.Sent, m => m.Recipient == email);

        var id = body.GetProperty("invitation").GetProperty("id").GetString()!;
        var resent = await BodyOfAsync(await admin.PostAsJsonAsync(ResendAt(id), new { }));
        Assert.False(resent.TryGetProperty("accept_url", out _));
    }
}
