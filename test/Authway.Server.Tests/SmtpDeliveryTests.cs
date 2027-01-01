using System.Net.Mail;
using System.Text;
using System.Text.RegularExpressions;
using Authway.Server.Mail;

namespace Authway.Server.Tests;

/// <summary>Handing a message to a mail server: what is said to it, when nothing is, and why it was refused.</summary>
public sealed class SmtpDeliveryTests
{
    private static readonly Message Hello = new("안녕하세요 «한강건설» — 초대가 도착했습니다, 확인해 주세요", "<p>안녕</p>\n.\n", "안녕\n.\n");

    private static MailConnection To(MailServer server, MailEncryption encryption = MailEncryption.None, string? user = null, string? password = null, string from = "no-reply@example.test") =>
        new("127.0.0.1", server.Port, encryption, user, password, new MailAddress(from));

    private static async Task<MailNotAcceptedException> RefusedAsync(MailConnection connection) =>
        await Assert.ThrowsAsync<MailNotAcceptedException>(() => SmtpDelivery.SendAsync(connection, "person@example.test", Hello, MailPatience.Trying, CancellationToken.None));

    [Fact]
    public async Task AMessage_ArrivesWhole()
    {
        await using var server = new MailServer();
        await SmtpDelivery.SendAsync(To(server, from: "Authway 알림 <no-reply@example.test>"), "person@example.test", Hello, MailPatience.Trying, CancellationToken.None);

        Assert.Contains("MAIL FROM:<no-reply@example.test>", server.Heard);
        Assert.Contains("RCPT TO:<person@example.test>", server.Heard);
        var message = Assert.Single(server.Taken);
        Assert.All(message.Split("\r\n"), line => Assert.True(Ascii.IsValid(line) && line.Length <= 78, line));
        var words = Regex.Match(message, @"^Subject: ([^\r]*(?:\r\n [^\r]*)*)", RegexOptions.Multiline, TimeSpan.FromSeconds(1)).Groups[1].Value;
        Assert.Equal(Hello.Subject, string.Concat(Regex.Matches(words, @"=\?utf-8\?B\?([^?]+)\?=", RegexOptions.None, TimeSpan.FromSeconds(1)).Select(w => Encoding.UTF8.GetString(Convert.FromBase64String(w.Groups[1].Value)))));
        var parts = Regex.Matches(message, @"Content-Transfer-Encoding: base64\r\n\r\n([A-Za-z0-9+/=\r\n]+)\r\n--", RegexOptions.None, TimeSpan.FromSeconds(1));
        Assert.Equal([Hello.Text, Hello.Html], parts.Select(p => Encoding.UTF8.GetString(Convert.FromBase64String(p.Groups[1].Value)).ReplaceLineEndings("\n")));
    }

    [Theory]
    [InlineData(false, "AUTH PLAIN LOGIN")]
    [InlineData(true, "AUTH LOGIN")]
    public async Task AUserAndPassword_AreSaidOnlyEncrypted(bool fromTheFirstByte, string offer)
    {
        var encryption = fromTheFirstByte ? MailEncryption.Tls : MailEncryption.StartTls;
        using var certificate = MailServer.SelfSigned();
        await using var server = new MailServer { Certificate = certificate, Implicit = fromTheFirstByte, Offers = [offer] };
        await SmtpDelivery.SendAsync(To(server, encryption, "authway", "correct horse"), "person@example.test", Hello, MailPatience.Trying, CancellationToken.None, trusted: certificate);

        Assert.Single(server.Taken);
        Assert.All(server.Heard.Where(l => !l.Contains("EHLO", StringComparison.Ordinal) && l != "STARTTLS"), line => Assert.StartsWith("*", line, StringComparison.Ordinal));
        Assert.Contains(server.Heard, l => l.Contains(Convert.ToBase64String(Encoding.UTF8.GetBytes(offer.Contains("PLAIN", StringComparison.Ordinal) ? "\0authway\0correct horse" : "correct horse")), StringComparison.Ordinal));
    }

    [Fact]
    public async Task AServerThatCannotBeTrusted_IsToldNothing()
    {
        using var certificate = MailServer.SelfSigned();
        await using var unknown = new MailServer { Certificate = certificate, Offers = ["AUTH PLAIN"] };
        Assert.Equal(MailRefusal.Certificate, (await RefusedAsync(To(unknown, MailEncryption.StartTls, "authway", "secret"))).Reason);

        using var another = MailServer.SelfSigned("another.example.test");
        await using var misnamed = new MailServer { Certificate = another, Implicit = true };
        var refused = await Assert.ThrowsAsync<MailNotAcceptedException>(() =>
            SmtpDelivery.SendAsync(To(misnamed, MailEncryption.Tls, "authway", "secret"), "person@example.test", Hello, MailPatience.Trying, CancellationToken.None, trusted: another));
        Assert.Equal(MailRefusal.Certificate, refused.Reason);

        await using var plain = new MailServer { Offers = ["AUTH PLAIN"] };
        Assert.Equal(MailRefusal.NoEncryption, (await RefusedAsync(To(plain, MailEncryption.StartTls, "authway", "secret"))).Reason);

        await using var injecting = new MailServer { Certificate = certificate, Injected = "250 AUTH PLAIN" };
        var injected = await Assert.ThrowsAsync<MailNotAcceptedException>(() =>
            SmtpDelivery.SendAsync(To(injecting, MailEncryption.StartTls, "authway", "secret"), "person@example.test", Hello, MailPatience.Trying, CancellationToken.None, trusted: certificate));
        Assert.Equal(MailRefusal.NoEncryption, injected.Reason);

        Assert.All(new[] { unknown, misnamed, plain, injecting }, server => Assert.DoesNotContain(server.Heard, l => l.Contains("AUTH", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData("MAIL", "550 5.7.60 Not allowed to send as", "sender_refused")]
    [InlineData("RCPT", "550 5.1.1 No such user", "recipient_refused")]
    [InlineData("DATA", "451 4.3.0 Try later", "message_refused")]
    public async Task ARefusedStep_IsNamed_WithWhatTheServerSaid(string step, string said, string reason)
    {
        await using var server = new MailServer { Answers = { [step] = said } };
        var refused = await RefusedAsync(To(server));
        Assert.Equal((reason, said), (refused.Reason, refused.Said));
        Assert.Empty(server.Taken);
    }

    [Fact]
    public async Task ARefusedPassword_IsNamed_AndNeverQuoted()
    {
        using var certificate = MailServer.SelfSigned();
        await using var server = new MailServer { Certificate = certificate, Offers = ["AUTH PLAIN"], Answers = { ["AUTH"] = "535 5.7.8 Authentication credentials invalid" } };
        async Task<MailNotAcceptedException> TryAsync() => await Assert.ThrowsAsync<MailNotAcceptedException>(() =>
            SmtpDelivery.SendAsync(To(server, MailEncryption.StartTls, "authway", "secret"), "person@example.test", Hello, MailPatience.Trying, CancellationToken.None, trusted: certificate));

        var refused = await TryAsync();
        Assert.Equal((MailRefusal.Credentials, "535 5.7.8 Authentication credentials invalid"), (refused.Reason, refused.Said));

        server.Answers["AUTH"] = "535 No account with password secret";
        refused = await TryAsync();
        Assert.Equal((MailRefusal.Credentials, null), (refused.Reason, refused.Said));
    }

    [Fact]
    public async Task WhatIsNoMailServer_IsNotQuoted()
    {
        await using var web = new MailServer { Greeting = "HTTP/1.1 400 Bad Request" };
        await using var busy = new MailServer { Greeting = "554 internal service, build 42" };
        foreach (var server in new[] { web, busy })
        {
            var refused = await RefusedAsync(To(server));
            Assert.Equal((MailRefusal.NoAnswer, null), (refused.Reason, refused.Said));
        }

        int closed;
        await using (var gone = new MailServer())
        {
            closed = gone.Port;
        }

        Assert.Equal(MailRefusal.NoAnswer, (await RefusedAsync(new MailConnection("127.0.0.1", closed, MailEncryption.None, null, null, new MailAddress("no-reply@example.test")))).Reason);
    }

    [Fact]
    public async Task AServer_IsWaitedFor_AsLongAsItIsGiven()
    {
        var brief = new MailPatience(TimeSpan.FromMilliseconds(300), TimeSpan.FromSeconds(30));
        await using var silent = new MailServer { Greeting = string.Empty };
        var refused = await Assert.ThrowsAsync<MailNotAcceptedException>(() => SmtpDelivery.SendAsync(To(silent), "person@example.test", Hello, brief, CancellationToken.None));
        Assert.Equal(MailRefusal.NoAnswer, refused.Reason);

        // One that looks through a message before it takes it is waited for when the message matters.
        await using var slow = new MailServer { BeforeTaking = () => Task.Delay(1500) };
        await Assert.ThrowsAsync<MailNotAcceptedException>(() => SmtpDelivery.SendAsync(To(slow), "person@example.test", Hello, brief, CancellationToken.None));
        await SmtpDelivery.SendAsync(To(slow), "person@example.test", Hello, MailPatience.Delivering, CancellationToken.None);
        Assert.True(MailPatience.Delivering.Step > MailPatience.Trying.Whole);
    }

    [Theory]
    [InlineData("person@example.test>\r\nRCPT TO:<other@example.test")]
    [InlineData("person @example.test")]
    [InlineData("person@-\u00fc-.example.test")]
    public async Task AnAddressThatCouldAddACommand_IsNotSentTo(string recipient)
    {
        await using var server = new MailServer();
        var refused = await Assert.ThrowsAsync<MailNotAcceptedException>(() => SmtpDelivery.SendAsync(To(server), recipient, Hello, MailPatience.Trying, CancellationToken.None));
        Assert.Equal(MailRefusal.Recipient, refused.Reason);
        Assert.Empty(server.Heard);
    }
}
