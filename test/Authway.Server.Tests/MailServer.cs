using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Authway.Server.Tests;

/// <summary>A mail server of the test's own on this machine, which takes a message or refuses one step of it as it is told.</summary>
internal sealed class MailServer : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _serving;

    public MailServer()
    {
        _listener.Start();
        _serving = ServeAsync();
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <summary>What the server answers to a line that begins so, instead of taking it.</summary>
    public Dictionary<string, string> Answers { get; } = [];

    public string Greeting { get; set; } = "220 mail.example.test ESMTP";

    /// <summary>What it offers after the greeting.</summary>
    public string[] Offers { get; set; } = ["SMTPUTF8"];

    public X509Certificate2? Certificate { get; set; }

    /// <summary>TLS from the first byte.</summary>
    public bool Implicit { get; set; }

    /// <summary>Said in the clear right after the answer to STARTTLS.</summary>
    public string Injected { get; set; } = string.Empty;

    /// <summary>What happens before it says that it took a message.</summary>
    public Func<Task>? BeforeTaking { get; set; }

    /// <summary>What was said to it, the content of messages aside; a line that came encrypted begins with <c>*</c>.</summary>
    public ConcurrentQueue<string> Heard { get; } = new();

    public ConcurrentQueue<string> Taken { get; } = new();

    /// <summary>A certificate for this machine, or another name, that signs itself.</summary>
    public static X509Certificate2 SelfSigned(string name = "localhost")
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(name);
        if (name == "localhost")
        {
            names.AddIpAddress(IPAddress.Loopback);
        }

        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pfx), null);
    }

    private async Task ServeAsync()
    {
        try
        {
            while (true)
            {
                var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                _ = TalkAsync(client);
            }
        }
        catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException)
        {
        }
    }

    private async Task TalkAsync(TcpClient client)
    {
        using var _ = client;
        try
        {
            Stream stream = client.GetStream();
            var encrypted = false;
            async Task EncryptAsync()
            {
                var tls = new SslStream(stream);
                await tls.AuthenticateAsServerAsync(Certificate!);
                (stream, encrypted) = (tls, true);
            }

            async Task SayAsync(string line) => await stream.WriteAsync(Encoding.UTF8.GetBytes(line + "\r\n"), _stop.Token);

            if (Implicit)
            {
                await EncryptAsync();
            }

            if (Greeting.Length == 0)
            {
                await Task.Delay(Timeout.Infinite, _stop.Token);
            }

            await SayAsync(Greeting);
            var signingIn = 0;
            while (await ReadLineAsync(stream) is { } line)
            {
                Heard.Enqueue((encrypted ? "*" : string.Empty) + line);
                var verb = line.Split(' ', ':')[0];
                if (Answers.FirstOrDefault(a => line.StartsWith(a.Key, StringComparison.Ordinal)) is { Value: { } answer })
                {
                    await SayAsync(answer);
                    continue;
                }

                if (signingIn > 0)
                {
                    await SayAsync(--signingIn == 0 ? "235 2.7.0 Accepted" : "334 UGFzc3dvcmQ6");
                    continue;
                }

                switch (verb)
                {
                    case "EHLO":
                        string[] lines = ["mail.example.test", .. Offers, .. Certificate is not null && !encrypted ? ["STARTTLS"] : Array.Empty<string>()];
                        await SayAsync(string.Join("\r\n", lines.Select((l, i) => $"250{(i == lines.Length - 1 ? ' ' : '-')}{l}")));
                        break;
                    case "STARTTLS":
                        await SayAsync("220 Go ahead" + (Injected.Length > 0 ? "\r\n" + Injected : string.Empty));
                        await EncryptAsync();
                        break;
                    case "AUTH" when line == "AUTH LOGIN":
                        signingIn = 2;
                        await SayAsync("334 VXNlcm5hbWU6");
                        break;
                    case "AUTH":
                        await SayAsync("235 2.7.0 Accepted");
                        break;
                    case "DATA":
                        await SayAsync("354 Go on");
                        var content = new StringBuilder();
                        while (await ReadLineAsync(stream) is { } next && next != ".")
                        {
                            content.Append(next).Append("\r\n");
                        }

                        if (BeforeTaking is { } before)
                        {
                            await before();
                        }

                        Taken.Enqueue(content.ToString());
                        await SayAsync("250 2.0.0 Taken");
                        break;
                    case "QUIT":
                        await SayAsync("221 Bye");
                        return;
                    default:
                        await SayAsync("250 2.1.0 Ok");
                        break;
                }
            }
        }
        catch (Exception exception) when (exception is IOException or OperationCanceledException or System.Security.Authentication.AuthenticationException)
        {
        }
    }

    private async Task<string?> ReadLineAsync(Stream stream)
    {
        var line = new List<byte>();
        var one = new byte[1];
        while (await stream.ReadAsync(one, _stop.Token) == 1)
        {
            if (one[0] == (byte)'\n')
            {
                return Encoding.UTF8.GetString([.. line]).TrimEnd('\r');
            }

            line.Add(one[0]);
        }

        return null;
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        await _serving;
        _listener.Dispose();
        _stop.Dispose();
    }
}
