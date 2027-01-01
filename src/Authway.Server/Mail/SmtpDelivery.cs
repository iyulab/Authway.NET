using System.Globalization;
using System.Net.Mail;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Authway.Server.Mail;

/// <summary>How a connection to a mail server is encrypted.</summary>
internal enum MailEncryption
{
    None,

    /// <summary>The conversation begins in the clear and turns to TLS before anything is said (RFC 3207).</summary>
    StartTls,

    /// <summary>TLS from the first byte (RFC 8314).</summary>
    Tls,
}

/// <summary>A mail server, how to sign in to it, and who the messages are from.</summary>
internal sealed record MailConnection(string Host, int Port, MailEncryption Encryption, string? User, string? Password, MailAddress From)
{
    /// <summary>Says nothing of the password where a record would print itself.</summary>
    public override string ToString() => $"{Host}:{Port.ToString(CultureInfo.InvariantCulture)}";
}

/// <summary>Why a mail server did not take a message, in the words the contract has for it.</summary>
internal static class MailRefusal
{
    public const string NoAnswer = "no_answer";
    public const string NoEncryption = "encryption_unavailable";
    public const string Certificate = "certificate_invalid";
    public const string Credentials = "credentials_refused";
    public const string Sender = "sender_refused";
    public const string Recipient = "recipient_refused";
    public const string Message = "message_refused";
}

/// <summary>A mail server did not take a message. What it said is kept only when it greeted as a mail server.</summary>
internal sealed class MailNotAcceptedException(string reason, string? said = null, Exception? inner = null)
    : Exception($"The mail server did not take the message: {reason}{(said is null ? string.Empty : $" ({said})")}", inner)
{
    public string Reason => reason;

    public string? Said => said;
}

/// <summary>How long a mail server may take.</summary>
/// <param name="Step">Over one step.</param>
/// <param name="Whole">Over the whole of it, for a server that answers a little at a time.</param>
internal sealed record MailPatience(TimeSpan Step, TimeSpan Whole)
{
    /// <summary>While someone waits to hear whether a connection works.</summary>
    public static readonly MailPatience Trying = new(TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30));

    /// <summary>For a message: a server may keep a sender waiting on purpose, or look through what it was handed before it answers.</summary>
    public static readonly MailPatience Delivering = new(TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(5));
}

/// <summary>
/// Hands one message to a mail server over SMTP (RFC 5321): with STARTTLS or TLS and a certificate the machine trusts,
/// and a user and password when there are any. Written here because what the framework has speaks no TLS from the first
/// byte and does not say which step was refused, which is what whoever sets the connection up has to be told.
/// </summary>
internal sealed class SmtpDelivery : IAsyncDisposable
{
    private const int MostLine = 2048;
    private const int MostLines = 100;
    private const int MostSaid = 200;

    private readonly MailConnection _connection;
    private readonly X509Certificate2? _trusted;
    private readonly TimeSpan _step;
    private readonly CancellationToken _whole;
    private readonly TcpClient _tcp = new();
    private readonly byte[] _buffer = new byte[4096];
    private Stream _stream = Stream.Null;
    private int _start;
    private int _end;
    private bool _greeted;

    private SmtpDelivery(MailConnection connection, X509Certificate2? trusted, TimeSpan step, CancellationToken whole)
    {
        _step = step;
        _trusted = trusted;
        _connection = connection;
        _whole = whole;
    }

    /// <param name="trusted">A certificate authority to trust instead of the machine's, for a test.</param>
    /// <exception cref="MailNotAcceptedException">The server did not take the message, or is none.</exception>
    public static async Task SendAsync(MailConnection connection, string recipient, Message message, MailPatience patience, CancellationToken cancellationToken, X509Certificate2? trusted = null)
    {
        using var whole = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        whole.CancelAfter(patience.Whole);
        await using var delivery = new SmtpDelivery(connection, trusted, patience.Step, whole.Token);
        try
        {
            await delivery.HandOverAsync(recipient, message);
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested && exception is OperationCanceledException or IOException or SocketException or AuthenticationException)
        {
            throw new MailNotAcceptedException(MailRefusal.NoAnswer, inner: exception);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stream.DisposeAsync();
        _tcp.Dispose();
    }

    private async Task HandOverAsync(string recipient, Message message)
    {
        var to = Address(recipient) ?? throw new MailNotAcceptedException(MailRefusal.Recipient);
        var from = Address(_connection.From.Address) ?? throw new MailNotAcceptedException(MailRefusal.Sender);

        using (var step = NextStep())
        {
            await _tcp.ConnectAsync(_connection.Host, _connection.Port, step.Token);
        }

        _stream = _tcp.GetStream();
        if (_connection.Encryption == MailEncryption.Tls)
        {
            await EncryptAsync();
        }

        // Anything may listen at the address: what does not greet as a mail server is not quoted, nor told apart from silence.
        if (await ReadAsync() is not { Code: 220 })
        {
            throw new MailNotAcceptedException(MailRefusal.NoAnswer);
        }

        _greeted = true;
        var offers = await GreetAsync();
        if (_connection.Encryption == MailEncryption.StartTls)
        {
            if (!offers.ContainsKey("STARTTLS") || await SayAsync("STARTTLS") is not { Code: 220 })
            {
                throw new MailNotAcceptedException(MailRefusal.NoEncryption);
            }

            // What came in the clear after the answer is not part of the encrypted conversation (CVE-2011-0411).
            if (_start != _end)
            {
                throw new MailNotAcceptedException(MailRefusal.NoEncryption);
            }

            await EncryptAsync();
            offers = await GreetAsync();
        }

        // One that offers no sign-in asks for none here: what it does not let the sender do, it says at the next step.
        if (!string.IsNullOrEmpty(_connection.User) && offers.TryGetValue("AUTH", out var ways))
        {
            await SignInAsync(ways.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        }

        var international = !Ascii.IsValid(from) || !Ascii.IsValid(to);
        if (international && !offers.ContainsKey("SMTPUTF8"))
        {
            throw new MailNotAcceptedException(Ascii.IsValid(to) ? MailRefusal.Sender : MailRefusal.Recipient);
        }

        Expect(await SayAsync($"MAIL FROM:<{from}>{(international ? " SMTPUTF8" : string.Empty)}"), 250, MailRefusal.Sender);
        var taken = await SayAsync($"RCPT TO:<{to}>");
        if (taken.Code != 251)
        {
            Expect(taken, 250, MailRefusal.Recipient);
        }

        Expect(await SayAsync("DATA"), 354, MailRefusal.Message);
        Expect(await SayAsync(Written(_connection.From, from, to, message, DateTimeOffset.UtcNow) + "\r\n."), 250, MailRefusal.Message);

        // The message is the server's now, whatever becomes of the goodbye.
        try
        {
            await SayAsync("QUIT");
        }
        catch (Exception exception) when (exception is IOException or OperationCanceledException or MailNotAcceptedException)
        {
        }
    }

    private async Task<Dictionary<string, string>> GreetAsync()
    {
        var name = new string([.. Environment.MachineName.Where(c => char.IsAsciiLetterOrDigit(c) || c == '-')]).Trim('-');
        name = name.Length == 0 ? "localhost" : name;
        var answer = await SayAsync($"EHLO {name}");
        if (answer.Code != 250)
        {
            Expect(await SayAsync($"HELO {name}"), 250, MailRefusal.Message);
            return [];
        }

        var offers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in answer.Lines.Skip(1))
        {
            var parts = line.Split(' ', 2);
            offers[parts[0]] = parts.Length > 1 ? parts[1] : string.Empty;
        }

        return offers;
    }

    private async Task SignInAsync(string[] ways)
    {
        var user = _connection.User!;
        var password = _connection.Password ?? string.Empty;
        Reply answer;
        if (ways.Contains("PLAIN", StringComparer.OrdinalIgnoreCase))
        {
            answer = await SayAsync("AUTH PLAIN " + Base64($"\0{user}\0{password}"));
        }
        else if (ways.Contains("LOGIN", StringComparer.OrdinalIgnoreCase))
        {
            answer = await SayAsync("AUTH LOGIN");
            if (answer.Code == 334)
            {
                answer = await SayAsync(Base64(user));
            }

            if (answer.Code == 334)
            {
                answer = await SayAsync(Base64(password));
            }
        }
        else
        {
            throw new MailNotAcceptedException(MailRefusal.Credentials);
        }

        Expect(answer, 235, MailRefusal.Credentials);
    }

    private async Task EncryptAsync()
    {
        var refused = false;
        var encrypted = new SslStream(_stream, leaveInnerStreamOpen: false);
        _stream = encrypted;
        using var step = NextStep();
        try
        {
            await encrypted.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions
                {
                    TargetHost = _connection.Host,
                    CertificateChainPolicy = _trusted is null ? null : new X509ChainPolicy
                    {
                        TrustMode = X509ChainTrustMode.CustomRootTrust,
                        CustomTrustStore = { _trusted },
                        RevocationMode = X509RevocationMode.NoCheck,
                    },
                    RemoteCertificateValidationCallback = (_, _, _, errors) => !(refused = errors != SslPolicyErrors.None),
                },
                step.Token);
        }
        catch (AuthenticationException exception)
        {
            throw new MailNotAcceptedException(refused ? MailRefusal.Certificate : _greeted ? MailRefusal.NoEncryption : MailRefusal.NoAnswer, inner: exception);
        }
    }

    private void Expect(Reply reply, int code, string reason)
    {
        if (reply.Code != code)
        {
            throw new MailNotAcceptedException(reason, Quoted(reply));
        }
    }

    /// <summary>One line of what the server said, without what a page should not show: control characters, or the password should it echo it.</summary>
    private string? Quoted(Reply reply)
    {
        var said = $"{reply.Code.ToString(CultureInfo.InvariantCulture)} {string.Join(' ', reply.Lines)}";
        said = new string([.. said.Where(c => !char.IsControl(c))]).Trim();
        if (_connection.Password is { Length: > 0 } password
            && (said.Contains(password, StringComparison.Ordinal) || said.Contains(Base64(password), StringComparison.Ordinal)
                || said.Contains(Base64($"\0{_connection.User}\0{password}"), StringComparison.Ordinal)))
        {
            return null;
        }

        return said.Length <= MostSaid ? said : said[..MostSaid] + "…";
    }

    private CancellationTokenSource NextStep()
    {
        var step = CancellationTokenSource.CreateLinkedTokenSource(_whole);
        step.CancelAfter(_step);
        return step;
    }

    private async Task<Reply> SayAsync(string line)
    {
        using (var step = NextStep())
        {
            await _stream.WriteAsync(Encoding.UTF8.GetBytes(line + "\r\n"), step.Token);
            await _stream.FlushAsync(step.Token);
        }

        return await ReadAsync();
    }

    private sealed record Reply(int Code, IReadOnlyList<string> Lines);

    private async Task<Reply> ReadAsync()
    {
        using var step = NextStep();
        var lines = new List<string>();
        while (lines.Count < MostLines)
        {
            var line = await ReadLineAsync(step.Token);
            if (line.Length < 3 || !int.TryParse(line.AsSpan(0, 3), NumberStyles.None, CultureInfo.InvariantCulture, out var code) || (line.Length > 3 && line[3] is not (' ' or '-')))
            {
                break;
            }

            lines.Add(line.Length > 4 ? line[4..] : string.Empty);
            if (line.Length == 3 || line[3] == ' ')
            {
                return new Reply(code, lines);
            }
        }

        throw new MailNotAcceptedException(MailRefusal.NoAnswer);
    }

    private async Task<string> ReadLineAsync(CancellationToken cancellation)
    {
        var line = new List<byte>();
        while (line.Count < MostLine)
        {
            if (_start == _end)
            {
                _start = 0;
                _end = await _stream.ReadAsync(_buffer, cancellation);
                if (_end == 0)
                {
                    break;
                }
            }

            var next = _buffer[_start++];
            if (next == (byte)'\n')
            {
                return Encoding.UTF8.GetString([.. line]).TrimEnd('\r');
            }

            line.Add(next);
        }

        throw new MailNotAcceptedException(MailRefusal.NoAnswer);
    }

    // ---- the message ----------------------------------------------------------------------

    private static string Base64(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text));

    /// <summary>An address as the conversation names it, its domain in ASCII. None for one that no mail goes to, or that could add a command of its own.</summary>
    private static string? Address(string address)
    {
        if (address.Any(c => char.IsControl(c) || c is ' ' or '<' or '>') || address.LastIndexOf('@') is not (> 0 and var at))
        {
            return null;
        }

        var domain = address[(at + 1)..];
        try
        {
            return Ascii.IsValid(domain) ? address : $"{address[..at]}@{new IdnMapping().GetAscii(domain)}";
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>The message as it is sent (RFC 5322), its texts in Base64: no line is too long, and none begins with a dot.</summary>
    private static string Written(MailAddress sender, string from, string to, Message message, DateTimeOffset at)
    {
        var boundary = Guid.NewGuid().ToString("N");
        var lines = new List<string>
        {
            sender.DisplayName.Length > 0 ? $"From: {Words(sender.DisplayName)}\r\n <{from}>" : $"From: <{from}>",
            $"To: <{to}>",
            $"Subject: {Words(message.Subject)}",
            $"Date: {at.ToString("ddd, dd MMM yyyy HH:mm:ss", CultureInfo.InvariantCulture)} +0000",
            $"Message-ID: <{Guid.NewGuid():N}@{from[(from.LastIndexOf('@') + 1)..]}>",
            "Auto-Submitted: auto-generated",
            "MIME-Version: 1.0",
            $"Content-Type: multipart/alternative;\r\n boundary=\"{boundary}\"",
            string.Empty,
        };
        foreach (var (type, body) in new[] { ("plain", message.Text), ("html", message.Html) })
        {
            lines.Add($"--{boundary}");
            lines.Add($"Content-Type: text/{type}; charset=utf-8");
            lines.Add("Content-Transfer-Encoding: base64");
            lines.Add(string.Empty);
            lines.Add(Convert.ToBase64String(Encoding.UTF8.GetBytes(body.ReplaceLineEndings("\r\n")), Base64FormattingOptions.InsertLineBreaks));
        }

        lines.Add($"--{boundary}--");
        return string.Join("\r\n", lines);
    }

    /// <summary>A text in a header, in encoded words (RFC 2047) of whole characters, each on a line of its own.</summary>
    private static string Words(string text)
    {
        const int MostBytes = 42;
        var words = new List<string>();
        var word = new StringBuilder();
        var bytes = 0;
        foreach (var rune in text.EnumerateRunes())
        {
            if (bytes + rune.Utf8SequenceLength > MostBytes)
            {
                words.Add(word.ToString());
                word.Clear();
                bytes = 0;
            }

            word.Append(rune);
            bytes += rune.Utf8SequenceLength;
        }

        words.Add(word.ToString());
        return string.Join("\r\n ", words.Select(w => $"=?utf-8?B?{Base64(w)}?="));
    }
}
