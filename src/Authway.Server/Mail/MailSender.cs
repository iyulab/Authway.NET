using System.Net.Mail;
using System.Security.Cryptography;
using System.Text.Json;
using Authway.Data;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Authway.Server.Mail;

/// <summary>Sends a rendered message to one address.</summary>
public interface IMailSender
{
    /// <summary>Hands the message to the mail server; a message that could not be handed over is an exception, never a silence.</summary>
    Task SendAsync(string recipient, Message message, CancellationToken cancellationToken = default);

    /// <summary>
    /// Whether the installation sends mail at all, now: an administrator may connect a mail server or turn mail off while
    /// it runs. One that does not hands the link of an invitation to whoever makes it, instead of a mail that cannot go.
    /// </summary>
    Task<bool> SendsAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);
}

/// <summary>What an administrator chose on the settings page for the installation's mail, as it is kept.</summary>
/// <param name="Mode"><see cref="MailConnections.Own"/> or <see cref="MailConnections.None"/>.</param>
/// <param name="Password">Encrypted with the installation's keys.</param>
internal sealed record ChosenMail(string Mode, string? Host = null, int Port = 0, MailEncryption Encryption = MailEncryption.None, string? User = null, string? Password = null, string? From = null);

/// <summary>
/// Where the installation's mail goes out: the connection an administrator chose on the settings page, or else the one
/// the server is configured with — <c>Authway:Mail:Smtp:Host</c> (with <c>Port</c> 25, <c>User</c>, <c>Password</c>
/// and <c>Tls</c> as the server needs them) and the sender's address <c>Authway:Mail:From</c>. With neither, no mail is
/// sent.
/// </summary>
internal sealed class MailConnections(AuthwayDbContext db, IConfiguration configuration, IDataProtectionProvider protection)
{
    /// <summary>The connection the server is configured with.</summary>
    public const string Installed = "installed";

    /// <summary>A mail server an administrator named.</summary>
    public const string Own = "own";

    /// <summary>No mail is sent.</summary>
    public const string None = "none";

    /// <summary>The name of the setting that keeps what an administrator chose.</summary>
    public const string SettingName = "mail";

    private const int TlsPort = 465;

    private IDataProtector Seal => protection.CreateProtector("Authway.Mail");

    /// <summary>The sender of the connection the server is configured with; none when there is no such connection.</summary>
    public string? InstalledSender =>
        string.IsNullOrEmpty(configuration["Authway:Mail:Smtp:Host"]) ? null : configuration["Authway:Mail:From"] ?? string.Empty;

    /// <summary>What an administrator chose, and the row it is kept in, which differs after every save; null while the server's configuration counts.</summary>
    public async Task<(ChosenMail? Chosen, string Kept)> ChosenAsync(CancellationToken cancellationToken = default)
    {
        var kept = await db.Settings.AsNoTracking().Where(s => s.Name == SettingName).Select(s => s.Value).FirstOrDefaultAsync(cancellationToken);
        return (kept is null ? null : JsonSerializer.Deserialize<ChosenMail>(kept), kept ?? string.Empty);
    }

    public async Task<string> ModeAsync(CancellationToken cancellationToken = default) =>
        ModeOf((await ChosenAsync(cancellationToken)).Chosen);

    public string ModeOf(ChosenMail? chosen) => chosen?.Mode ?? (InstalledSender is null ? None : Installed);

    /// <summary>The connection mail goes out through now.</summary>
    /// <exception cref="InvalidOperationException">No mail is sent, or what is configured is not a connection.</exception>
    public async Task<MailConnection> CurrentAsync(CancellationToken cancellationToken = default)
    {
        if ((await ChosenAsync(cancellationToken)).Chosen is not { } chosen)
        {
            return InstalledConnection();
        }

        return chosen.Mode == Own
            ? new MailConnection(chosen.Host!, chosen.Port, chosen.Encryption, chosen.User, PasswordOf(chosen), new MailAddress(chosen.From!))
            : throw new InvalidOperationException("An administrator turned the installation's mail off.");
    }

    public MailConnection InstalledConnection()
    {
        var host = configuration["Authway:Mail:Smtp:Host"];
        if (string.IsNullOrEmpty(host))
        {
            throw new InvalidOperationException("No mail server is configured (Authway:Mail:Smtp:Host).");
        }

        var from = configuration["Authway:Mail:From"];
        if (string.IsNullOrEmpty(from))
        {
            throw new InvalidOperationException("No sender address is configured (Authway:Mail:From).");
        }

        if (!MailAddress.TryCreate(from, out var sender))
        {
            throw new InvalidOperationException("The configured sender address is none (Authway:Mail:From).");
        }

        var port = configuration.GetValue("Authway:Mail:Smtp:Port", 25);
        var encryption = !configuration.GetValue("Authway:Mail:Smtp:Tls", false) ? MailEncryption.None : port == TlsPort ? MailEncryption.Tls : MailEncryption.StartTls;
        return new MailConnection(host, port, encryption, configuration["Authway:Mail:Smtp:User"], configuration["Authway:Mail:Smtp:Password"], sender);
    }

    /// <summary>The password of a chosen connection; null when it has none, or the keys it was encrypted with are gone.</summary>
    public string? PasswordOf(ChosenMail chosen)
    {
        try
        {
            return chosen.Password is null ? null : Seal.Unprotect(chosen.Password);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    /// <summary>A connection as it is kept.</summary>
    public string Sealed(MailConnection own) => JsonSerializer.Serialize(new ChosenMail(
        Own, own.Host, own.Port, own.Encryption, own.User, own.Password is null ? null : Seal.Protect(own.Password), own.From.Address));
}

/// <summary>
/// Sends through the mail server the installation is connected to (<see cref="MailConnections"/>). One that is
/// connected to none says so when something asks for mail, instead of reporting a message as sent that was not.
/// </summary>
internal sealed class SmtpMailSender(IServiceScopeFactory scopes) : IMailSender
{
    public async Task<bool> SendsAsync(CancellationToken cancellationToken = default)
    {
        await using var scope = scopes.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<MailConnections>().ModeAsync(cancellationToken) != MailConnections.None;
    }

    public async Task SendAsync(string recipient, Message message, CancellationToken cancellationToken = default)
    {
        MailConnection connection;
        await using (var scope = scopes.CreateAsyncScope())
        {
            connection = await scope.ServiceProvider.GetRequiredService<MailConnections>().CurrentAsync(cancellationToken);
        }

        await SmtpDelivery.SendAsync(connection, recipient, message, MailPatience.Delivering, cancellationToken);
    }
}

/// <summary>The services that send mail.</summary>
public static class MailServices
{
    /// <summary>Adds the mail sender; a host's own <see cref="IMailSender"/> registered earlier is kept.</summary>
    public static IServiceCollection AddAuthwayMail(this IServiceCollection services)
    {
        services.TryAddScoped<MailConnections>();
        services.TryAddSingleton<IMailSender, SmtpMailSender>();
        return services;
    }
}
