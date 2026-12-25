using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml.Linq;
using Authway.Data;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;
using Microsoft.EntityFrameworkCore;

namespace Authway.Server;

/// <summary>
/// The certificate the data protection key ring is protected with where it is kept, if the installation names one
/// (<c>Authway:Keys:Certificate</c>), and those it was protected with before (<c>Authway:Keys:PreviousCertificates</c>).
/// With one, reading the database is not enough to read the keys in it. A certificate past its dates still opens
/// what it protects, so nothing stops working on the day it expires.
/// </summary>
internal sealed class KeyRingCertificates
{
    private const string CurrentSection = "Authway:Keys:Certificate";
    private const string PreviousSection = "Authway:Keys:PreviousCertificates";

    public KeyRingCertificates(IConfiguration configuration)
    {
        Current = Load(configuration.GetSection(CurrentSection));
        Previous = [.. configuration.GetSection(PreviousSection).GetChildren().Select(Load).OfType<X509Certificate2>()];
        if (Current is null && Previous.Count > 0)
        {
            throw new InvalidOperationException($"{PreviousSection} is set and {CurrentSection} is not: name the certificate that protects the keys from now on.");
        }
    }

    public X509Certificate2? Current { get; }

    public IReadOnlyList<X509Certificate2> Previous { get; }

    public static void Add(IDataProtectionBuilder protection, KeyRingCertificates certificates)
    {
        if (certificates.Current is { } current)
        {
            protection.ProtectKeysWithCertificate(current).UnprotectKeysWithAnyCertificate([current, .. certificates.Previous]);
        }
    }

    private static X509Certificate2? Load(IConfigurationSection section)
    {
        var file = section["File"];
        var thumbprint = section["Thumbprint"];
        if (string.IsNullOrWhiteSpace(file) && string.IsNullOrWhiteSpace(thumbprint))
        {
            // Half a setting is a mistake to hear about, not an installation that wants no certificate.
            return string.IsNullOrEmpty(section["Password"])
                ? null
                : throw new InvalidOperationException($"{section.Path}:Password is set without {section.Path}:File.");
        }

        if (!string.IsNullOrWhiteSpace(file) && !string.IsNullOrWhiteSpace(thumbprint))
        {
            throw new InvalidOperationException($"{section.Path} names both a File and a Thumbprint: give one of them.");
        }

        var certificate = string.IsNullOrWhiteSpace(file) ? FromStore(section.Path, thumbprint!) : FromFile(section, file);
        using var key = certificate.GetRSAPrivateKey();
        return key is not null
            ? certificate
            : throw new InvalidOperationException($"The certificate of {section.Path} has no RSA private key this server can read: without one it cannot open the keys it protects.");
    }

    private static X509Certificate2 FromFile(IConfigurationSection section, string file)
    {
        // The private key stays in memory: a service account may have no profile to keep it in. (macOS has no such keys.)
        var flags = OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;
        try
        {
            return X509CertificateLoader.LoadPkcs12FromFile(file, section["Password"], flags);
        }
        catch (Exception e) when (e is CryptographicException or IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException($"The certificate of {section.Path}:File cannot be read: it is a PKCS #12 file (.pfx, .p12) this server may read, opened with {section.Path}:Password.", e);
        }
    }

    private static X509Certificate2 FromStore(string setting, string thumbprint)
    {
        // Copied from a certificate dialog it comes with spaces, and sometimes with a mark that cannot be seen.
        var wanted = string.Concat(thumbprint.Where(char.IsAsciiHexDigit));
        foreach (var location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        {
            using var store = new X509Store(StoreName.My, location);
            try
            {
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            }
            catch (CryptographicException)
            {
                continue; // This machine has no such store.
            }

            if (store.Certificates.Find(X509FindType.FindByThumbprint, wanted, validOnly: false) is [var found, ..])
            {
                return found;
            }
        }

        throw new InvalidOperationException($"The certificate of {setting}:Thumbprint is not in the personal store of the server's account or of the machine.");
    }
}

/// <summary>
/// Brings the key ring as it is stored under the installation's certificate when the server starts, before the ring is
/// read: the framework protects the keys it makes from then on, and leaves those already there as they are — readable
/// by whoever reads the database, for as long as anything they protect is kept. The same goes for the keys under a
/// certificate that was replaced. A ring this server cannot open stops it here: it would otherwise make a new key
/// beside the ones it cannot read, and refuse every sign-in.
/// </summary>
internal sealed partial class ProtectKeyRing(
    IServiceScopeFactory scopes,
    IServiceProvider services,
    KeyRingCertificates certificates,
    ILoggerFactory loggers) : IHostedService
{
    private static readonly XNamespace DataProtection = "http://schemas.asp.net/2015/03/dataProtection";
    private static readonly XNamespace Signature = "http://www.w3.org/2000/09/xmldsig#";

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthwayDbContext>();
        var changed = 0;
        foreach (var stored in await db.DataProtectionKeys.ToListAsync(cancellationToken))
        {
            if (stored.Xml is not null && Protected(XElement.Parse(stored.Xml)) is { } now)
            {
                stored.Xml = now.ToString(SaveOptions.DisableFormatting);
                changed++;
            }
        }

        if (changed > 0)
        {
            await db.SaveChangesAsync(cancellationToken);
            var logger = loggers.CreateLogger<ProtectKeyRing>();
            LogProtected(logger, changed);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>The key with its secret under the current certificate; null where it is as it should be.</summary>
    private XElement? Protected(XElement key)
    {
        var changed = false;
        foreach (var secret in key.Descendants(DataProtection + "encryptedSecret").ToList())
        {
            var protectedWith = secret.Descendants(Signature + "X509Certificate").FirstOrDefault()?.Value;
            var with = protectedWith is null ? null : X509CertificateLoader.LoadCertificate(Convert.FromBase64String(protectedWith));
            if (with is not null && certificates.Current is { } current && Same(with, current))
            {
                continue;
            }

            if (with is null || !certificates.Previous.Any(c => Same(with, c)))
            {
                throw new InvalidOperationException(
                    $"The key ring in the database is protected with {(with is null ? "something this server does not know" : $"the certificate {with.Thumbprint}")}, " +
                    "which this server was not given: name it as Authway:Keys:Certificate, or, where another has taken its place, in Authway:Keys:PreviousCertificates.");
            }

            secret.ReplaceWith(Encrypt(new EncryptedXmlDecryptor(services).Decrypt(secret.Elements().Single())));
            changed = true;
        }

        if (certificates.Current is not null)
        {
            foreach (var secret in key.Descendants().Where(e => (bool?)e.Attribute(DataProtection + "requiresEncryption") == true).ToList())
            {
                secret.ReplaceWith(Encrypt(secret));
                changed = true;
            }
        }

        return changed ? key : null;
    }

    /// <summary>A secret as the framework writes one it protects.</summary>
    private XElement Encrypt(XElement secret)
    {
        var encrypted = new CertificateXmlEncryptor(certificates.Current!, loggers).Encrypt(secret);
        return new XElement(
            DataProtection + "encryptedSecret",
            new XAttribute("decryptorType", encrypted.DecryptorType.AssemblyQualifiedName!),
            encrypted.EncryptedElement);
    }

    private static bool Same(X509Certificate2 one, X509Certificate2 other) => one.RawDataMemory.Span.SequenceEqual(other.RawDataMemory.Span);

    [LoggerMessage(Level = LogLevel.Information, Message = "Protected {Count} stored keys with the certificate of Authway:Keys:Certificate.")]
    private static partial void LogProtected(ILogger logger, int count);
}
