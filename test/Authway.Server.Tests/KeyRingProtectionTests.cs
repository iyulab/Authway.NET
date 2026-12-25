using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Authway.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;

namespace Authway.Server.Tests;

/// <summary>
/// An installation that names a certificate keeps its keys under it: from the start, when it names one later, and when
/// it replaces it. Without the certificate the server does not start, and says which one it needs.
/// </summary>
public abstract partial class ServerTests
{
    private const string Unprotected = "requiresEncryption=\"true\"";

    [Fact]
    public async Task ACertificateNamedLater_ProtectsTheKeysAlreadyThere_AndTheyStayTheSame()
    {
        using var first = new CertificateFile();
        using var second = new CertificateFile();
        var database = server.EmptyDatabase();

        // No certificate: the ring is in the database as it is.
        var before = await RunAsync(database, []);
        Assert.All(before.Ring, xml => Assert.Contains(Unprotected, xml, StringComparison.Ordinal));

        var named = await RunAsync(database, first.As("Certificate"));
        Assert.Equal(before.KeyIds, named.KeyIds);
        Assert.Equal(before.Ring.Count, named.Ring.Count);
        Assert.All(named.Ring, AssertProtected);

        // Nothing is left to do at the next start.
        Assert.Equal(named.Ring, (await RunAsync(database, first.As("Certificate"))).Ring);

        // Replaced: the old one is needed once, to read what it protects.
        var replaced = await RunAsync(database, [.. second.As("Certificate"), .. first.As("PreviousCertificates:0")]);
        Assert.Equal(before.KeyIds, replaced.KeyIds);
        Assert.All(replaced.Ring, AssertProtected);
        Assert.Equal(before.KeyIds, (await RunAsync(database, second.As("Certificate"))).KeyIds);

        // The certificate it no longer has, and none at all.
        Assert.Contains(second.Thumbprint, (await StartFailureAsync(database, first.As("Certificate"))).Message, StringComparison.Ordinal);
        Assert.Contains(second.Thumbprint, (await StartFailureAsync(database, [])).Message, StringComparison.Ordinal);
        Assert.Equal(replaced.Ring, (await RunAsync(database, second.As("Certificate"))).Ring);
    }

    [Fact]
    public async Task AnInstallationWithACertificate_NeverKeepsAKeyWithoutIt_AndMakesNewKeysWhenTheOldAreRemoved()
    {
        using var certificate = new CertificateFile();
        var database = server.EmptyDatabase();
        var started = await RunAsync(database, certificate.As("Certificate"));
        Assert.NotEmpty(started.Ring);
        Assert.All(started.Ring, AssertProtected);

        // What the README tells to do when the keys were read by someone.
        var renewed = await RunAsync(database, certificate.As("Certificate"), async db =>
        {
            await db.ServerKeys.ExecuteDeleteAsync();
            await db.DataProtectionKeys.ExecuteDeleteAsync();
        });
        Assert.NotEmpty(renewed.KeyIds);
        Assert.Empty(renewed.KeyIds.Intersect(started.KeyIds));
        Assert.All(renewed.Ring, AssertProtected);
    }

    [Fact]
    public async Task ACertificateSettingThatCannotWork_StopsTheServer()
    {
        using var certificate = new CertificateFile();
        var database = server.EmptyDatabase();
        async Task RefusedAsync(string says, params (string Name, string Value)[] settings) =>
            Assert.Contains(says, (await StartFailureAsync(database, settings.ToDictionary(s => $"Authway:Keys:{s.Name}", s => (string?)s.Value))).Message, StringComparison.Ordinal);

        await RefusedAsync("cannot be read", ("Certificate:File", certificate.Path), ("Certificate:Password", "not it"));
        await RefusedAsync("cannot be read", ("Certificate:File", certificate.Path + ".missing"));
        await RefusedAsync("without", ("Certificate:Password", "x"));
        await RefusedAsync("give one of them", ("Certificate:File", certificate.Path), ("Certificate:Thumbprint", certificate.Thumbprint));
        await RefusedAsync("not in the personal store", ("Certificate:Thumbprint", certificate.Thumbprint));
        await RefusedAsync("Authway:Keys:Certificate is not", ("PreviousCertificates:0:File", certificate.Path), ("PreviousCertificates:0:Password", CertificateFile.Password));
    }

    private static void AssertProtected(string xml)
    {
        Assert.DoesNotContain(Unprotected, xml, StringComparison.Ordinal);
        Assert.DoesNotContain("<masterKey", xml, StringComparison.Ordinal);
        Assert.Contains("<encryptedSecret", xml, StringComparison.Ordinal);
    }

    /// <summary>Starts an installation on the database, stops it, and tells the keys it published and the ring it left.</summary>
    private async Task<(IReadOnlyList<string> KeyIds, IReadOnlyList<string> Ring)> RunAsync(
        string database, IEnumerable<KeyValuePair<string, string?>> settings, Func<AuthwayDbContext, Task>? first = null)
    {
        if (first is not null)
        {
            await using var db = OpenDatabase(database);
            await first(db);
        }

        IHostApplicationLifetime? lifetime = null;
        using (var client = Start(database, settings, found => lifetime = found))
        {
            var keys = await KeyIdsAsync(client);
            await using var db = OpenDatabase(database);
            var ring = await db.DataProtectionKeys.AsNoTracking().OrderBy(k => k.Id).Select(k => k.Xml!).ToListAsync();
            lifetime?.StopApplication();
            return ([.. keys], ring);
        }
    }

    private Task<InvalidOperationException> StartFailureAsync(string database, IEnumerable<KeyValuePair<string, string?>> settings) =>
        Task.FromResult(Assert.Throws<InvalidOperationException>(() => Start(database, settings, _ => { })));

    private HttpClient Start(string database, IEnumerable<KeyValuePair<string, string?>> settings, Action<IHostApplicationLifetime> started) =>
        server.CreateClientIn(
            "Production",
            new Dictionary<string, string?>(settings) { ["ConnectionStrings:Authway"] = database },
            services => services.AddSingleton<IHostedService>(s =>
            {
                started(s.GetRequiredService<IHostApplicationLifetime>());
                return new Nothing();
            }));

    private AuthwayDbContext OpenDatabase(string connectionString)
    {
        using var scope = server.Services.CreateScope();
        var options = new DbContextOptionsBuilder<AuthwayDbContext>(scope.ServiceProvider.GetRequiredService<DbContextOptions<AuthwayDbContext>>());
        var db = new AuthwayDbContext(options.Options);
        db.Database.SetConnectionString(connectionString);
        return db;
    }

    private sealed class Nothing : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    /// <summary>A certificate as an installation is given one: a file and its password. It is past its dates, which does not matter.</summary>
    private sealed class CertificateFile : IDisposable
    {
        public const string Password = "of the file";

        public CertificateFile()
        {
            using var rsa = RSA.Create(2048);
            using var made = new CertificateRequest("CN=Authway keys", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddYears(-2), DateTimeOffset.UtcNow.AddYears(-1));
            Thumbprint = made.Thumbprint;
            File.WriteAllBytes(Path, made.Export(X509ContentType.Pkcs12, Password));
        }

        public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"authway-keys-{Guid.NewGuid():N}.pfx");

        public string Thumbprint { get; }

        public Dictionary<string, string?> As(string setting) => new Dictionary<string, string?>
        {
            [$"Authway:Keys:{setting}:File"] = Path,
            [$"Authway:Keys:{setting}:Password"] = Password,
        };

        public void Dispose() => File.Delete(Path);
    }
}
