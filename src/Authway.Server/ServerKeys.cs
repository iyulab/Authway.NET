using System.Security.Cryptography;
using Authway.Data;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;

namespace Authway.Server;

/// <summary>
/// The keys the authorization server signs its tokens with and encrypts what only it reads with (authorization
/// codes, refresh tokens), kept in the database: the installation is one process and one database, so the keys
/// survive a restart and every server on the database uses the same ones, with nothing to set up. A key is made
/// the first time the installation needs one. Its private part is stored protected by the data protection key
/// ring, which is kept in the same database: whoever can read the database can read the keys, unless the ring is
/// under a certificate (<see cref="KeyRingCertificates"/>).
/// </summary>
internal sealed class ServerKeys(IServiceScopeFactory scopes, IDataProtectionProvider protection, TimeProvider time)
    : IConfigureOptions<OpenIddictServerOptions>
{
    private const string Purpose = "Authway.ServerKeys";

    public void Configure(OpenIddictServerOptions options)
    {
        // Options are built once, when the server first needs them; the schema is in place by then (MigrateOnStart
        // runs before the server takes requests). Configure is not asynchronous.
        var (signing, encryption) = LoadAsync().GetAwaiter().GetResult();

        // The newest key of each use is the one used; the older ones still read what they made.
        foreach (var key in signing)
        {
            options.SigningCredentials.Add(new SigningCredentials(key, SecurityAlgorithms.RsaSha256));
        }

        foreach (var key in encryption)
        {
            options.EncryptionCredentials.Add(new EncryptingCredentials(key, SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512));
        }
    }

    private async Task<(IReadOnlyList<RsaSecurityKey> Signing, IReadOnlyList<RsaSecurityKey> Encryption)> LoadAsync()
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthwayDbContext>();
        var protector = protection.CreateProtector(Purpose);
        return (await KeysOfAsync(db, protector, ServerKeyUses.Signing), await KeysOfAsync(db, protector, ServerKeyUses.Encryption));
    }

    private async Task<IReadOnlyList<RsaSecurityKey>> KeysOfAsync(AuthwayDbContext db, IDataProtector protector, string use)
    {
        var stored = await StoredAsync(db, use);
        if (stored.Count == 0)
        {
            db.ServerKeys.Add(Make(protector, use));
            try
            {
                await db.SaveChangesAsync();
            }
            catch (DbUpdateException)
            {
                // Another server made the first key at the same moment and kept it (one key per generation): use it.
                db.ChangeTracker.Clear();
            }

            stored = await StoredAsync(db, use);
        }

        return [.. stored.Select(k => Read(protector, k))];
    }

    private static Task<List<ServerKey>> StoredAsync(AuthwayDbContext db, string use) =>
        db.ServerKeys.AsNoTracking().Where(k => k.Use == use).OrderByDescending(k => k.Generation).ToListAsync();

    private ServerKey Make(IDataProtector protector, string use)
    {
        using var rsa = RSA.Create(3072);
        return new ServerKey
        {
            Id = Guid.NewGuid(),
            Use = use,
            Generation = 1,
            KeyId = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(16)),
            ProtectedKey = protector.Protect(Convert.ToBase64String(rsa.ExportPkcs8PrivateKey())),
            CreatedAt = time.GetUtcNow(),
        };
    }

    private static RsaSecurityKey Read(IDataProtector protector, ServerKey stored)
    {
        string pkcs8;
        try
        {
            pkcs8 = protector.Unprotect(stored.ProtectedKey);
        }
        catch (CryptographicException e)
        {
            throw new InvalidOperationException(
                $"The server's {stored.Use} key {stored.KeyId} cannot be read: the data protection key ring it was " +
                "protected with is not the one this server has (the data_protection_keys table of the same database).", e);
        }

        var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(Convert.FromBase64String(pkcs8), out _);
        return new RsaSecurityKey(rsa) { KeyId = stored.KeyId };
    }
}
