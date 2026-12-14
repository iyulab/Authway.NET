using Authway.Data;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Authway.Data.Tests;

/// <summary>
/// What the data layer must do on every database an installation can run on.
/// Each provider's fixture supplies an empty database; the same tests run on
/// both.
/// </summary>
public abstract class DatabaseTests(IDatabaseFixture database)
{
    private AuthwayDbContext NewContext() => new(database.Options());

    [Fact]
    public async Task Migrations_BuildTheSchemaOnAnEmptyDatabase_AndAgainWithoutChange()
    {
        await using var first = NewContext();
        await first.Database.MigrateAsync();
        await first.Database.MigrateAsync();

        Assert.Empty(await first.Database.GetPendingMigrationsAsync());
        Assert.NotEmpty(await first.Database.GetAppliedMigrationsAsync());
        Assert.True(await first.DataProtectionKeys.CountAsync() >= 0, "the key table is there");
    }

    [Fact]
    public void Migrations_MatchTheModel_NothingIsPendingToBeScaffolded()
    {
        using var context = NewContext();

        // A change to the model without a migration for this provider fails here,
        // not on the first installation that needs it.
        Assert.False(context.Database.HasPendingModelChanges());
    }

    [Fact]
    public async Task DataProtectionKeys_LiveInTheDatabase_SoARestartedProcessReadsWhatTheLastOneProtected()
    {
        await using (var context = NewContext())
        {
            await context.Database.MigrateAsync();
        }

        ServiceProvider Process() => new ServiceCollection()
            .AddScoped(_ => NewContext())
            .AddDataProtection()
            .SetApplicationName("authway-data-tests")
            .PersistKeysToDbContext<AuthwayDbContext>()
            .Services.BuildServiceProvider();

        string sealedText;
        using (var first = Process())
        {
            sealedText = first.GetRequiredService<IDataProtectionProvider>().CreateProtector("test").Protect("a secret");
        }

        using var second = Process();
        var opened = second.GetRequiredService<IDataProtectionProvider>().CreateProtector("test").Unprotect(sealedText);

        Assert.Equal("a secret", opened);
        await using var check = NewContext();
        Assert.True(await check.DataProtectionKeys.AnyAsync());
    }

    private static UserStore<ApplicationUser, IdentityRole<Guid>, AuthwayDbContext, Guid, IdentityUserClaim<Guid>,
        IdentityUserRole<Guid>, IdentityUserLogin<Guid>, IdentityUserToken<Guid>, IdentityRoleClaim<Guid>, UserPasskey>
        Store(AuthwayDbContext context) => new(context);

    private static UserPasskeyInfo Passkey(byte[] credentialId, uint signCount, bool backedUp) => new(
        credentialId, publicKey: [1, 2, 3], createdAt: DateTimeOffset.UtcNow, signCount, transports: ["internal", "hybrid"],
        isUserVerified: true, isBackupEligible: true, isBackedUp: backedUp, attestationObject: [4, 5], clientDataJson: [6, 7])
    { Name = "Laptop" };

    [Fact]
    public async Task Passkeys_AreKeptWithAnIdOfTheirOwn_AndAnUpdateKeepsTheIdAndWhenItWasLastUsed()
    {
        await using (var context = NewContext())
        {
            await context.Database.MigrateAsync();
        }

        var user = new ApplicationUser { UserName = "passkey@example.test", Email = "passkey@example.test" };
        byte[] credentialId = [9, 8, 7, 6, 5, 4, 3, 2, 1];
        Guid id;
        await using (var context = NewContext())
        {
            var store = Store(context);
            await store.CreateAsync(user);
            await store.AddOrUpdatePasskeyAsync(user, Passkey(credentialId, signCount: 1, backedUp: false), default);
            await store.UpdateAsync(user);

            var saved = await context.Passkeys.SingleAsync(p => p.UserId == user.Id);
            Assert.NotEqual(Guid.Empty, saved.Id);
            Assert.Null(saved.LastUsedAt);
            id = saved.Id;
            saved.LastUsedAt = DateTimeOffset.UtcNow;
            await context.SaveChangesAsync();
        }

        await using (var context = NewContext())
        {
            var store = Store(context);
            var owner = await store.FindByPasskeyIdAsync(credentialId, default);
            Assert.Equal(user.Id, owner?.Id);

            // What a sign-in writes back: the new counter and whether the device now backs the passkey up.
            await store.AddOrUpdatePasskeyAsync(owner!, Passkey(credentialId, signCount: 2, backedUp: true), default);
            await store.UpdateAsync(owner!);
        }

        await using (var context = NewContext())
        {
            var saved = await context.Passkeys.SingleAsync(p => p.UserId == user.Id);
            Assert.Equal(id, saved.Id);
            Assert.NotNull(saved.LastUsedAt);
            Assert.Equal(2u, saved.Data.SignCount);
            Assert.True(saved.Data.IsBackedUp);
            Assert.Equal("Laptop", saved.Data.Name);
            Assert.Equal(["internal", "hybrid"], saved.Data.Transports!);
        }

        await using (var context = NewContext())
        {
            var store = Store(context);
            await store.DeleteAsync((await store.FindByIdAsync(user.Id.ToString()))!);
            Assert.False(await context.Passkeys.AnyAsync(p => p.UserId == user.Id), "an account's passkeys go with it");
        }
    }

    [Fact]
    public async Task Passkeys_ACredentialIdBelongsToOneAccount()
    {
        await using (var context = NewContext())
        {
            await context.Database.MigrateAsync();
        }

        byte[] credentialId = [42, 42, 42];
        await using var first = NewContext();
        var a = new ApplicationUser { UserName = "a-passkey@example.test", Email = "a-passkey@example.test" };
        var b = new ApplicationUser { UserName = "b-passkey@example.test", Email = "b-passkey@example.test" };
        var store = Store(first);
        await store.CreateAsync(a);
        await store.CreateAsync(b);
        await store.AddOrUpdatePasskeyAsync(a, Passkey(credentialId, 0, false), default);
        await store.UpdateAsync(a);

        await using var second = NewContext();
        second.Passkeys.Add(new UserPasskey
        {
            UserId = b.Id,
            CredentialId = credentialId,
            Data = new IdentityPasskeyData { PublicKey = [1], Name = "Copy", CreatedAt = DateTimeOffset.UtcNow },
        });
        await Assert.ThrowsAsync<DbUpdateException>(() => second.SaveChangesAsync());
    }
}
