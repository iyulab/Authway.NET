using Authway.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Authway.Server.Tests;

/// <summary>An account signs in with a passkey it registered.</summary>
public abstract partial class ServerTests
{
    [Fact]
    public async Task Passkeys_TheAccountsStoreKeepsThem_InTheTableWithTheirOwnIds()
    {
        using var scope = server.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        Assert.True(users.SupportsUserPasskey);

        var user = new ApplicationUser { UserName = "store-passkey@example.test", Email = "store-passkey@example.test" };
        Assert.True((await users.CreateAsync(user)).Succeeded);
        byte[] credentialId = [1, 3, 5, 7, 9];
        var passkey = new UserPasskeyInfo(credentialId, [2, 4], DateTimeOffset.UtcNow, 0, null, true, false, false, [1], [1]);
        Assert.True((await users.AddOrUpdatePasskeyAsync(user, passkey)).Succeeded);

        Assert.Equal(user.Id, (await users.FindByPasskeyIdAsync(credentialId))?.Id);
        var db = scope.ServiceProvider.GetRequiredService<AuthwayDbContext>();
        Assert.NotEqual(Guid.Empty, (await db.Passkeys.SingleAsync(p => p.UserId == user.Id)).Id);
    }
}
