using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Authway.Server.Tests;

/// <summary>Which records of tokens and grants are removed, and which are still of use.</summary>
public abstract partial class ServerTests
{
    [Fact]
    public async Task EndedTokensAndGrants_AreRemoved_AfterTwoWeeks_AndNothingElse()
    {
        var subject = Guid.NewGuid().ToString();
        var now = DateTimeOffset.UtcNow;
        DateTimeOffset old = now.AddDays(-20), recent = now.AddDays(-2), ahead = now.AddDays(10);

        var ended = await GrantMadeAsync(subject, old, AuthorizationTypes.AdHoc, Statuses.Valid, expires: now.AddDays(-1));
        var takenBack = await GrantMadeAsync(subject, old, AuthorizationTypes.AdHoc, Statuses.Revoked, expires: ahead);
        var inUse = await GrantMadeAsync(subject, old, AuthorizationTypes.AdHoc, Statuses.Valid, expires: ahead);
        var remembered = await GrantMadeAsync(subject, old, AuthorizationTypes.Permanent, Statuses.Valid, expires: null);
        var endedLately = await GrantMadeAsync(subject, recent, AuthorizationTypes.AdHoc, Statuses.Valid, expires: recent);
        var beingMade = await GrantMadeAsync(subject, now, AuthorizationTypes.AdHoc, Statuses.Valid, expires: null);

        using var scope = server.Services.CreateScope();
        var tokens = scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>();
        var authorizations = scope.ServiceProvider.GetRequiredService<IOpenIddictAuthorizationManager>();
        await GrantCare.RemoveAsync(tokens, authorizations, now - GrantCare.Kept, CancellationToken.None);

        // How many were removed says nothing here: a server of these tests may have removed them by itself just before.
        Assert.Equal(0, await TokensOfAsync(ended));
        Assert.Equal(0, await TokensOfAsync(takenBack));
        Assert.Null(await authorizations.FindByIdAsync(ended));
        Assert.Null(await authorizations.FindByIdAsync(takenBack));
        Assert.Equal(1, await TokensOfAsync(inUse));
        Assert.NotNull(await authorizations.FindByIdAsync(remembered));
        Assert.Equal(1, await TokensOfAsync(endedLately));
        Assert.NotNull(await authorizations.FindByIdAsync(beingMade));

        async Task<int> TokensOfAsync(string grant)
        {
            var count = 0;
            await foreach (var _ in tokens.FindByAuthorizationIdAsync(grant))
            {
                count++;
            }

            return count;
        }
    }

    [Fact]
    public async Task ASignIn_TakesTheGrantOfItsBrowser_UnlessItIsSoOldThatItMayBeRemoved()
    {
        var (application, _) = await RegisterApplicationAndPersonAsync();
        string browser = Guid.NewGuid().ToString(), subject = Guid.NewGuid().ToString();
        using var scope = server.Services.CreateScope();
        var grants = scope.ServiceProvider.GetRequiredService<SessionGrants>();
        var authorizations = scope.ServiceProvider.GetRequiredService<IOpenIddictAuthorizationManager>();
        var client = (await scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>().FindByClientIdAsync(application))!;

        var signedIn = DateTimeOffset.UtcNow;
        Task<string> GrantAsync(DateTimeOffset at) => grants.GrantAsync(browser, subject, client, [Scopes.OpenId], at, "Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 Safari/537.36 Edg/140.0");
        var first = await GrantAsync(signedIn);
        Assert.Equal(first, await GrantAsync(signedIn));
        // A later sign-in has one of its own: the list of devices tells when it was.
        Assert.NotEqual(first, await GrantAsync(signedIn.AddMinutes(1)));

        var made = (await authorizations.FindByIdAsync(first))!;
        var descriptor = new OpenIddictAuthorizationDescriptor();
        await authorizations.PopulateAsync(descriptor, made);
        descriptor.CreationDate = DateTimeOffset.UtcNow - GrantCare.Kept;
        await authorizations.UpdateAsync(made, descriptor);

        Assert.NotEqual(first, await GrantAsync(signedIn));
    }

    [Theory]
    [InlineData("Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 Safari/537.36 Edg/140.0", "Edge", "Windows")]
    [InlineData("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Version/18.0 Mobile/15E148 Safari/604.1", "Safari", "iPhone")]
    [InlineData("Mozilla/5.0 (Linux; Android 15) SamsungBrowser/28.0 Chrome/130.0 Mobile Safari/537.36", "Samsung Internet", "Android")]
    [InlineData("curl/8.9", "", "")]
    [InlineData("", "", "")]
    public void ADevice_IsNamedAsItsPersonWouldNameIt(string userAgent, string browser, string system) =>
        Assert.Equal(new Device(browser, system), Device.Of(userAgent));

    [Fact]
    public async Task OnlyAGrantOfWhichSomethingWorks_IsListed()
    {
        var (application, _) = await RegisterApplicationAndPersonAsync();
        var subject = Guid.NewGuid().ToString();
        using var scope = server.Services.CreateScope();
        var grants = scope.ServiceProvider.GetRequiredService<SessionGrants>();
        var tokens = scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>();
        var client = (await scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>().FindByClientIdAsync(application))!;
        var signedIn = DateTimeOffset.FromUnixTimeMilliseconds(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        foreach (var (browser, left) in new[] { ("works", 1), ("ran out", -1), ("no token", 0) })
        {
            var id = await grants.GrantAsync(browser, subject, client, [Scopes.OpenId], signedIn, "Firefox/140.0");
            if (left != 0)
            {
                await tokens.CreateAsync(new OpenIddictTokenDescriptor
                {
                    AuthorizationId = id,
                    Subject = subject,
                    Type = TokenTypeIdentifiers.RefreshToken,
                    Status = Statuses.Valid,
                    ExpirationDate = DateTimeOffset.UtcNow.AddHours(left),
                });
            }
        }

        var listed = Assert.Single(await grants.WorkingAsync(subject));
        Assert.Equal(("works", new Device("Firefox", string.Empty), signedIn), (listed.Browser, listed.Device, listed.SignedInAt));
    }

    private async Task<string> GrantMadeAsync(string subject, DateTimeOffset made, string type, string status, DateTimeOffset? expires)
    {
        using var scope = server.Services.CreateScope();
        var authorizations = scope.ServiceProvider.GetRequiredService<IOpenIddictAuthorizationManager>();
        var grant = await authorizations.CreateAsync(new OpenIddictAuthorizationDescriptor { Subject = subject, Type = type, Status = status, CreationDate = made });
        var id = (await authorizations.GetIdAsync(grant))!;
        if (expires is not null)
        {
            await scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>().CreateAsync(new OpenIddictTokenDescriptor
            {
                AuthorizationId = id,
                Subject = subject,
                Type = TokenTypeHints.RefreshToken,
                Status = Statuses.Valid,
                CreationDate = made,
                ExpirationDate = expires,
            });
        }

        return id;
    }
}
