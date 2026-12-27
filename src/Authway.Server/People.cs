using Authway.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace Authway.Server;

/// <summary>What came of a change the last people manager is kept from.</summary>
internal enum PeopleChange
{
    Done,

    /// <summary>The account is no person's here, or is gone.</summary>
    NotFound,

    /// <summary>It would have left the installation without an active people manager.</summary>
    LastManager,
}

/// <summary>
/// The installation's people as a people manager looks after them: suspending, removing and naming managers, with
/// the last active manager kept. An administrator is not held to that rule; the parts they share are here as well.
/// </summary>
internal sealed class People(
    AuthwayDbContext db,
    UserManager<ApplicationUser> users,
    IOpenIddictTokenManager tokens,
    IOpenIddictAuthorizationManager authorizations,
    SignInTickets tickets)
{
    private const int MostTries = 5;

    /// <summary>The accounts of people: those programs operate are an administrator's.</summary>
    public IQueryable<ApplicationUser> Accounts => db.Users.Where(u => u.AccountKind == AccountKinds.Person);

    /// <summary>A person's account; none for an account a program operates.</summary>
    public async Task<ApplicationUser?> FindAsync(Guid id) =>
        await users.FindByIdAsync(id.ToString()) is { AccountKind: AccountKinds.Person } user ? user : null;

    /// <summary>Whether someone other than the account is an active people manager.</summary>
    public Task<bool> AnotherManagesAsync(Guid id) => db.Users.AnyAsync(u => u.PeopleManager && !u.Suspended && u.Id != id);

    /// <summary>Keeps when the account signed in.</summary>
    public Task SignedInAsync(Guid id, DateTimeOffset at) =>
        db.Users.Where(u => u.Id == id).ExecuteUpdateAsync(set => set.SetProperty(u => u.LastSignInAt, at));

    /// <summary>Suspends a person, or lifts the suspension.</summary>
    public Task<PeopleChange> SetSuspendedAsync(Guid id, bool suspended) => ChangeAsync(id, takesAway: suspended, async user =>
    {
        user.Suspended = suspended;
        Check(await users.UpdateAsync(user));
        if (suspended)
        {
            await EndSessionsAsync(user);
        }
    });

    /// <summary>Names a person a people manager, or no longer one.</summary>
    public Task<PeopleChange> SetManagerAsync(Guid id, bool manager) => ChangeAsync(id, takesAway: !manager, async user =>
    {
        user.PeopleManager = manager;
        Check(await users.UpdateAsync(user));
    });

    /// <summary>Deletes a person's account.</summary>
    public Task<PeopleChange> DeleteAsync(Guid id) => ChangeAsync(id, takesAway: true, async user => Check(await RemoveAsync(user)));

    /// <summary>Deletes the account; what the person was given stops working with it.</summary>
    public async Task<IdentityResult> RemoveAsync(ApplicationUser user)
    {
        await tickets.ForgetAsync(user.Id);
        var subject = user.Id.ToString();
        await tokens.RevokeBySubjectAsync(subject);
        await authorizations.RevokeBySubjectAsync(subject);
        // Neither a request that still waited when the account came about nor an open invitation is a way back in.
        var address = InvitationEndpoints.Normalize(user.Email ?? "");
        var now = DateTimeOffset.UtcNow;
        await db.Invitations.Where(i => i.NormalizedEmail == address && i.Status == Invitation.Pending)
            .ExecuteUpdateAsync(set => set.SetProperty(i => i.Status, Invitation.Revoked).SetProperty(i => i.UpdatedAt, now));
        await db.SignupRequests.Where(r => r.NormalizedEmail == address).ExecuteDeleteAsync();
        return await users.DeleteAsync(user);
    }

    /// <summary>
    /// The sessions the person had are over, and what they were given stops working with them. What the caller changed
    /// about the account is saved before: a change made elsewhere meanwhile has it read again.
    /// </summary>
    public async Task EndSessionsAsync(ApplicationUser user)
    {
        for (var tries = 1; !(await users.UpdateSecurityStampAsync(user)).Succeeded; tries++)
        {
            await db.Entry(user).ReloadAsync();
            if (db.Entry(user).State == EntityState.Detached)
            {
                break; // Gone, and its sessions with it.
            }

            if (tries == MostTries)
            {
                throw new InvalidOperationException("The account's sessions could not be ended: it keeps changing.");
            }
        }

        var subject = user.Id.ToString();
        await tokens.RevokeBySubjectAsync(subject);
        await authorizations.RevokeBySubjectAsync(subject);
    }

    /// <summary>
    /// Makes one change to a person, all of it or none. Changes that could take a manager away wait for one another:
    /// each first locks every manager's row, so of two managers removing each other at once the second sees what the
    /// first did.
    /// </summary>
    private async Task<PeopleChange> ChangeAsync(Guid id, bool takesAway, Func<ApplicationUser, Task> change)
    {
        await using var transaction = await db.Database.BeginTransactionAsync();
        if (takesAway)
        {
            await db.Users.Where(u => u.PeopleManager).ExecuteUpdateAsync(set => set.SetProperty(u => u.PeopleManager, true));
        }

        if (await FindAsync(id) is not { } user)
        {
            return PeopleChange.NotFound;
        }

        // The caller may be the person: what was read to let them in is from before the lock.
        await db.Entry(user).ReloadAsync();
        if (db.Entry(user).State == EntityState.Detached)
        {
            return PeopleChange.NotFound;
        }

        if (takesAway && user.PeopleManager && !user.Suspended && !await AnotherManagesAsync(id))
        {
            return PeopleChange.LastManager;
        }

        await change(user);
        await transaction.CommitAsync();
        return PeopleChange.Done;
    }

    private static void Check(IdentityResult result)
    {
        if (!result.Succeeded)
        {
            throw new InvalidOperationException($"The account could not be changed: {result.Errors.FirstOrDefault()?.Code}");
        }
    }
}
