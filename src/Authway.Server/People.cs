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

    /// <summary>Who asks lost, meanwhile, what it takes to do this.</summary>
    NotAllowed,

    /// <summary>Only an administrator does this, and who asks is none, or no longer one.</summary>
    NotAdministrator,

    /// <summary>It would have left the installation without anyone active who looks after its people.</summary>
    LastManager,

    /// <summary>It would have left the installation without an active administrator.</summary>
    LastAdministrator,

    /// <summary>The account is an administrator's, and who asks is a people manager.</summary>
    AdministratorsAccount,
}

/// <summary>
/// The installation's people as those who look after them see them: suspending, removing, naming people managers and
/// administrators, with the last active one of each kept and an administrator's account out of a people manager's
/// reach. Whoever holds the administration key is held to neither; the parts they share are here as well.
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

    /// <summary>Whether someone other than the account actively looks after the people.</summary>
    public Task<bool> AnotherManagesAsync(Guid id) => db.Users.AnyAsync(u => (u.PeopleManager || u.Administrator) && !u.Suspended && u.Id != id);

    /// <summary>Whether someone other than the account is an active administrator.</summary>
    public Task<bool> AnotherAdministersAsync(Guid id) => db.Users.AnyAsync(u => u.Administrator && !u.Suspended && u.Id != id);

    /// <summary>Keeps when the account signed in.</summary>
    public Task SignedInAsync(Guid id, DateTimeOffset at) =>
        db.Users.Where(u => u.Id == id).ExecuteUpdateAsync(set => set.SetProperty(u => u.LastSignInAt, at));

    /// <summary>Suspends a person, or lifts the suspension; no recovery link they made before is good afterwards.</summary>
    public Task<PeopleChange> SetSuspendedAsync(ApplicationUser by, Guid id, bool suspended) => ChangeAsync(by, id, suspended ? Takes.Account : Takes.Nothing, async user =>
    {
        user.Suspended = suspended;
        Check(await users.UpdateAsync(user));
        await SpendRecoveryLinksOfAsync(id);
        if (suspended)
        {
            await EndSessionsAsync(user);
        }
    });

    /// <summary>Names a person a people manager, or no longer one.</summary>
    public Task<PeopleChange> SetManagerAsync(ApplicationUser by, Guid id, bool manager) => ChangeAsync(by, id, manager ? Takes.Nothing : Takes.ManagerMark, async user =>
    {
        user.PeopleManager = manager;
        Check(await users.UpdateAsync(user));
    });

    /// <summary>Names a person an administrator, or no longer one; no recovery link they made before is good afterwards.</summary>
    public Task<PeopleChange> SetAdministratorAsync(ApplicationUser by, Guid id, bool administrator) => ChangeAsync(by, id, administrator ? Takes.Nothing : Takes.AdministratorMark, administrators: true, change: async user =>
    {
        user.Administrator = administrator;
        Check(await users.UpdateAsync(user));
        await SpendRecoveryLinksOfAsync(id);
    });

    /// <summary>
    /// Whether the account is an active administrator still, asked in the transaction of what it is about to do: until
    /// that ends, nobody takes the mark away or suspends them.
    /// </summary>
    /// <param name="also">An account the transaction goes on to change: its row is taken first, as every change to a person does.</param>
    public async Task<bool> AdministersNowAsync(Guid? id, Guid? also = null)
    {
        await HoldManagersAsync(also);
        return await db.Users.AnyAsync(u => u.Id == id && u.Administrator && !u.Suspended);
    }

    /// <summary>Locks the rows of all who look after the installation, and of one more account.</summary>
    private Task<int> HoldManagersAsync(Guid? also) =>
        db.Users.Where(u => u.PeopleManager || u.Administrator || u.Id == also).ExecuteUpdateAsync(set => set.SetProperty(u => u.PeopleManager, u => u.PeopleManager));

    /// <summary>The recovery links an administrator made that nobody used, spent.</summary>
    public Task SpendRecoveryLinksOfAsync(Guid administrator) =>
        EmailEndpoints.EndAsync(db.EmailTokens.Where(t => t.MadeById == administrator && t.Purpose == EmailToken.Recovery));

    /// <summary>Deletes a person's account.</summary>
    public Task<PeopleChange> DeleteAsync(ApplicationUser by, Guid id) => ChangeAsync(by, id, Takes.Account, async user => Check(await RemoveAsync(user)));

    /// <summary>Deletes the account; what the person was given stops working with it.</summary>
    public async Task<IdentityResult> RemoveAsync(ApplicationUser user)
    {
        await tickets.ForgetAsync(user.Id);
        await SpendRecoveryLinksOfAsync(user.Id);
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

    /// <summary>What a change takes away from the account, which the last of those who have it is kept from.</summary>
    private enum Takes
    {
        Nothing,
        ManagerMark,
        AdministratorMark,
        Account,
    }

    /// <summary>
    /// Makes one change to a person, all of it or none. Changes that could take away someone who looks after the
    /// installation wait for one another: each first locks the rows of all of them, so of two removing each other at
    /// once the second sees what the first did, and may no longer do it.
    /// </summary>
    private async Task<PeopleChange> ChangeAsync(ApplicationUser by, Guid id, Takes takes, Func<ApplicationUser, Task> change, bool administrators = false)
    {
        await using var transaction = await db.Database.BeginTransactionAsync();
        await HoldManagersAsync(id);
        if (await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == by.Id) is not { Suspended: false, ManagesPeople: true } asks)
        {
            return PeopleChange.NotAllowed;
        }

        // Asked again: the mark may have been taken away since the call was let in.
        if (administrators && !asks.Administrator)
        {
            return PeopleChange.NotAdministrator;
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

        if (user.Administrator && !asks.Administrator)
        {
            return PeopleChange.AdministratorsAccount;
        }

        if (!user.Suspended)
        {
            if (user.Administrator && takes is Takes.Account or Takes.AdministratorMark && !await AnotherAdministersAsync(id))
            {
                return PeopleChange.LastAdministrator;
            }

            var managesAfter = takes switch
            {
                Takes.ManagerMark => user.Administrator,
                Takes.AdministratorMark => user.PeopleManager,
                Takes.Account => false,
                _ => user.ManagesPeople,
            };
            if (user.ManagesPeople && !managesAfter && !await AnotherManagesAsync(id))
            {
                return PeopleChange.LastManager;
            }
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
