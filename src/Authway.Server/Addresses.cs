using System.Globalization;
using Authway.Data;
using Authway.Server.Mail;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace Authway.Server;

/// <summary>A change of address that was made.</summary>
/// <param name="Undoable">Whether the old address can undo it.</param>
/// <param name="SessionsEnded">As the contract says it: <c>all</c>, or <c>none</c> when that failed.</param>
internal sealed record AddressMoved(string From, bool Undoable, string SessionsEnded);

/// <summary>
/// Moves accounts from one address to another, and back. A person's account moves only by the person, with the code the
/// new address got; the old address is held for a while and can undo it. Changes take turns with one another
/// (<see cref="Groups.ChangeAsync"/>).
/// </summary>
internal sealed partial class Addresses(
    AuthwayDbContext db,
    UserManager<ApplicationUser> users,
    People people,
    Groups groups,
    SignupRequests requests,
    InstallationSettings settings,
    IMailSender mail,
    IOpenIddictTokenManager tokens,
    IOpenIddictAuthorizationManager authorizations,
    IDataProtectionProvider protection,
    TimeProvider time,
    ILogger<Addresses> logger)
{
    /// <summary>How long the address an account moved away from is held.</summary>
    private static readonly TimeSpan Held = TimeSpan.FromDays(7);

    /// <summary>How long an address an administrator proposed waits for the person.</summary>
    private static readonly TimeSpan Proposed = TimeSpan.FromDays(7);

    /// <summary>
    /// How long before a change what was added to the account goes with it when it is undone: whoever moves an account
    /// that is not theirs may give themselves a way in first.
    /// </summary>
    private static readonly TimeSpan UndoneBefore = TimeSpan.FromDays(7);

    private IDataProtector Seal => protection.CreateProtector("Authway.HeldAddress.UndoToken");

    /// <summary>The account the address is held for; none when it is not held.</summary>
    public async Task<Guid?> HolderAsync(string email)
    {
        var (normalized, now) = (users.NormalizeEmail(email), time.GetUtcNow());
        return await db.HeldAddresses.Where(h => h.NormalizedEmail == normalized && h.HeldUntil > now).Select(h => (Guid?)h.UserId).FirstOrDefaultAsync();
    }

    /// <summary>The refusal of an account for an address that is held.</summary>
    public static IResult HeldRefusal() =>
        Problems.Refuse(StatusCodes.Status409Conflict, "address_held", HeldAddressValidator.Description, field: "email");

    public static IResult TakenRefusal(string detail) =>
        Problems.Refuse(StatusCodes.Status409Conflict, "address_taken", detail, field: "email");

    /// <summary>The address proposed for the account as it is.</summary>
    public Task<ProposedAddress?> ProposedAsync(ApplicationUser user)
    {
        var now = time.GetUtcNow();
        return db.ProposedAddresses.AsNoTracking().FirstOrDefaultAsync(p => p.UserId == user.Id && p.FromEmail == user.Email && p.ExpiresAt > now);
    }

    /// <summary>Keeps the address as the one the account should move to, in the place of one proposed before.</summary>
    public async Task<IResult?> ProposeAsync(ApplicationUser user, string from, string to) => (await groups.ChangeAsync<bool>(async () =>
    {
        if (!await ReadAgainAsync(user) || user.Email != from || user is not { EmailConfirmed: true, AccountKind: AccountKinds.Person })
        {
            return (false, Problems.Refuse(StatusCodes.Status409Conflict, "conflict", "The account's address changed in the meantime. Look at it again."));
        }

        await db.ProposedAddresses.Where(p => p.UserId == user.Id).ExecuteDeleteAsync();
        db.ProposedAddresses.Add(new ProposedAddress { UserId = user.Id, FromEmail = from, Email = to, ExpiresAt = time.GetUtcNow() + Proposed });
        await db.SaveChangesAsync();
        return (true, null);
    })).Refusal;

    /// <summary>Withdraws the address proposed for the account; <c>false</c> when none was.</summary>
    public async Task<bool> WithdrawAsync(Guid user) => (await groups.ChangeAsync<bool>(async () =>
        (await db.ProposedAddresses.Where(p => p.UserId == user).ExecuteDeleteAsync() > 0, null))).Value;

    /// <summary>
    /// Gives the account the address its person has just proved, and holds the one it was begun at. What was mailed to
    /// that one stops working, every session ends, and what waits for someone to come in with the new address is over.
    /// </summary>
    /// <param name="mayChoose">Whether the person may choose an address; when not, only one an administrator proposes will do.</param>
    public Task<(AddressMoved? Moved, IResult? Refusal)> MoveAsync(ApplicationUser user, string from, string to, string locale, bool mayChoose) =>
        ChangeAsync(user, to, async () =>
        {
            // A password set or the sessions ended since the request was let in: whoever sent it is out.
            var admitted = user.SecurityStamp;
            if (!await ReadAgainAsync(user) || user.SecurityStamp != admitted || user.Email != from || user is not { EmailConfirmed: true, Suspended: false, AccountKind: AccountKinds.Person })
            {
                return (null, NothingWaits());
            }

            var now = time.GetUtcNow();
            var proposed = await db.ProposedAddresses.Where(p => p.UserId == user.Id && p.FromEmail == from && p.Email == to && p.ExpiresAt > now).ExecuteDeleteAsync() > 0;
            if (!proposed && !mayChoose)
            {
                return (null, NothingWaits());
            }

            var token = proposed ? null : InvitationEndpoints.NewToken();
            var (left, arrived) = (users.NormalizeEmail(from), users.NormalizeEmail(to));
            await db.ProposedAddresses.Where(p => p.UserId == user.Id).ExecuteDeleteAsync();
            await db.HeldAddresses.Where(h => (h.NormalizedEmail == left || h.NormalizedEmail == arrived) && h.HeldUntil <= now).ExecuteDeleteAsync();
            db.HeldAddresses.Add(new HeldAddress
            {
                Id = Guid.NewGuid(),
                UserId = user.Id,
                Email = from,
                NormalizedEmail = left,
                UndoTokenHash = token is null ? null : InvitationEndpoints.Hash(token),
                UndoToken = token is null ? null : Seal.Protect(token),
                Locale = locale,
                TellAfter = now,
                ChangedAt = now,
                HeldUntil = now + Held,
            });
            if (await GiveAsync(user, to, proved: true) is { } refused)
            {
                return (null, refused);
            }

            var invited = InvitationEndpoints.Normalize(to);
            await db.Invitations.Where(i => i.NormalizedEmail == invited && i.Status == Invitation.Pending)
                .ExecuteUpdateAsync(set => set.SetProperty(i => i.Status, Invitation.Accepted).SetProperty(i => i.AcceptedAt, now).SetProperty(i => i.AcceptedBy, user.Id).SetProperty(i => i.UpdatedAt, now));
            await requests.InvitedAsync(invited);
            return (new AddressMoved(from, token is not null, "all"), null);
        });

    /// <summary>Gives an account a program operates the address, unproved as at its creation. The one it had is free.</summary>
    public Task<(AddressMoved? Moved, IResult? Refusal)> SetAsync(ApplicationUser user, string to) => ChangeAsync(user, to, async () =>
    {
        if (!await ReadAgainAsync(user) || user.AccountKind != AccountKinds.Automation)
        {
            return (null, Problems.Refuse(StatusCodes.Status409Conflict, "conflict", "The account changed in the meantime. Look at it again."));
        }

        var from = user.Email!;
        return await GiveAsync(user, to, proved: false) is { } refused ? (null, refused) : (new AddressMoved(from, false, "all"), null);
    });

    /// <summary>
    /// Gives the account the address back whose mailbox holds the token, and takes away what whoever moved it may have
    /// left: the password, the tickets, and the passkeys added since or shortly before. Changes made after it are undone
    /// with it. Null when the token undoes nothing.
    /// </summary>
    public async Task<(ApplicationUser User, AddressMoved Moved)?> UndoAsync(string token)
    {
        var (hash, now) = (InvitationEndpoints.Hash(token), time.GetUtcNow());
        ApplicationUser? user = null;
        var (moved, _) = await groups.ChangeAsync<AddressMoved>(async () =>
        {
            var held = await db.HeldAddresses.AsNoTracking().FirstOrDefaultAsync(h => h.UndoTokenHash == hash && h.HeldUntil > now);
            user = held is null ? null : await users.FindByIdAsync(held.UserId.ToString());
            if (held is null || user is null || !await ReadAgainAsync(user))
            {
                return (null, NothingWaits());
            }

            var left = user.Email!;
            var since = held.ChangedAt - UndoneBefore;
            await db.HeldAddresses.Where(h => h.UserId == user.Id && h.ChangedAt >= held.ChangedAt).ExecuteDeleteAsync();
            await db.ProposedAddresses.Where(p => p.UserId == user.Id).ExecuteDeleteAsync();
            await db.SignInTickets.Where(t => t.UserId == user.Id).ExecuteDeleteAsync();
            // When a passkey was made is in its JSON, which the database is not asked about.
            var passkeys = await db.Passkeys.AsNoTracking().Where(p => p.UserId == user.Id).ToListAsync();
            var added = passkeys.Where(p => p.Data.CreatedAt >= since).Select(p => p.Id).ToArray();
            await db.Passkeys.Where(p => added.Contains(p.Id)).ExecuteDeleteAsync();
            user.PasswordHash = null;
            if (await GiveAsync(user, held.Email, proved: true) is { } refused)
            {
                throw new InvalidOperationException($"The held address {held.Id} could not be given back.");
            }

            return (new AddressMoved(left, false, "all"), null);
        });
        return moved is null ? null : (user!, moved with { SessionsEnded = await EndAgainAsync(user!) });
    }

    /// <summary>The addresses held for the account, the latest first.</summary>
    public Task<List<HeldAddress>> HeldForAsync(Guid user)
    {
        var now = time.GetUtcNow();
        return db.HeldAddresses.AsNoTracking().Where(h => h.UserId == user && h.HeldUntil > now).OrderByDescending(h => h.ChangedAt).ToListAsync();
    }

    /// <summary>Frees an address held for the account, unless its mailbox can still undo the change; returns the address.</summary>
    public Task<(string? Address, IResult? Refusal)> ReleaseAsync(Guid user, Guid id) => groups.ChangeAsync<string>(async () =>
    {
        var now = time.GetUtcNow();
        var held = await db.HeldAddresses.AsNoTracking().FirstOrDefaultAsync(h => h.Id == id && h.UserId == user && h.HeldUntil > now);
        if (held is null)
        {
            return (null, Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "This address is not held for the account."));
        }

        if (held.UndoTokenHash is not null)
        {
            return (null, Problems.Refuse(StatusCodes.Status409Conflict, "address_undoable",
                "The person made this change themselves, and the mailbox of this address can undo it until its week is over."));
        }

        // The row stays for the mail that has yet to go out, until another account moves to or from the address.
        await db.HeldAddresses.Where(h => h.Id == id).ExecuteUpdateAsync(set => set.SetProperty(h => h.HeldUntil, now));
        return (held.Email, null);
    });

    /// <summary>
    /// Mails the old addresses that have yet to hear that their account moved away, with the link that undoes it when
    /// there is one. One that cannot be sent is due again later, each time after longer: the undo depends on it.
    /// </summary>
    public async Task TellAsync(string? baseUrl, CancellationToken cancellation)
    {
        while (await mail.SendsAsync(cancellation))
        {
            var now = time.GetUtcNow();
            var from = now - Held;
            var old = await db.HeldAddresses.AsNoTracking()
                .Where(h => h.TellAfter <= now && h.ChangedAt > from && (baseUrl != null || h.UndoTokenHash == null))
                .OrderBy(h => h.TellAfter).FirstOrDefaultAsync(cancellation);
            if (old is null)
            {
                return;
            }

            var next = now + (now - old.ChangedAt > TimeSpan.FromMinutes(1) ? now - old.ChangedAt : TimeSpan.FromMinutes(1));
            if (await db.HeldAddresses.Where(h => h.Id == old.Id && h.TellAfter == old.TellAfter)
                .ExecuteUpdateAsync(set => set.SetProperty(h => h.TellAfter, next), cancellation) == 0)
            {
                continue;
            }

            try
            {
                var values = new Dictionary<string, object?> { ["organization"] = await settings.NameAsync(), ["at"] = ToTheMinute(old.ChangedAt) };
                if (old.UndoToken is { } token)
                {
                    values["link"] = $"{baseUrl}/undo-email-change?token={Uri.EscapeDataString(Seal.Unprotect(token))}";
                    values["until"] = ToTheMinute(old.HeldUntil);
                }

                await mail.SendAsync(old.Email, Messages.Render(old.UndoToken is null ? "addressmoved" : "addresschanged", old.Locale, values), cancellation);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                NotTold(logger, exception);
                continue;
            }

            await db.HeldAddresses.Where(h => h.Id == old.Id)
                .ExecuteUpdateAsync(set => set.SetProperty(h => h.TellAfter, (DateTimeOffset?)null).SetProperty(h => h.UndoToken, (string?)null), CancellationToken.None);
        }
    }

    /// <summary>Removes the addresses held and proposed whose time is up. One that was freed early stays until it has been told.</summary>
    public async Task PurgeAsync(CancellationToken cancellation)
    {
        var now = time.GetUtcNow();
        var from = now - Held;
        await db.ProposedAddresses.Where(p => p.ExpiresAt <= now).ExecuteDeleteAsync(cancellation);
        await db.HeldAddresses.Where(h => h.HeldUntil <= now && (h.TellAfter == null || h.ChangedAt <= from)).ExecuteDeleteAsync(cancellation);
    }

    public static IResult NothingWaits() =>
        Problems.Refuse(StatusCodes.Status409Conflict, "no_email_change", "No change of address is waiting for a code. Start again.");

    /// <summary>One change that gives the account <paramref name="to"/>, all of it or none, and the end of its sessions.</summary>
    private async Task<(AddressMoved? Moved, IResult? Refusal)> ChangeAsync(ApplicationUser user, string to, Func<Task<(AddressMoved?, IResult?)>> change)
    {
        try
        {
            var (moved, refusal) = await groups.ChangeAsync<AddressMoved>(change);
            return moved is null ? (null, refusal) : (moved with { SessionsEnded = await EndAgainAsync(user) }, null);
        }
        catch (DbUpdateException)
        {
            // An account made for the address at this moment, which the table lets one have.
            db.ChangeTracker.Clear();
            if (await users.FindByEmailAsync(to) is { } holder && holder.Id != user.Id)
            {
                return (null, TakenMeanwhile());
            }

            throw;
        }
    }

    /// <summary>The account as it is now that others wait; <c>false</c> when it is gone.</summary>
    private async Task<bool> ReadAgainAsync(ApplicationUser user)
    {
        if (db.Entry(user).State == EntityState.Detached)
        {
            db.Users.Attach(user);
        }

        await db.Entry(user).ReloadAsync();
        return db.Entry(user).State != EntityState.Detached;
    }

    /// <summary>Gives the account the address, ends its sessions, and with them what was mailed to the address it had.</summary>
    private async Task<IResult?> GiveAsync(ApplicationUser user, string to, bool proved)
    {
        (user.Email, user.UserName, user.EmailConfirmed) = (to, to, proved);
        var kept = await users.UpdateAsync(user);
        if (!kept.Succeeded)
        {
            return kept.Errors.Any(e => e.Code is nameof(IdentityErrorDescriber.DuplicateEmail) or nameof(IdentityErrorDescriber.DuplicateUserName) or HeldAddressValidator.Code)
                ? TakenMeanwhile()
                : throw new InvalidOperationException($"The account could not be given another address: {kept.Errors.First().Code}");
        }

        await db.EmailTokens.Where(t => t.UserId == user.Id).ExecuteDeleteAsync();
        await people.EndSessionsAsync(user);
        return null;
    }

    private static IResult TakenMeanwhile() => TakenRefusal("Another account has taken this address in the meantime.");

    /// <summary>Ends what a session still open while the change was made was given.</summary>
    private async Task<string> EndAgainAsync(ApplicationUser user)
    {
        try
        {
            await tokens.RevokeBySubjectAsync(user.Id.ToString());
            await authorizations.RevokeBySubjectAsync(user.Id.ToString());
            return "all";
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            SessionsMayGoOn(logger, exception, user.Id);
            return "none";
        }
    }

    private static string ToTheMinute(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);

    [LoggerMessage(Level = LogLevel.Error, Message = "An address could not be told that its account moved away; trying again later")]
    private static partial void NotTold(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Error, Message = "The address of account {Account} changed, but a session opened in that moment may go on")]
    private static partial void SessionsMayGoOn(ILogger logger, Exception exception, Guid account);
}

/// <summary>
/// Keeps an address that is held for one account from any other, however the other is made. It runs after Identity's own
/// check that no account has the address: one being left is seen by the first or, once it is left, by this.
/// </summary>
internal sealed class HeldAddressValidator(AuthwayDbContext db, TimeProvider time) : IUserValidator<ApplicationUser>
{
    public const string Code = "AddressHeld";

    public const string Description = "This address belonged to an account until lately; it is free a week after the account moved away.";

    public async Task<IdentityResult> ValidateAsync(UserManager<ApplicationUser> manager, ApplicationUser user)
    {
        var (normalized, now) = (manager.NormalizeEmail(user.Email), time.GetUtcNow());
        return await db.HeldAddresses.AnyAsync(h => h.NormalizedEmail == normalized && h.HeldUntil > now && h.UserId != user.Id)
            ? IdentityResult.Failed(new IdentityError { Code = Code, Description = Description })
            : IdentityResult.Success;
    }

    /// <summary>Whether the account was refused because its address is held.</summary>
    public static bool Refused(IdentityResult result) => result.Errors.Any(e => e.Code == Code);
}

/// <summary>Tells the old addresses whose mail did not go out when their account moved, and frees those held long enough.</summary>
internal sealed partial class AddressCare(IServiceScopeFactory scopes, MailQueue queue, IConfiguration configuration, ILogger<AddressCare> logger) : BackgroundService
{
    private static readonly TimeSpan Every = TimeSpan.FromMinutes(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            using var timer = new PeriodicTimer(Every);
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                await LookAfterAsync(stoppingToken);
            }
        }
        catch (OperationCanceledException)
        {
            // The server is stopping.
        }
    }

    private async Task LookAfterAsync(CancellationToken cancellation)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            await scope.ServiceProvider.GetRequiredService<Addresses>().PurgeAsync(cancellation);
            var baseUrl = configuration["Authway:Ui:BaseUrl"] is { Length: > 0 } configured ? configured.TrimEnd('/') : null;
            queue.Enqueue("change of address", (services, stop) => services.GetRequiredService<Addresses>().TellAsync(baseUrl, stop));
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            Failed(logger, exception);
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "The addresses accounts moved away from could not be looked after")]
    private static partial void Failed(ILogger logger, Exception exception);
}
