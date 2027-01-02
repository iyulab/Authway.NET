using System.Security.Claims;
using Authway.Data;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace Authway.Server;

/// <summary>A group, with how many accounts are in it.</summary>
internal sealed record GroupView(Guid Id, string Name, string Description, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt, int MemberCount);

/// <summary>
/// What tokens and user info say of a person's groups: their ids, or that there are too many to list. It is read each
/// time, also when a token is refreshed: this edition sends no events, so an application learns nowhere else that
/// someone was taken out.
/// </summary>
internal sealed record GroupsTold(IReadOnlyList<string> Ids, bool TooMany)
{
    /// <summary>The scope an application asks for to be told.</summary>
    public const string Scope = "groups";

    /// <summary>The claim with the ids; an empty list for a person in none.</summary>
    public const string Claim = "groups";

    /// <summary>The claim there is instead for a person in too many: a cut list would look whole.</summary>
    public const string OverageClaim = "groups_overage";

    public void AddTo(ClaimsIdentity identity)
    {
        if (TooMany)
        {
            identity.SetClaim(OverageClaim, true);
        }
        else
        {
            identity.AddClaim(new Claim(Claim, System.Text.Json.JsonSerializer.Serialize(Ids), "JSON_ARRAY"));
        }
    }
}

/// <summary>
/// The installation's groups. A change is made whole or not at all, one at a time — with those of test accounts and
/// addresses, which are made this way too: the changes hold a row of the
/// database while they last, so that two at once neither pass a limit together nor give two groups one name.
/// </summary>
internal sealed class Groups(AuthwayDbContext db, TimeProvider time)
{
    private const int Most = 1000;
    private const int MostName = 100;
    private const int MostDescription = 500;
    private const int MostInToken = 50;

    /// <summary>Makes one change, or none of it when it is refused. A change made of others is one change.</summary>
    public async Task<(T? Value, IResult? Refusal)> ChangeAsync<T>(Func<Task<(T? Value, IResult? Refusal)>> change)
    {
        if (db.Database.CurrentTransaction is not null)
        {
            return await change();
        }

        await using var transaction = await db.Database.BeginTransactionAsync();
        var held = await db.Settings.Where(s => s.Name == Setting.DirectoryLock).ExecuteUpdateAsync(set => set.SetProperty(s => s.Value, "true"));
        if (held != 1)
        {
            throw new InvalidOperationException($"The setting {Setting.DirectoryLock}, which the migrations put there, is missing.");
        }

        var outcome = await change();
        if (outcome.Refusal is null)
        {
            await transaction.CommitAsync();
        }
        else
        {
            db.ChangeTracker.Clear();
        }

        return outcome;
    }

    private IQueryable<GroupView> Views(IQueryable<Group> groups) => groups.Select(g =>
        new GroupView(g.Id, g.Name, g.Description, g.CreatedAt, g.UpdatedAt, db.GroupMembers.Count(m => m.GroupId == g.Id)));

    /// <summary>One page of the groups whose name holds the text, whatever its case, by name.</summary>
    public async Task<(List<GroupView> Page, int Total)> ListAsync(string text, int limit, int offset)
    {
        var pattern = PeopleEndpoints.Containing(Normalize(text));
        var found = db.Groups.AsNoTracking().Where(g => EF.Functions.Like(g.NormalizedName, pattern, "\\"));
        return (await Views(found.OrderBy(g => g.NormalizedName).Skip(offset).Take(limit)).ToListAsync(), await found.CountAsync());
    }

    public Task<GroupView?> FindAsync(Guid id) => Views(db.Groups.AsNoTracking().Where(g => g.Id == id)).FirstOrDefaultAsync();

    public Task<GroupView?> NamedAsync(string name)
    {
        var normalized = Normalize(name);
        return Views(db.Groups.AsNoTracking().Where(g => g.NormalizedName == normalized)).FirstOrDefaultAsync();
    }

    public Task<(GroupView? Value, IResult? Refusal)> CreateAsync(string name, string description) => ChangeAsync<GroupView>(async () =>
    {
        name = name.Trim();
        description = description.Trim();
        if (await RefusalOfAsync(null, name, description) is { } refusal)
        {
            return (null, refusal);
        }

        if (await db.Groups.CountAsync() >= Most)
        {
            return (null, Problems.Refuse(StatusCodes.Status409Conflict, "groups_full", $"There may be at most {Most} groups."));
        }

        var now = time.GetUtcNow();
        var group = new Group { Id = Guid.NewGuid(), Name = name, NormalizedName = Normalize(name), Description = description, CreatedAt = now, UpdatedAt = now };
        db.Groups.Add(group);
        await db.SaveChangesAsync();
        return (await FindAsync(group.Id), null);
    });

    /// <summary>Renames or describes a group; what is null stays. Says whether anything changed.</summary>
    public async Task<(GroupView? Value, bool Changed, IResult? Refusal)> UpdateAsync(Guid id, string? name, string? description)
    {
        var changed = false;
        var (value, refused) = await ChangeAsync<GroupView>(async () =>
        {
            if (await db.Groups.FirstOrDefaultAsync(g => g.Id == id) is not { } group)
            {
                return (null, NoGroup());
            }

            name = name?.Trim() ?? group.Name;
            description = description?.Trim() ?? group.Description;
            if (await RefusalOfAsync(id, name, description) is { } refusal)
            {
                return (null, refusal);
            }

            changed = name != group.Name || description != group.Description;
            if (changed)
            {
                (group.Name, group.NormalizedName, group.Description, group.UpdatedAt) = (name, Normalize(name), description, time.GetUtcNow());
                await db.SaveChangesAsync();
            }

            return (await FindAsync(id), null);
        });
        return (value, changed && refused is null, refused);
    }

    /// <summary>Deletes a group, with who was in it, and returns what it was.</summary>
    public Task<(GroupView? Value, IResult? Refusal)> DeleteAsync(Guid id) => ChangeAsync<GroupView>(async () =>
    {
        var group = await FindAsync(id);
        await db.Groups.Where(g => g.Id == id).ExecuteDeleteAsync();
        return (group, group is null ? NoGroup() : null);
    });

    /// <summary>
    /// Puts an account in a group or takes it out. Says whether that changed anything. A group that carries a role of an
    /// application is as good as the role, so only who <paramref name="mayGiveRoles"/> puts someone in one, and a people
    /// manager where each of its roles was given so.
    /// </summary>
    public Task<(bool Value, IResult? Refusal)> SetMemberAsync(Guid id, Guid userId, bool member, bool mayGiveRoles) => ChangeAsync(async () =>
    {
        if (!await db.Groups.AnyAsync(g => g.Id == id))
        {
            return (false, NoGroup());
        }

        if (!await db.Users.AnyAsync(u => u.Id == userId))
        {
            return (false, NoAccount());
        }

        var membership = db.GroupMembers.Where(m => m.GroupId == id && m.UserId == userId);
        if (!member)
        {
            return (await membership.ExecuteDeleteAsync() > 0, null);
        }

        if (!mayGiveRoles && await db.RoleAssignments.AnyAsync(a => a.GroupId == id && !a.ManagersMayAdd))
        {
            return (false, Problems.Refuse(StatusCodes.Status403Forbidden, "group_carries_roles",
                "This group gives its members a role in an application. An administrator has to add them."));
        }

        if (await membership.AnyAsync())
        {
            return (false, (IResult?)null);
        }

        db.GroupMembers.Add(new GroupMember { GroupId = id, UserId = userId, AddedAt = time.GetUtcNow() });
        await db.SaveChangesAsync();
        return (true, null);
    });

    /// <summary>One page of a group's accounts, in the order they were added.</summary>
    public Task<List<GroupMemberView>> MembersAsync(Guid id, int limit, int offset) =>
        db.GroupMembers.AsNoTracking().Where(m => m.GroupId == id)
            .Join(db.Users, m => m.UserId, u => u.Id, (m, u) => new { m.AddedAt, User = u })
            .OrderBy(m => m.AddedAt).ThenBy(m => m.User.Id).Skip(offset).Take(limit)
            .Select(m => new GroupMemberView(m.User.Id, m.User.Email, m.User.DisplayName, m.User.Suspended, m.AddedAt))
            .ToListAsync();

    /// <summary>The groups an account is in, by name.</summary>
    public Task<List<GroupView>> OfAsync(Guid userId) =>
        Views(db.Groups.AsNoTracking().Where(g => db.GroupMembers.Any(m => m.GroupId == g.Id && m.UserId == userId)).OrderBy(g => g.NormalizedName)).ToListAsync();

    /// <summary>The groups each of the accounts is in, by name.</summary>
    public async Task<ILookup<Guid, (Guid Id, string Name)>> OfAsync(IReadOnlyCollection<Guid> userIds) =>
        (await db.GroupMembers.AsNoTracking().Where(m => userIds.Contains(m.UserId))
            .Join(db.Groups, m => m.GroupId, g => g.Id, (m, g) => new { m.UserId, g.Id, g.Name, g.NormalizedName })
            .OrderBy(g => g.NormalizedName).ToListAsync())
        .ToLookup(g => g.UserId, g => (g.Id, g.Name));

    /// <summary>What a token says of the account's groups now, for an application with the scopes; null for one that did not ask.</summary>
    public async Task<GroupsTold?> ToldAsync(Guid userId, IEnumerable<string> scopes)
    {
        if (!scopes.Contains(GroupsTold.Scope))
        {
            return null;
        }

        var ids = await db.GroupMembers.AsNoTracking().Where(m => m.UserId == userId).OrderBy(m => m.GroupId).Select(m => m.GroupId).Take(MostInToken + 1).ToListAsync();
        return ids.Count > MostInToken ? new([], true) : new([.. ids.Select(id => id.ToString())], false);
    }

    private async Task<IResult?> RefusalOfAsync(Guid? id, string name, string description)
    {
        if (name.Length == 0 || Characters(name) > MostName || name.Any(char.IsControl))
        {
            return AdminRequest.Refuse("invalid_request", $"A group's name is 1 to {MostName} characters on one line.", "name");
        }

        if (Characters(description) > MostDescription || description.Any(c => char.IsControl(c) && c is not ('\n' or '\r' or '\t')))
        {
            return AdminRequest.Refuse("invalid_request", $"A group's description is at most {MostDescription} characters.", "description");
        }

        var normalized = Normalize(name);
        return await db.Groups.AnyAsync(g => g.NormalizedName == normalized && g.Id != id)
            ? Problems.Refuse(StatusCodes.Status409Conflict, "group_name_taken", "Another group has this name.", field: "name")
            : null;
    }

    internal static string Normalize(string name) => name.Trim().ToUpperInvariant();

    /// <summary>How many characters a person counts, not UTF-16 units: the contract's lengths are those.</summary>
    internal static int Characters(string text) => text.EnumerateRunes().Count();

    internal static IResult NoGroup() => Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "There is no such group.");

    internal static IResult NoAccount() => Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "There is no such user.");
}

/// <summary>An account in a group, as an administrator sees it.</summary>
internal sealed record GroupMemberView(Guid Id, string? Email, string? Name, bool Suspended, DateTimeOffset AddedAt);
