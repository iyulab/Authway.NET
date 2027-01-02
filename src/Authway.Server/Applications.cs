using System.Linq.Expressions;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Authway.Data;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Authway.Server;

/// <summary>
/// What tokens and user info say of a person's roles in the application the client belongs to: their keys. They are
/// read each time, also when a token is refreshed.
/// </summary>
/// <param name="Keys">The keys; none for a person without a role, which is not the same as no claim.</param>
/// <param name="InAccessToken">
/// Whether an access token says them: only one that is for the application's own resource servers and no other, as
/// another application would take the roles for its own.
/// </param>
internal sealed record RolesTold(IReadOnlyList<string> Keys, bool InAccessToken)
{
    /// <summary>The scope a client asks for to be told.</summary>
    public const string Scope = "roles";

    public const string Claim = "roles";

    /// <summary>Adds the claim, and which tokens say it.</summary>
    public void AddTo(ClaimsIdentity identity)
    {
        var claim = new Claim(Claim, JsonSerializer.Serialize(Keys), "JSON_ARRAY");
        claim.SetDestinations(InAccessToken ? [Destinations.IdentityToken, Destinations.AccessToken] : [Destinations.IdentityToken]);
        identity.AddClaim(claim);
    }
}

/// <summary>An application as an administrator sees it.</summary>
internal sealed record ApplicationView(
    Guid Id, string Name, string Description, List<string> Audience, int ClientCount, int RoleCount, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

/// <summary>One of an application's clients.</summary>
internal sealed record ApplicationClientView(Guid Id, string ClientId, string Name);

/// <summary>Who has a role: an account or a group, one of the two.</summary>
internal sealed record RoleHolder(Guid? User, Guid? Group);

/// <summary>What giving or taking a role changed: nothing, who has it, or whether people managers may add to the group that had it.</summary>
internal enum RoleChange { None, Holder, Managers }

/// <summary>A role that was given, and the account or the group it was given to.</summary>
internal sealed record AssignmentView(string Role, DateTimeOffset AssignedAt, GroupMemberView? User, Guid? GroupId, string? GroupName, bool ManagersMayAdd);

/// <summary>A role somebody has in an application, and the group it came by; none when it was given to them.</summary>
internal sealed record HeldRole(Guid ApplicationId, string Application, string Key, string Name, Guid? GroupId, string? GroupName);

/// <summary>
/// The installation's applications: the roles each declares, and which people and groups have them. A change is made
/// whole or not at all, one at a time with those of groups (<see cref="Groups.ChangeAsync"/>), so that a role is not
/// given while the application takes it out of what it declares.
/// </summary>
internal sealed class Applications(AuthwayDbContext db, Groups groups, TimeProvider time)
{
    private const int Most = 100;
    private const int MostAudiences = 50;

    /// <summary>The longest a resource server's name may be, in bytes.</summary>
    private const int MostAudience = 500;

    private DbSet<OpenIddictEntityFrameworkCoreApplication<Guid>> Clients => db.Set<OpenIddictEntityFrameworkCoreApplication<Guid>>();

    private IQueryable<ApplicationView> Views(IQueryable<Application> applications) => applications.Select(a => new ApplicationView(
        a.Id, a.Name, a.Description,
        db.ApplicationAudiences.Where(x => x.ApplicationId == a.Id).Select(x => x.Audience).ToList(),
        db.ApplicationClients.Count(c => c.ApplicationId == a.Id),
        db.ApplicationRoles.Count(r => r.ApplicationId == a.Id),
        a.CreatedAt, a.UpdatedAt));

    /// <summary>One page of the applications whose name holds the text, whatever its case, by name.</summary>
    public async Task<(List<ApplicationView> Page, int Total)> ListAsync(string text, int limit, int offset)
    {
        var pattern = PeopleEndpoints.Containing(Groups.Normalize(text));
        var found = db.Applications.AsNoTracking().Where(a => EF.Functions.Like(a.NormalizedName, pattern, "\\"));
        return (await Views(found.OrderBy(a => a.NormalizedName).Skip(offset).Take(limit)).ToListAsync(), await found.CountAsync());
    }

    public Task<ApplicationView?> FindAsync(Guid id) => Views(db.Applications.AsNoTracking().Where(a => a.Id == id)).FirstOrDefaultAsync();

    public Task<(ApplicationView? Value, IResult? Refusal)> CreateAsync(string name, string description, IReadOnlyList<string> audience) => groups.ChangeAsync<ApplicationView>(async () =>
    {
        name = name.Trim();
        description = description.Trim();
        if (Unfit(name, description, audience) is { } unfit)
        {
            return (null, unfit);
        }

        if (await db.Applications.CountAsync() >= Most)
        {
            return (null, Problems.Refuse(StatusCodes.Status409Conflict, "applications_full", $"There may be at most {Most} applications."));
        }

        if (await TakenAsync(null, name, audience) is { } taken)
        {
            return (null, taken);
        }

        var now = time.GetUtcNow();
        var application = new Application { Id = Guid.NewGuid(), Name = name, NormalizedName = Groups.Normalize(name), Description = description, CreatedAt = now, UpdatedAt = now };
        db.Applications.Add(application);
        db.ApplicationAudiences.AddRange(audience.Distinct(StringComparer.Ordinal).Select(a => new ApplicationAudience { Audience = a, ApplicationId = application.Id }));
        await db.SaveChangesAsync();
        return (await FindAsync(application.Id), null);
    });

    /// <summary>Renames or describes an application, or gives it other resource servers; what is null stays. Says whether anything changed.</summary>
    public async Task<(ApplicationView? Value, bool Changed, IResult? Refusal)> UpdateAsync(Guid id, string? name, string? description, IReadOnlyList<string>? audience)
    {
        var changed = false;
        var (value, refused) = await groups.ChangeAsync<ApplicationView>(async () =>
        {
            if (await db.Applications.FirstOrDefaultAsync(a => a.Id == id) is not { } application)
            {
                return (null, NoApplication());
            }

            name = name?.Trim() ?? application.Name;
            description = description?.Trim() ?? application.Description;
            if ((Unfit(name, description, audience ?? []) ?? await TakenAsync(id, name, audience ?? [])) is { } refusal)
            {
                return (null, refusal);
            }

            if (audience is not null)
            {
                var had = await db.ApplicationAudiences.Where(a => a.ApplicationId == id).ToListAsync();
                db.ApplicationAudiences.RemoveRange(had.Where(a => !audience.Contains(a.Audience, StringComparer.Ordinal)));
                db.ApplicationAudiences.AddRange(audience.Except(had.Select(a => a.Audience), StringComparer.Ordinal).Select(a => new ApplicationAudience { Audience = a, ApplicationId = id }));
            }

            (application.Name, application.NormalizedName, application.Description) = (name, Groups.Normalize(name), description);
            changed = db.ChangeTracker.HasChanges();
            if (changed)
            {
                application.UpdatedAt = time.GetUtcNow();
                await db.SaveChangesAsync();
            }

            return (await FindAsync(id), null);
        });
        return (value, changed && refused is null, refused);
    }

    /// <summary>Deletes an application, with its roles and who had them, and returns what it was. Its clients stay.</summary>
    public Task<(ApplicationView? Value, IResult? Refusal)> DeleteAsync(Guid id) => groups.ChangeAsync<ApplicationView>(async () =>
    {
        var application = await FindAsync(id);
        await db.Applications.Where(a => a.Id == id).ExecuteDeleteAsync();
        return (application, application is null ? NoApplication() : null);
    });

    /// <summary>What an application declares, in the order it did.</summary>
    public async Task<(IReadOnlyList<DeclaredRole> Roles, IResult? Refusal)> RolesAsync(Guid id) =>
        await db.Applications.AnyAsync(a => a.Id == id)
            ? ([.. (await Declared(id).AsNoTracking().ToListAsync()).Select(Read)], null)
            : ([], NoApplication());

    /// <summary>Replaces everything an application declares. Says whether anything changed. A role somebody has cannot be left out.</summary>
    public Task<(bool Value, IResult? Refusal)> DeclareAsync(Guid id, IReadOnlyList<DeclaredRole> declared) => groups.ChangeAsync<bool>(async () =>
    {
        if (await db.Applications.FirstOrDefaultAsync(a => a.Id == id) is not { } application)
        {
            return (false, NoApplication());
        }

        var before = await Declared(id).ToListAsync();
        if (JsonSerializer.Serialize(before.Select(Read)) == JsonSerializer.Serialize(declared))
        {
            return (false, null);
        }

        var leftOut = before.ExceptBy(declared.Select(r => r.Key), r => r.Key, StringComparer.Ordinal).ToList();
        var still = (await db.RoleAssignments.Where(a => a.ApplicationId == id).Select(a => a.RoleKey).Distinct().ToListAsync())
            .Intersect(leftOut.Select(r => r.Key), StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        if (still.Length > 0)
        {
            return (false, Problems.Refuse(StatusCodes.Status409Conflict, "role_assigned",
                "Somebody still has a role the declaration leaves out. Take it from them first; nothing was changed.",
                extra: new Dictionary<string, object> { ["roles"] = still }));
        }

        db.ApplicationRoles.RemoveRange(leftOut);
        foreach (var (position, role) in declared.Index())
        {
            var permissions = JsonSerializer.Serialize(role.Permissions);
            if (before.Find(r => r.Key == role.Key) is { } kept)
            {
                (kept.Name, kept.Description, kept.Permissions, kept.Position) = (role.Name, role.Description, permissions, position);
            }
            else
            {
                db.ApplicationRoles.Add(new ApplicationRole { ApplicationId = id, Key = role.Key, Name = role.Name, Description = role.Description, Permissions = permissions, Position = position });
            }
        }

        application.UpdatedAt = time.GetUtcNow();
        await db.SaveChangesAsync();
        return (true, null);
    });

    /// <summary>An application's clients, by name.</summary>
    public async Task<(IReadOnlyList<ApplicationClientView> Clients, IResult? Refusal)> ClientsAsync(Guid id)
    {
        if (!await db.Applications.AnyAsync(a => a.Id == id))
        {
            return ([], NoApplication());
        }

        var clients = await db.ApplicationClients.AsNoTracking().Where(c => c.ApplicationId == id)
            .Join(Clients, c => c.ClientId, c => c.Id, (_, c) => new ApplicationClientView(c.Id, c.ClientId!, c.DisplayName ?? c.ClientId!)).ToListAsync();
        return ([.. clients.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ThenBy(c => c.Id)], null);
    }

    /// <summary>
    /// Says that a client is one of the application's, or no longer. Says whether that changed anything. A client of
    /// another application is refused: its tokens would speak of other roles from one moment to the next.
    /// </summary>
    public Task<(bool Value, IResult? Refusal)> SetClientAsync(Guid id, Guid client, bool member) => ChangeAsync(() => NoClientAsync(client), async () =>
    {
        if (!await db.Applications.AnyAsync(a => a.Id == id))
        {
            return (false, NoApplication());
        }

        if (await NoClientAsync(client) is { } unknown)
        {
            return (false, unknown);
        }

        if (!member)
        {
            return (await db.ApplicationClients.Where(c => c.ApplicationId == id && c.ClientId == client).ExecuteDeleteAsync() > 0, null);
        }

        if (await ApplicationOfAsync(c => c.Id == client) is { } current)
        {
            return (false, current == id ? null : Problems.Refuse(StatusCodes.Status409Conflict, "client_taken", "The client belongs to another application; take it out of that one first."));
        }

        db.ApplicationClients.Add(new ApplicationClient { ClientId = client, ApplicationId = id });
        await db.SaveChangesAsync();
        return (true, null);
    });

    /// <summary>
    /// Gives a role to an account or a group, or takes it away. Says what that changed. <paramref name="managersMayAdd"/>
    /// says whether people managers may put someone in the group although it has the role; null leaves it as it is, which
    /// is no for a role given now.
    /// </summary>
    public Task<(RoleChange Value, IResult? Refusal)> SetRoleAsync(Guid id, string role, RoleHolder holder, bool given, bool? managersMayAdd = null) => ChangeAsync(() => NoHolderAsync(holder), async () =>
    {
        if (!await db.Applications.AnyAsync(a => a.Id == id))
        {
            return (RoleChange.None, NoApplication());
        }

        // Some databases pass over spaces at the end when they compare; no key has any.
        if (!RoleDeclaration.IsWord(role) || !await db.ApplicationRoles.AnyAsync(r => r.ApplicationId == id && r.Key == role))
        {
            return (RoleChange.None, Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "The application declares no such role."));
        }

        if (await NoHolderAsync(holder) is { } unknown)
        {
            return (RoleChange.None, unknown);
        }

        var assignment = db.RoleAssignments.Where(a => a.ApplicationId == id && a.RoleKey == role && a.UserId == holder.User && a.GroupId == holder.Group);
        if (!given)
        {
            return (await assignment.ExecuteDeleteAsync() > 0 ? RoleChange.Holder : RoleChange.None, null);
        }

        if (await assignment.AnyAsync())
        {
            return managersMayAdd is { } may && await assignment.Where(a => a.ManagersMayAdd != may).ExecuteUpdateAsync(a => a.SetProperty(x => x.ManagersMayAdd, may)) > 0
                ? (RoleChange.Managers, null)
                : (RoleChange.None, null);
        }

        db.RoleAssignments.Add(new RoleAssignment { Id = Guid.NewGuid(), ApplicationId = id, RoleKey = role, UserId = holder.User, GroupId = holder.Group, ManagersMayAdd = managersMayAdd ?? false, AssignedAt = time.GetUtcNow() });
        await db.SaveChangesAsync();
        return (RoleChange.Holder, null);
    });

    /// <summary>One page of who has the roles of an application, by role, groups first; an empty role is every role.</summary>
    public async Task<(List<AssignmentView> Page, int Total, IResult? Refusal)> AssignmentsAsync(Guid id, string role, int limit, int offset)
    {
        if (!await db.Applications.AnyAsync(a => a.Id == id))
        {
            return ([], 0, NoApplication());
        }

        if (role.Length > 0 && !RoleDeclaration.IsWord(role))
        {
            return ([], 0, null);
        }

        var found = db.RoleAssignments.AsNoTracking().Where(a => a.ApplicationId == id && (role == string.Empty || a.RoleKey == role));
        var page = await (
            from assignment in found
            join declared in db.ApplicationRoles on new { assignment.ApplicationId, Key = assignment.RoleKey } equals new { declared.ApplicationId, declared.Key }
            join account in db.Users on assignment.UserId equals (Guid?)account.Id into accounts
            from user in accounts.DefaultIfEmpty()
            join its in db.Groups on assignment.GroupId equals (Guid?)its.Id into theGroups
            from @group in theGroups.DefaultIfEmpty()
            orderby declared.Position, assignment.GroupId == null, assignment.AssignedAt, assignment.Id
            select new AssignmentView(
                assignment.RoleKey, assignment.AssignedAt,
                user == null ? null : new GroupMemberView(user.Id, user.Email, user.DisplayName, user.Suspended, assignment.AssignedAt),
                assignment.GroupId, @group == null ? null : @group.Name, assignment.ManagersMayAdd)).Skip(offset).Take(limit).ToListAsync();
        return (page, await found.CountAsync(), null);
    }

    /// <summary>The roles an account has, its own and those of its groups, or those a group gives: by application, in the order it declares them.</summary>
    public async Task<(List<HeldRole> Roles, IResult? Refusal)> HeldAsync(RoleHolder holder)
    {
        if (await NoHolderAsync(holder) is { } unknown)
        {
            return ([], unknown);
        }

        var assigned = holder.User is { } account ? Of(account) : db.RoleAssignments.Where(a => a.GroupId == holder.Group);
        return (await (
            from assignment in assigned.AsNoTracking()
            join application in db.Applications on assignment.ApplicationId equals application.Id
            join declared in db.ApplicationRoles on new { assignment.ApplicationId, Key = assignment.RoleKey } equals new { declared.ApplicationId, declared.Key }
            join its in db.Groups on assignment.GroupId equals (Guid?)its.Id into theGroups
            from @group in theGroups.DefaultIfEmpty()
            orderby application.NormalizedName, declared.Position, @group == null ? string.Empty : @group.NormalizedName
            select new HeldRole(application.Id, application.Name, declared.Key, declared.Name, assignment.GroupId, @group == null ? null : @group.Name)).ToListAsync(), null);
    }

    /// <summary>The application of the client with this <c>client_id</c>; null when it belongs to none.</summary>
    public Task<Guid?> ApplicationOfAsync(string clientId) => ApplicationOfAsync(c => c.ClientId == clientId);

    /// <summary>
    /// What the tokens a client gets, and user info, say of the account's roles now; null for a client that did not ask
    /// or belongs to no application.
    /// </summary>
    /// <param name="audience">The resource servers an access token is for.</param>
    public async Task<RolesTold?> ToldAsync(Guid userId, string? clientId, IEnumerable<string> scopes, IReadOnlyCollection<string> audience)
    {
        if (!scopes.Contains(RolesTold.Scope) || clientId is null || await ApplicationOfAsync(clientId) is not { } id)
        {
            return null;
        }

        var own = await db.ApplicationAudiences.Where(a => a.ApplicationId == id).Select(a => a.Audience).ToListAsync();
        return new([.. (await KeysOfAsync(id, userId)).Order(StringComparer.Ordinal)], audience.All(a => own.Contains(a, StringComparer.Ordinal)));
    }

    /// <summary>The roles an account has now in an application, with what each allows.</summary>
    public async Task<IReadOnlyList<DeclaredRole>> RolesOfAsync(Guid id, Guid userId)
    {
        var keys = await KeysOfAsync(id, userId);
        return keys.Count == 0 ? [] : [.. (await Declared(id).AsNoTracking().ToListAsync()).Where(r => keys.Contains(r.Key)).Select(Read)];
    }

    internal static IResult NoApplication() => Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "There is no such application.");

    internal static IResult OfNoApplication() =>
        Problems.Refuse(StatusCodes.Status403Forbidden, "no_application", "This client belongs to no application. An administrator says which it is one of.");

    private Task<List<string>> KeysOfAsync(Guid id, Guid userId) =>
        Of(userId).Where(a => a.ApplicationId == id).Select(a => a.RoleKey).Distinct().ToListAsync();

    /// <summary>What makes a role an account's: it was given to it, or to a group it is in.</summary>
    private IQueryable<RoleAssignment> Of(Guid userId) => db.RoleAssignments.Where(a =>
        a.UserId == userId || db.GroupMembers.Any(m => m.GroupId == a.GroupId && m.UserId == userId));

    private IQueryable<ApplicationRole> Declared(Guid id) => db.ApplicationRoles.Where(r => r.ApplicationId == id).OrderBy(r => r.Position);

    private static DeclaredRole Read(ApplicationRole role) =>
        new(role.Key, role.Name, role.Description, JsonSerializer.Deserialize<List<RolePermission>>(role.Permissions)!);

    private Task<Guid?> ApplicationOfAsync(Expression<Func<OpenIddictEntityFrameworkCoreApplication<Guid>, bool>> client) =>
        Clients.Where(client).Join(db.ApplicationClients, c => c.Id, c => c.ClientId, (_, c) => (Guid?)c.ApplicationId).FirstOrDefaultAsync();

    /// <summary>
    /// Makes a change that names an account, a group or a client. An account or a client may be deleted while it is
    /// made; the answer is then that of one that was not there.
    /// </summary>
    private async Task<(T Value, IResult? Refusal)> ChangeAsync<T>(Func<Task<IResult?>> gone, Func<Task<(T Value, IResult? Refusal)>> change)
        where T : struct
    {
        try
        {
            return await groups.ChangeAsync(change);
        }
        catch (DbUpdateException)
        {
            db.ChangeTracker.Clear();
            if (await gone() is { } refusal)
            {
                return (default, refusal);
            }

            throw;
        }
    }

    private async Task<IResult?> NoClientAsync(Guid client) =>
        await Clients.AnyAsync(c => c.Id == client) ? null : Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "There is no such client.");

    private async Task<IResult?> NoHolderAsync(RoleHolder holder) =>
        holder.Group is { } group
            ? await db.Groups.AnyAsync(g => g.Id == group) ? null : Groups.NoGroup()
            : await db.Users.AnyAsync(u => u.Id == holder.User) ? null : Groups.NoAccount();

    private static IResult? Unfit(string name, string description, IReadOnlyList<string> audience) =>
        RoleDeclaration.RefusalOf(name, description)
        ?? (audience.Any(a => a.Length == 0 || Encoding.UTF8.GetByteCount(a) > MostAudience || a.Trim() != a || a.Any(char.IsControl))
            ? AdminRequest.Refuse("invalid_request", $"A resource server is named by 1 to {MostAudience} bytes of text, as in a token's aud.", "audience")
            : audience.Distinct(StringComparer.Ordinal).Count() > MostAudiences
                ? AdminRequest.Refuse("invalid_request", $"An application may have at most {MostAudiences} resource servers.", "audience")
                : null);

    /// <summary>Why the name or a resource server cannot be this application's: it is another's.</summary>
    private async Task<IResult?> TakenAsync(Guid? id, string name, IReadOnlyList<string> audience)
    {
        var normalized = Groups.Normalize(name);
        if (await db.Applications.AnyAsync(a => a.NormalizedName == normalized && a.Id != id))
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "application_name_taken", "Another application has this name.", field: "name");
        }

        return await db.ApplicationAudiences.Where(a => a.ApplicationId != id && audience.Contains(a.Audience)).Select(a => a.Audience).FirstOrDefaultAsync() is { } taken
            ? Problems.Refuse(StatusCodes.Status409Conflict, "audience_taken", "Another application has this resource server.", field: "audience",
                extra: new Dictionary<string, object> { ["audience"] = taken })
            : null;
    }
}
