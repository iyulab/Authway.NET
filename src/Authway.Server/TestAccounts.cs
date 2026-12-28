using System.Text.Json;
using System.Text.RegularExpressions;
using Authway.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using static Authway.Server.AdminRequest;

namespace Authway.Server;

/// <summary>
/// Whether anyone at the login screen may sign in as an account made for trying applications
/// (<c>Authway:TestAccounts:Enabled</c>, off by default). The environments it may be on in are named: with any other
/// name, a new or a misspelled one, or none, the server does not start.
/// </summary>
internal sealed class TestAccountsOption
{
    public TestAccountsOption(IConfiguration configuration, IHostEnvironment environment)
    {
        Enabled = configuration.GetValue("Authway:TestAccounts:Enabled", false);
        if (Enabled && !environment.IsDevelopment() && !environment.IsStaging())
        {
            throw new InvalidOperationException(
                $"Authway:TestAccounts:Enabled lets anyone at the login screen sign in, so it is for the environments Development and Staging, not {environment.EnvironmentName}.");
        }
    }

    public bool Enabled { get; }

    /// <summary>Whether the account may be used here at all: a test account only where they are on.</summary>
    public bool Admits(ApplicationUser user) => user.AccountKind != AccountKinds.Test || Enabled;
}

/// <summary>What the login screen shows of a test account.</summary>
internal sealed record TestAccountChoice(string Key, string Name, string Email, string? Note);

/// <summary>A test account as an administrator sees it.</summary>
internal sealed record TestAccountView(string Key, ApplicationUser User, string Note, IReadOnlyList<string> Groups);

/// <summary>What describing a test account did besides.</summary>
internal sealed record TestAccountChanges(bool Created, IReadOnlyList<GroupView> GroupsMade, IReadOnlyList<Guid> Joined, IReadOnlyList<Guid> Left);

/// <summary>The accounts for trying applications as people with different permissions, chosen on the login screen.</summary>
internal sealed partial class TestAccounts(
    AuthwayDbContext db,
    UserManager<ApplicationUser> users,
    Groups groups,
    InstallationSettings settings,
    TestAccountsOption option)
{
    private const int Most = 50;
    private const int MostName = 100;
    private const int MostNote = 200;

    private sealed record Description(string Name, string Email, bool EmailVerified, string Note, IReadOnlyList<string> Groups);

    /// <summary>The test accounts that may be chosen, by key; null where there are none to offer.</summary>
    public async Task<IReadOnlyList<TestAccountChoice>?> OfferedAsync(bool application)
    {
        if (!option.Enabled || !application)
        {
            return null;
        }

        var offered = (await RowsAsync()).Where(a => !a.User.Suspended)
            .Select(a => new TestAccountChoice(a.Key, a.User.DisplayName ?? a.Key, a.User.Email!, a.Note.Length > 0 ? a.Note : null)).ToList();
        return offered.Count > 0 ? offered : null;
    }

    /// <summary>The account a key names.</summary>
    public async Task<ApplicationUser?> UserOfAsync(string key) =>
        await db.TestAccounts.AsNoTracking().Where(a => a.Key == key).Select(a => (Guid?)a.UserId).FirstOrDefaultAsync() is { } id
        && await users.FindByIdAsync(id.ToString()) is { AccountKind: AccountKinds.Test } user ? user : null;

    public async Task<IReadOnlyList<TestAccountView>> ListAsync()
    {
        var rows = await RowsAsync();
        var groupsOf = await groups.OfAsync([.. rows.Select(a => a.User.Id)]);
        return [.. rows.Select(a => new TestAccountView(a.Key, a.User, a.Note, [.. groupsOf[a.User.Id].Select(g => g.Name)]))];
    }

    // At most fifty, ordered here: a database orders digits, letters and hyphens by its own collation.
    private async Task<List<(string Key, string Note, ApplicationUser User)>> RowsAsync() =>
        [.. (await db.TestAccounts.AsNoTracking().Join(db.Users.AsNoTracking(), a => a.UserId, u => u.Id, (a, u) => new { a.Key, a.Note, User = u }).ToListAsync())
            .OrderBy(a => a.Key, StringComparer.Ordinal).Select(a => (a.Key, a.Note, a.User))];

    /// <summary>
    /// Makes the test account what the body says, creating it when there is none: all of it or, refused, none. What the
    /// body leaves out goes back to its default.
    /// </summary>
    public async Task<(TestAccountView? View, TestAccountChanges? Changes, IResult? Refusal)> PutAsync(string key, JsonElement body)
    {
        var (description, bad) = await ReadAsync(key, body);
        if (bad is not null)
        {
            return (null, null, bad);
        }

        TestAccountChanges? changes = null;
        var (view, refusal) = await groups.ChangeAsync<TestAccountView>(async () =>
        {
            var (user, created, refused) = await DescribeAsync(key, description!);
            if (refused is not null)
            {
                return (null, refused);
            }

            (changes, refused) = await JoinAsync(user!.Id, created, description!.Groups);
            return refused is not null
                ? (null, refused)
                : (new TestAccountView(key, user, description.Note, [.. (await groups.OfAsync(user.Id)).Select(g => g.Name)]), null);
        });
        return (view, changes, refusal);
    }

    private async Task<(ApplicationUser? User, bool Created, IResult? Refusal)> DescribeAsync(string key, Description description)
    {
        var kept = await db.TestAccounts.FirstOrDefaultAsync(a => a.Key == key);
        if (await users.FindByEmailAsync(description.Email) is { } holder && holder.Id != kept?.UserId)
        {
            return (null, false, Problems.Refuse(StatusCodes.Status409Conflict, "user_exists", "Another account has this address.", field: "email"));
        }

        var created = kept is null;
        ApplicationUser user;
        if (kept is null)
        {
            if (await db.TestAccounts.CountAsync() >= Most)
            {
                return (null, false, Problems.Refuse(StatusCodes.Status409Conflict, "test_accounts_full", $"There may be at most {Most} test accounts."));
            }

            user = new ApplicationUser { UserName = description.Email, Email = description.Email, AccountKind = AccountKinds.Test };
            if (NotKept(await users.CreateAsync(user)) is { } refused)
            {
                return (null, false, refused);
            }

            kept = new TestAccount { UserId = user.Id, Key = key };
            db.TestAccounts.Add(kept);
        }
        else
        {
            user = await db.Users.FirstAsync(u => u.Id == kept.UserId);
        }

        // It has no password to guess, so guessing at one must not lock it.
        (user.DisplayName, user.UserName, user.Email, user.EmailConfirmed, user.Suspended, user.LockoutEnabled) =
            (description.Name, description.Email, description.Email, description.EmailVerified, false, false);
        kept.Note = description.Note;
        return NotKept(await users.UpdateAsync(user)) is { } notKept ? (null, false, notKept) : (user, created, null);
    }

    private static IResult? NotKept(IdentityResult result) =>
        result.Succeeded ? null
        : HeldAddressValidator.Refused(result) ? Problems.Refuse(StatusCodes.Status409Conflict, "user_exists", "Another account had this address until lately.", field: "email")
        : Refuse("invalid_request", result.Errors.First().Description, "email");

    /// <summary>Puts the account in the groups named, making those there are not, and in no other.</summary>
    private async Task<(TestAccountChanges? Changes, IResult? Refusal)> JoinAsync(Guid user, bool created, IReadOnlyList<string> names)
    {
        var leaving = (await groups.OfAsync(user)).Select(g => g.Id).ToHashSet();
        var made = new List<GroupView>();
        var joined = new List<Guid>();
        foreach (var name in names)
        {
            var group = await groups.NamedAsync(name);
            if (group is null)
            {
                (group, var refusal) = await groups.CreateAsync(name, string.Empty);
                if (refusal is not null)
                {
                    return (null, refusal);
                }

                made.Add(group!);
            }

            leaving.Remove(group!.Id);
            if ((await groups.SetMemberAsync(group.Id, user, true, mayGiveRoles: true)).Value)
            {
                joined.Add(group.Id);
            }
        }

        foreach (var id in leaving)
        {
            await groups.SetMemberAsync(id, user, false, mayGiveRoles: true);
        }

        return (new(created, made, joined, [.. leaving]), null);
    }

    private async Task<(Description? Value, IResult? Refusal)> ReadAsync(string key, JsonElement body)
    {
        if (!Key().IsMatch(key))
        {
            return (null, Refuse("invalid_request", "A test account's key is 1 to 40 lower-case letters, digits and hyphens.", "key"));
        }

        foreach (var member in new[] { "name", "email", "note" })
        {
            if (Has(body, member, out var text) && text.ValueKind != JsonValueKind.String)
            {
                return (null, Refuse("invalid_request", $"{member} is text.", member));
            }
        }

        var name = String(body, "name")?.Trim() ?? string.Empty;
        if (name.Length == 0 || Groups.Characters(name) > MostName)
        {
            return (null, Refuse("invalid_request", $"name is 1 to {MostName} characters.", "name"));
        }

        var note = String(body, "note")?.Trim() ?? string.Empty;
        if (Groups.Characters(note) > MostNote)
        {
            return (null, Refuse("invalid_request", $"note is at most {MostNote} characters.", "note"));
        }

        if (String(body, "email")?.Trim() is not { Length: > 0 } email)
        {
            email = $"{key}@test-accounts.invalid";
        }
        else if (!InvitationEndpoints.IsAddress(email))
        {
            return (null, Refuse("invalid_request", "email is not an address.", "email"));
        }
        else if (!IsNobodys(email) && !(await settings.SignupAsync()).AllowsInviting(email))
        {
            return (null, Refuse("invalid_request", "This installation does not allow accounts for this address; use one under .test or .invalid.", "email"));
        }

        // An application may take a verified address for the person who has it, so one somebody may have counts as
        // verified only when said.
        var verified = IsNobodys(email);
        if (Has(body, "email_verified", out var said))
        {
            if (said.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            {
                return (null, Refuse("invalid_request", "email_verified is true or false.", "email_verified"));
            }

            verified = said.GetBoolean();
        }

        // No account's tokens carry stored claims here (capabilities.custom_claims), and a test account shows what a
        // person's would say.
        if (Has(body, "claims", out var claims) && (claims.ValueKind != JsonValueKind.Object || claims.EnumerateObject().Any()))
        {
            return (null, Refuse("invalid_request", "This installation keeps no claims for an account; put it in groups.", "claims"));
        }

        string[] names = [];
        if (Has(body, "groups", out var named))
        {
            if (named.ValueKind != JsonValueKind.Array || named.EnumerateArray().Any(g => g.ValueKind != JsonValueKind.String))
            {
                return (null, Refuse("invalid_request", "groups is a list of names.", "groups"));
            }

            names = [.. named.EnumerateArray().Select(g => g.GetString()!)];
        }

        return (new(name, email, verified, note, names), null);
    }

    private static bool Has(JsonElement body, string member, out JsonElement value) =>
        body.TryGetProperty(member, out value) && value.ValueKind != JsonValueKind.Null;

    /// <summary>Whether no one can have the address: its name is kept from ever resolving (RFC 2606).</summary>
    private static bool IsNobodys(string email) =>
        email.EndsWith(".invalid", StringComparison.OrdinalIgnoreCase) || email.EndsWith(".test", StringComparison.OrdinalIgnoreCase);

    internal static IResult NotFound() => Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "There is no such test account.");

    [GeneratedRegex(@"\A[a-z0-9][a-z0-9-]{0,39}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex Key();
}
