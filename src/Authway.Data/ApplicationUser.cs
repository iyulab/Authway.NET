using Microsoft.AspNetCore.Identity;

namespace Authway.Data;

/// <summary>
/// An account that signs in to this installation. The address is the account's
/// user name as well: Authway signs people in by their address.
/// </summary>
public class ApplicationUser : IdentityUser<Guid>
{
    /// <summary>What the person is called, as they gave it.</summary>
    public string? DisplayName { get; set; }

    /// <summary>The address of the person's picture, as an administrator gave it.</summary>
    public string? AvatarUrl { get; set; }

    /// <summary>
    /// An administrator has suspended the account: it signs in nowhere and what it was given stopped working.
    /// Not the lock-out a run of wrong passwords causes, which passes by itself.
    /// </summary>
    public bool Suspended { get; set; }

    /// <summary>
    /// Who uses the account (<see cref="AccountKinds"/>): a person, or a program an administrator operates it
    /// for, which signs in by ticket only, or whoever tries an application. Set when the account is made and never changed.
    /// </summary>
    public string AccountKind { get; set; } = AccountKinds.Person;

    /// <summary>The person invites, suspends and removes the installation's other people, on the people page.</summary>
    public bool PeopleManager { get; set; }

    /// <summary>
    /// The person decides the installation's settings — where its mail goes out, how people get in, who else
    /// decides — and has what a people manager has without that mark. Not a mark a people manager can give or take.
    /// </summary>
    public bool Administrator { get; set; }

    /// <summary>The person looks after the installation's people: as their manager or as an administrator.</summary>
    public bool ManagesPeople => PeopleManager || Administrator;

    /// <summary>When the account last signed in; none for one that has not since this was first kept.</summary>
    public DateTimeOffset? LastSignInAt { get; set; }

    /// <summary>When the account was made.</summary>
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>The kinds of account: who uses it.</summary>
public static class AccountKinds
{
    /// <summary>A person: any way in may be added once they have signed in.</summary>
    public const string Person = "person";

    /// <summary>A program an administrator operates the account for: it signs in by ticket and no other way.</summary>
    public const string Automation = "automation";

    /// <summary>
    /// Whoever tries an application on an installation that is not production: it signs in by being chosen on the
    /// login screen and no other way (<see cref="TestAccount"/>).
    /// </summary>
    public const string Test = "test";
}
