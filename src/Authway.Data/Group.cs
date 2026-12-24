namespace Authway.Data;

/// <summary>
/// A named set of the installation's accounts, told to every application that asks. What a group may do in an
/// application is the application's to decide.
/// </summary>
public class Group
{
    public Guid Id { get; set; }

    public required string Name { get; set; }

    /// <summary>The name in upper case: a name is one group's, whatever its case.</summary>
    public required string NormalizedName { get; set; }

    public string Description { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }
}

/// <summary>An account in a group.</summary>
public class GroupMember
{
    public Guid GroupId { get; set; }

    public Guid UserId { get; set; }

    public DateTimeOffset AddedAt { get; set; }
}
