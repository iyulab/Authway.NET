namespace Authway.Data;

/// <summary>
/// What several clients — its web screens, its mobile app, its backend — are ways into. It declares its roles, and
/// the installation's administrators give them to people and groups. What a role may do with one record of the
/// application is the application's to decide.
/// </summary>
public class Application
{
    public Guid Id { get; set; }

    public required string Name { get; set; }

    /// <summary>The name in upper case: a name is one application's, whatever its case.</summary>
    public required string NormalizedName { get; set; }

    public string Description { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }
}

/// <summary>A client that is one of an application's; it is of one at most.</summary>
public class ApplicationClient
{
    public Guid ClientId { get; set; }

    public Guid ApplicationId { get; set; }
}

/// <summary>
/// A resource server that is an application's own, by the value it checks in a token's <c>aud</c>; it is of one
/// application at most.
/// </summary>
public class ApplicationAudience
{
    public required string Audience { get; set; }

    public Guid ApplicationId { get; set; }
}

/// <summary>A role an application declares.</summary>
public class ApplicationRole
{
    public Guid ApplicationId { get; set; }

    /// <summary>What tokens and code say. Its case counts.</summary>
    public required string Key { get; set; }

    public required string Name { get; set; }

    public string Description { get; set; } = string.Empty;

    /// <summary>What the role allows, as the JSON the application declared it with.</summary>
    public required string Permissions { get; set; }

    /// <summary>Its place in what the application declared.</summary>
    public int Position { get; set; }
}

/// <summary>A role given to one account or to one group.</summary>
public class RoleAssignment
{
    public Guid Id { get; set; }

    public Guid ApplicationId { get; set; }

    public required string RoleKey { get; set; }

    public Guid? UserId { get; set; }

    public Guid? GroupId { get; set; }

    /// <summary>People managers may put someone in the group although it has this role. Nothing for an account.</summary>
    public bool ManagersMayAdd { get; set; }

    public DateTimeOffset AssignedAt { get; set; }
}
