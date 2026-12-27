namespace Authway.Data;

/// <summary>
/// An address an account moved away from. For a while nobody else can have it, and its mailbox can undo the change
/// with a mailed link — unless an administrator had proposed the change, which both agreed to.
/// </summary>
public class HeldAddress
{
    public Guid Id { get; set; }

    /// <summary>The account that moved away.</summary>
    public Guid UserId { get; set; }

    public required string Email { get; set; }

    /// <summary>The address as accounts are compared by it.</summary>
    public required string NormalizedEmail { get; set; }

    /// <summary>The SHA-256 of the token that undoes the change, in hexadecimal; null when nothing does.</summary>
    public string? UndoTokenHash { get; set; }

    /// <summary>The token itself, protected, until the mail that carries it has gone out.</summary>
    public string? UndoToken { get; set; }

    /// <summary>The language of the mail.</summary>
    public required string Locale { get; set; }

    /// <summary>When the mail that tells the address is due; null once it went out.</summary>
    public DateTimeOffset? TellAfter { get; set; }

    public DateTimeOffset ChangedAt { get; set; }

    public DateTimeOffset HeldUntil { get; set; }
}

/// <summary>The address an administrator asks a person to move their account to. Only the person makes the change.</summary>
public class ProposedAddress
{
    /// <summary>The account; it has one proposal.</summary>
    public Guid UserId { get; set; }

    /// <summary>The address the account had when this was proposed: with another one it is over.</summary>
    public required string FromEmail { get; set; }

    public required string Email { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }
}
