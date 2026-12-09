namespace Authway.Data;

/// <summary>
/// A single-use ticket an administrator asked for, that signs one account in to one application within a short
/// time. Only the SHA-256 of the ticket is kept, so a copy of the database holds no usable ticket.
/// </summary>
public class SignInTicket
{
    public Guid Id { get; set; }

    /// <summary>The account the ticket signs in.</summary>
    public Guid UserId { get; set; }

    /// <summary>The application whose sign-in the ticket is good for.</summary>
    public required string ClientId { get; set; }

    /// <summary>The SHA-256 of the ticket, in hexadecimal.</summary>
    public required string TokenHash { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>When the ticket signed the account in; a ticket that has is spent.</summary>
    public DateTimeOffset? UsedAt { get; set; }
}
