namespace Authway.Data;

/// <summary>
/// Someone who proved their address and asked for an account, where an administrator looks at each one first. An
/// address has one: asking again once it was answered or ran out replaces it.
/// </summary>
public class SignupRequest
{
    public const string Waiting = "waiting";
    public const string Approved = "approved";
    public const string Refused = "refused";

    public Guid Id { get; set; }

    /// <summary>The address as it was written.</summary>
    public required string Email { get; set; }

    /// <summary>The address in the one form addresses are compared in.</summary>
    public required string NormalizedEmail { get; set; }

    /// <summary>What the person calls themselves; empty when they did not say.</summary>
    public required string Name { get; set; }

    /// <summary>The OAuth <c>client_id</c> of the application they came from.</summary>
    public string? ClientId { get; set; }

    /// <summary>The language they read, for the mail that answers them.</summary>
    public required string Locale { get; set; }

    /// <summary><see cref="Waiting"/>, <see cref="Approved"/> or <see cref="Refused"/>; one that waits past <see cref="ExpiresAt"/> has run out.</summary>
    public required string Status { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }

    public DateTimeOffset? AnsweredAt { get; set; }
}
