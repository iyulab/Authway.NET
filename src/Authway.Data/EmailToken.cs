namespace Authway.Data;

/// <summary>
/// The link in a mail that proves an address: one to verify the address, one to choose a new password.
/// Only the SHA-256 of the link's token is kept, so a copy of the database holds no usable link. The
/// tokens are kept here rather than derived from the account's security stamp because a link has to
/// outlive things that rotate the stamp: a link sent before an administrator suspended the account is
/// still the owner of the address speaking, and is told why it is refused.
/// </summary>
public class EmailToken
{
    /// <summary>The link confirms the account's address.</summary>
    public const string Verification = "verification";

    /// <summary>The link lets the account's owner choose a new password.</summary>
    public const string PasswordReset = "password_reset";

    /// <summary>
    /// The link an administrator hands over where no mail is sent: whoever opens it chooses a new password, and every
    /// other way in goes. It proves no address.
    /// </summary>
    public const string Recovery = "recovery";

    /// <summary>The longest <see cref="MadeBy"/>.</summary>
    public const int MadeByMaxLength = 320;

    public Guid Id { get; set; }

    /// <summary>The account the link was sent for.</summary>
    public Guid UserId { get; set; }

    /// <summary><see cref="Verification"/>, <see cref="PasswordReset"/> or <see cref="Recovery"/>.</summary>
    public required string Purpose { get; set; }

    /// <summary>The SHA-256 of the link's token, in hexadecimal.</summary>
    public required string TokenHash { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>When the link did what it is for; a link that has is spent.</summary>
    public DateTimeOffset? UsedAt { get; set; }

    /// <summary>The administrator who made a <see cref="Recovery"/> link; none for a link that was mailed.</summary>
    public Guid? MadeById { get; set; }

    /// <summary>What that administrator was called then, for the person the link was made for.</summary>
    public string? MadeBy { get; set; }
}
