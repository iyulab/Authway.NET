using Microsoft.AspNetCore.Identity;

namespace Authway.Data;

/// <summary>
/// A passkey an account signs in with: the public half of a key pair the person's device keeps.
/// Identity's own record, with the two things Authway shows about a passkey that Identity does not keep.
/// </summary>
public class UserPasskey : IdentityUserPasskey<Guid>
{
    /// <summary>Names the passkey to the person and in the API; the credential id is never shown.</summary>
    public Guid Id { get; set; } = Guid.CreateVersion7();

    /// <summary>When the passkey last signed in; null until it has.</summary>
    public DateTimeOffset? LastUsedAt { get; set; }
}
