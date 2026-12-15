namespace Authway.Data;

/// <summary>
/// A key the authorization server signs its tokens with, or encrypts what only it reads with. It is made when the
/// installation first needs one and kept, so the tokens issued before a restart are still read after it.
/// </summary>
public class ServerKey
{
    public Guid Id { get; set; }

    /// <summary>What the key is for: <see cref="ServerKeyUses.Signing"/> or <see cref="ServerKeyUses.Encryption"/>.</summary>
    public required string Use { get; set; }

    /// <summary>
    /// The key's place among those of its use, from 1. A use has one key of each generation: two servers that each
    /// make the first key at once cannot both keep theirs, and the newest generation is the one used.
    /// </summary>
    public int Generation { get; set; }

    /// <summary>The key's id, as tokens and the published key set name it (<c>kid</c>).</summary>
    public required string KeyId { get; set; }

    /// <summary>The private key (PKCS #8), protected by the installation's data protection key ring.</summary>
    public required string ProtectedKey { get; set; }

    public DateTimeOffset CreatedAt { get; set; }
}

/// <summary>The uses a <see cref="ServerKey"/> has.</summary>
public static class ServerKeyUses
{
    public const string Signing = "sig";
    public const string Encryption = "enc";
}
