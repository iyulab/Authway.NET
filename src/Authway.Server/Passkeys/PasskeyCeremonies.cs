using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.AspNetCore.WebUtilities;

namespace Authway.Server.Passkeys;

/// <summary>
/// The first halves of passkey ceremonies, until the browser brings the second: what Identity's checks need
/// back (the challenge), kept in the process for a few minutes like a login flow. A ceremony is taken once, and
/// only for what it was begun for — a registration for one account, a sign-in for one login flow — so an answer
/// cannot be carried to another account or flow, nor used twice.
/// </summary>
internal sealed class PasskeyCeremonies(TimeProvider time)
{
    /// <summary>How long the browser has between the options and the answer.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    public const string Registration = "register";

    public const string SignIn = "login";

    private sealed record Ceremony(string Kind, string For, string State, DateTimeOffset ExpiresAt);

    private readonly ConcurrentDictionary<string, Ceremony> _ceremonies = new();

    /// <summary>Keeps the state of a ceremony of <paramref name="kind"/> begun for <paramref name="for"/>; returns the id the browser names it by.</summary>
    public string Keep(string kind, string @for, string state)
    {
        var now = time.GetUtcNow();
        foreach (var (key, old) in _ceremonies)
        {
            if (old.ExpiresAt <= now)
            {
                _ceremonies.TryRemove(key, out _);
            }
        }

        var id = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(24));
        _ceremonies[id] = new Ceremony(kind, @for, state, now.Add(Lifetime));
        return id;
    }

    /// <summary>
    /// Takes the state of the ceremony <paramref name="id"/> — once, whoever asks — and gives it back only when it
    /// is of <paramref name="kind"/>, for <paramref name="for"/> and not past its time.
    /// </summary>
    public string? Take(string kind, string @for, string? id)
    {
        if (string.IsNullOrEmpty(id) || !_ceremonies.TryRemove(id, out var ceremony))
        {
            return null;
        }

        return ceremony.Kind == kind && ceremony.For == @for && time.GetUtcNow() < ceremony.ExpiresAt ? ceremony.State : null;
    }
}
