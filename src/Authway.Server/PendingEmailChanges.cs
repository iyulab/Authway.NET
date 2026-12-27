using System.Security.Cryptography;
using System.Text;

namespace Authway.Server;

/// <summary>
/// The codes a mail shows and a person types into the screen that asked for them: eight letters without vowels, and
/// without any that reads as another (RFC 8628 §6.1), shown in two halves.
/// </summary>
internal static class TypedCode
{
    private const string Alphabet = "BCDFGHJKLMNPQRSTVWXZ";
    private const int Length = 8;

    public static string New() => RandomNumberGenerator.GetString(Alphabet, Length);

    /// <summary>A code as a mail shows it: XXXX-XXXX.</summary>
    public static string Display(string code) => $"{code[..4]}-{code[4..]}";

    /// <summary>Whether what was typed — in any case, with or without the hyphen and spaces — is the code.</summary>
    public static bool Matches(string code, string typed) =>
        CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(code),
            Encoding.UTF8.GetBytes(typed.Replace("-", string.Empty, StringComparison.Ordinal).Replace(" ", string.Empty, StringComparison.Ordinal).ToUpperInvariant()));
}

/// <summary>A change of address that waits for the code sent to the new one.</summary>
/// <param name="Session">The sign-in it was begun in; no other sees or finishes it.</param>
internal sealed record PendingEmailChange(string From, string To, string Session, string Code, DateTimeOffset Until);

/// <summary>
/// The changes of address that wait for their code, one to an account, and how many codes went out lately. They are
/// kept in the process, like a login flow: a server that starts again has the person ask for another code.
/// </summary>
internal sealed class PendingEmailChanges(TimeProvider time)
{
    /// <summary>How long a code works, and the time codes are counted in.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(15);

    /// <summary>How many codes one account may ask for, and one address be sent, in <see cref="Lifetime"/>.</summary>
    private const int MostCodes = 5;

    /// <summary>How many wrong codes end a change.</summary>
    private const int MostAttempts = 5;

    private readonly Lock _turn = new();
    private readonly Dictionary<Guid, (PendingEmailChange Change, int Wrong)> _waiting = [];
    private readonly Dictionary<string, List<DateTimeOffset>> _sent = [];

    /// <summary>Whether <paramref name="who"/> may have one more code; counts it when it may.</summary>
    public bool Allow(string who)
    {
        lock (_turn)
        {
            var now = time.GetUtcNow();
            foreach (var (key, times) in _sent)
            {
                times.RemoveAll(at => at <= now - Lifetime);
                if (times.Count == 0)
                {
                    _sent.Remove(key);
                }
            }

            if (!_sent.TryGetValue(who, out var lately))
            {
                _sent[who] = lately = [];
            }

            if (lately.Count >= MostCodes)
            {
                return false;
            }

            lately.Add(now);
            return true;
        }
    }

    /// <summary>Keeps a change, in the place of one that waited.</summary>
    public void Keep(Guid account, PendingEmailChange change)
    {
        lock (_turn)
        {
            var now = time.GetUtcNow();
            foreach (var (key, (old, _)) in _waiting)
            {
                if (old.Until <= now)
                {
                    _waiting.Remove(key);
                }
            }

            _waiting[account] = (change, 0);
        }
    }

    /// <summary>Puts back a change that could not be made, unless another was begun since.</summary>
    public void PutBack(Guid account, PendingEmailChange change)
    {
        lock (_turn)
        {
            _waiting.TryAdd(account, (change, 0));
        }
    }

    /// <summary>The change this session began at the address the account still has.</summary>
    public PendingEmailChange? Find(Guid account, string from, string session)
    {
        lock (_turn)
        {
            return _waiting.TryGetValue(account, out var waiting) && waiting.Change.Until > time.GetUtcNow()
                && waiting.Change.From == from && waiting.Change.Session == session
                ? waiting.Change
                : null;
        }
    }

    /// <summary>Takes the change, once, when the code is right; a wrong one is counted.</summary>
    public bool Take(Guid account, PendingEmailChange change, string typed)
    {
        lock (_turn)
        {
            if (!_waiting.TryGetValue(account, out var waiting) || waiting.Change != change)
            {
                return false;
            }

            if (TypedCode.Matches(change.Code, typed))
            {
                return _waiting.Remove(account);
            }

            if (waiting.Wrong + 1 >= MostAttempts)
            {
                _waiting.Remove(account);
            }
            else
            {
                _waiting[account] = (change, waiting.Wrong + 1);
            }

            return false;
        }
    }

    public void Forget(Guid account)
    {
        lock (_turn)
        {
            _waiting.Remove(account);
        }
    }
}
