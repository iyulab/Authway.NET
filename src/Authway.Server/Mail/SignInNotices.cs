using System.Collections.Concurrent;
using Authway.Data;
using Microsoft.AspNetCore.Identity;

namespace Authway.Server.Mail;

/// <summary>
/// Tells the owner of an account when how the account signs in changes — a password changed or reset, a passkey added or removed — so a
/// change the owner did not make is seen, not only recorded. It is told from the audit entry of the change
/// (<see cref="AuditTrail"/>), so a notice goes out for exactly the changes that are recorded as made.
/// The notice names what changed, when, and what to do if the owner did not do it; it carries no link and no
/// secret. It goes only to an address the account has confirmed, never to a suspended account, in the language
/// of the request that made the change, and at most <see cref="PerAccountPerHour"/> times an hour to one account.
/// A notice that cannot be sent never blocks the change.
/// </summary>
internal sealed class SignInNotices(MailQueue queue, TimeProvider time)
{
    // What the audit log records, and what the message (packages/mail, signinchange) calls it.
    private static readonly Dictionary<string, string> Changes = new()
    {
        [AuditActions.UserPasswordChanged] = "passwordChanged",
        [AuditActions.UserPasswordReset] = "passwordReset",
        [AuditActions.UserPasskeyAdded] = "passkeyAdded",
        [AuditActions.UserPasskeyRemoved] = "passkeyRemoved",
        [AuditActions.UserPasskeyRevoked] = "passkeyRemoved",
    };

    private readonly NoticeLimit _limit = new();

    /// <summary>Tells the owner of <paramref name="accountId"/> of what <paramref name="action"/> recorded, if it is a change in how the account signs in.</summary>
    public void Tell(string action, Guid accountId, string? locale)
    {
        if (!Changes.TryGetValue(action, out var change))
        {
            return;
        }

        var at = time.GetUtcNow();
        if (!_limit.Allow(accountId, at))
        {
            return;
        }

        queue.Enqueue("sign-in change", async (services, cancellation) =>
        {
            var account = await services.GetRequiredService<UserManager<ApplicationUser>>().FindByIdAsync(accountId.ToString());
            if (account is not { EmailConfirmed: true, Suspended: false, AccountKind: not AccountKinds.Test, Email: { Length: > 0 } address })
            {
                return;
            }

            var message = Messages.Render("signinchange", locale, new Dictionary<string, object?>
            {
                [change] = true,
                ["at"] = at.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", System.Globalization.CultureInfo.InvariantCulture),
            });
            await services.GetRequiredService<IMailSender>().SendAsync(address, message, cancellation);
        });
    }
}

/// <summary>How many notices one account is sent in an hour, kept in the process: a change that repeats does not turn the owner's inbox into the way to reach them.</summary>
public sealed class NoticeLimit
{
    /// <summary>How many notices one account is sent in an hour.</summary>
    public const int PerAccountPerHour = 10;

    private readonly ConcurrentDictionary<Guid, Queue<DateTimeOffset>> _told = new();

    /// <summary>Whether one more notice may go to the account at <paramref name="now"/>; counts it when it may.</summary>
    public bool Allow(Guid accountId, DateTimeOffset now)
    {
        var told = _told.GetOrAdd(accountId, static _ => new Queue<DateTimeOffset>());
        lock (told)
        {
            while (told.Count > 0 && told.Peek() <= now - TimeSpan.FromHours(1))
            {
                told.Dequeue();
            }

            if (told.Count >= PerAccountPerHour)
            {
                return false;
            }

            told.Enqueue(now);
            return true;
        }
    }
}
