using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;

namespace Authway.Server;

/// <summary>
/// How often one network address may answer a sign-in. Every request counts, and the ceiling
/// (<c>Authway:Limits:SignInPerMinute</c>, 60) is far above what a person, or an office signing in
/// behind one address, makes; the guesser is held by the account lock-out and by the flow, which
/// ends after a few wrong answers. Past it the answer is <c>429 too_many_requests</c>.
/// </summary>
internal static class SignInLimit
{
    public const string Policy = "sign-in";

    /// <summary>The policy of the calls that ask for a message to be sent to an address the caller names.</summary>
    public const string MailPolicy = "mail-request";

    /// <summary>The policy of a people manager's invitations, which send mail to addresses the manager names.</summary>
    public const string InvitationPolicy = "invitation";

    private const int DefaultInvitationsPerHour = 100;

    private const int DefaultPerMinute = 60;

    private const int DefaultMailPer15Minutes = 20;

    /// <summary>The attempts one address has in a minute.</summary>
    public static RateLimitPartition<string> PerMinute(HttpContext context, IConfiguration configuration)
    {
        var limit = configuration.GetValue("Authway:Limits:SignInPerMinute", DefaultPerMinute);
        return RateLimitPartition.GetFixedWindowLimiter(
            context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions { PermitLimit = limit, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 });
    }

    /// <summary>The answer to an attempt too many, which says when to come back.</summary>
    public static IResult Refusal(HttpContext context, RateLimitLease lease)
    {
        var seconds = lease.TryGetMetadata(MetadataName.RetryAfter, out var after) ? (int)Math.Ceiling(after.TotalSeconds) : 60;
        context.Response.Headers.RetryAfter = seconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return Problems.Refuse(StatusCodes.Status429TooManyRequests, "too_many_requests", "Too many attempts. Try again later.", seconds);
    }

    public static void Add(IServiceCollection services) => services.AddRateLimiter(options =>
    {
        options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
        options.OnRejected = async (context, cancellation) =>
        {
            await Refusal(context.HttpContext, context.Lease).ExecuteAsync(context.HttpContext);
        };

        options.AddPolicy(Policy, context =>
        {
            // Read when the address is first seen, from the configuration the host runs with.
            return PerMinute(context, context.RequestServices.GetRequiredService<IConfiguration>());
        });

        // A mailbox is filled by many sources as easily as by one, so each account is also held to a few messages
        // (see EmailEndpoints); this is the ceiling of one network address.
        options.AddPolicy(MailPolicy, context =>
        {
            var limit = context.RequestServices.GetRequiredService<IConfiguration>().GetValue("Authway:Limits:MailRequestsPer15Minutes", DefaultMailPer15Minutes);
            return RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = limit, Window = TimeSpan.FromMinutes(15), QueueLimit = 0 });
        });

        options.AddPolicy(InvitationPolicy, context =>
        {
            var limit = context.RequestServices.GetRequiredService<IConfiguration>().GetValue("Authway:Limits:InvitationsPerHour", DefaultInvitationsPerHour);
            return RateLimitPartition.GetFixedWindowLimiter(
                context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = limit, Window = TimeSpan.FromHours(1), QueueLimit = 0 });
        });
    });
}
