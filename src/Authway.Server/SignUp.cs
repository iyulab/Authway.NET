using Authway.Data;
using Authway.Server.Flows;
using Authway.Server.Mail;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static Authway.Server.AdminRequest;

namespace Authway.Server;

/// <summary>
/// Signing up without an invitation, for the people the installation lets in by themselves (<see cref="SignupPolicy"/>):
/// they ask for a link at the sign-in screen, and following it — which proves the address — they choose a password and
/// have an account. The link is an invitation nobody sent. Where the installation has somebody approve each person, the
/// link makes a request instead (<see cref="SignupRequests"/>).
/// </summary>
internal static class SignUp
{
    /// <summary>How many links one address is sent in <see cref="Window"/>, however many callers ask.</summary>
    private const int LinksPerAddress = 3;

    private static readonly TimeSpan Window = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);

    public static void Map(IEndpointRouteBuilder app) =>
        app.MapPost("/api/v1/login-flows/{flow}/sign-up", AskAsync).RefuseCrossSite().RequireRateLimiting(SignInLimit.MailPolicy);

    /// <summary>
    /// What a screen may say about signing up. Without mail, or an address for the links in it, nobody can prove their
    /// address, so nobody signs up.
    /// </summary>
    public static async Task<SignupPolicy> OfferedAsync(HttpContext context)
    {
        var services = context.RequestServices;
        var policy = await services.GetRequiredService<InstallationSettings>().SignupAsync();
        return LinkBase(context) is not null && await services.GetRequiredService<IMailSender>().SendsAsync(context.RequestAborted) ? policy : policy with { ModeSet = SignupPolicy.Closed };
    }

    internal static string? LinkBase(HttpContext context) =>
        EmailEndpoints.LinkBase(context, context.RequestServices.GetRequiredService<IConfiguration>(), context.RequestServices.GetRequiredService<IHostEnvironment>());

    /// <summary>
    /// Asks for the link. The answer is the same for every address, and comes before anything is looked up: it says
    /// nothing about who has an account, nor does the time it takes.
    /// </summary>
    private static async Task<IResult> AskAsync(string flow, HttpContext context, IFlowStore store, IOpenIddictApplicationManager applications, MailQueue queue)
    {
        var state = store.Find(flow, FlowKind.Login, out var open);
        if (state != FlowState.Open)
        {
            return state == FlowState.Unknown ? Problems.UnknownFlow() : Problems.ExpiredFlow();
        }

        // An account made this way signs in with its password, so the application has to let people use one.
        var application = await applications.FindByClientIdAsync(open!.ClientId);
        if (application is not null && !(await ClientEndpoints.SignInMethodsOfAsync(applications, application)).Contains(LoginFlowEndpoints.PasswordMethod))
        {
            return LoginFlowEndpoints.SignInMethodNotAllowed();
        }

        var policy = await OfferedAsync(context);
        if (policy.Mode == SignupPolicy.Closed)
        {
            return Problems.Refuse(StatusCodes.Status403Forbidden, "signup_closed", "An account here is by invitation.");
        }

        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        var email = String(body!.Value, "email")?.Trim();
        if (!InvitationEndpoints.IsAddress(email))
        {
            return Refuse("invalid_request", "A valid email address is required.", "email");
        }

        var clientId = open.ClientId;
        var baseUrl = LinkBase(context)!;
        var locale = Messages.Negotiate(context.Request.Headers.AcceptLanguage.ToString());
        queue.Enqueue("sign-up", (services, cancellation) => MailAsync(services, email!, clientId, baseUrl, locale, cancellation));
        return Results.Json(new { next = "email_sent", signup_mode = policy.Mode });
    }

    private static async Task MailAsync(IServiceProvider services, string email, string clientId, string baseUrl, string locale, CancellationToken cancellation)
    {
        var settings = services.GetRequiredService<InstallationSettings>();
        var policy = await settings.SignupAsync();
        if (!policy.AllowsSignup(email))
        {
            return;
        }

        // Someone who has an account and forgot it is sent the way back in.
        if (await services.GetRequiredService<UserManager<ApplicationUser>>().FindByEmailAsync(email) is { } account)
        {
            if (!account.Suspended && account.AccountKind == AccountKinds.Person)
            {
                await EmailEndpoints.MailLinkToAsync(services, account, EmailToken.PasswordReset, baseUrl, locale, cancellation);
            }

            return;
        }

        // An address an account moved away from lately is nobody's to join with.
        if (await services.GetRequiredService<Addresses>().HolderAsync(email) is not null)
        {
            return;
        }

        var db = services.GetRequiredService<AuthwayDbContext>();
        var now = services.GetRequiredService<TimeProvider>().GetUtcNow();
        // Anyone can name an address of the company, so what was asked for and made no account is not kept.
        await db.Invitations.Where(i => i.SelfRequested && i.AcceptedBy == null && i.ExpiresAt <= now).ExecuteDeleteAsync(cancellation);

        var normalized = InvitationEndpoints.Normalize(email);
        var since = now - Window;
        if (await db.Invitations.CountAsync(i => i.SelfRequested && i.NormalizedEmail == normalized && i.CreatedAt > since, cancellation) >= LinksPerAddress)
        {
            return;
        }

        var token = InvitationEndpoints.NewToken();
        db.Invitations.Add(new Invitation
        {
            Id = Guid.NewGuid(),
            Email = email,
            NormalizedEmail = normalized,
            InviterName = Nobody,
            ClientId = clientId,
            TokenHash = InvitationEndpoints.Hash(token),
            SelfRequested = true,
            Status = Invitation.Pending,
            ExpiresAt = now + Lifetime,
            CreatedAt = now,
            UpdatedAt = now,
        });
        await db.SaveChangesAsync(cancellation);

        await services.GetRequiredService<IMailSender>().SendAsync(
            email,
            Messages.Render("invitation", locale, new Dictionary<string, object?>
            {
                ["signUp"] = true,
                ["needsApproval"] = await NeedsApprovalAsync(db, policy, normalized, now),
                ["link"] = InvitationEndpoints.AcceptLinkAt(baseUrl, token),
                ["tenantName"] = await settings.NameAsync(),
            }),
            cancellation);
    }

    /// <summary>
    /// Whether the link of this address leads to a request rather than an account. An open invitation is the approval.
    /// </summary>
    public static async Task<bool> NeedsApprovalAsync(AuthwayDbContext db, SignupPolicy policy, string normalizedEmail, DateTimeOffset now) =>
        policy.Approval == SignupPolicy.ByAdmin
        && !await db.Invitations.AnyAsync(i => i.NormalizedEmail == normalizedEmail && !i.SelfRequested && i.Status == Invitation.Pending && i.ExpiresAt > now);

    /// <summary>How the contract names the inviter of an invitation no person sent.</summary>
    private const string Nobody = "system";
}
