using Authway.Data;
using Authway.Server.Mail;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static Authway.Server.AdminRequest;

namespace Authway.Server;

/// <summary>
/// The links a person is mailed to prove their address and to choose a new password. A request for a
/// message answers the same whether or not the address has an account, whether it is verified already
/// and whether the message could be handed over — any difference would tell a caller which addresses
/// are registered — and the message is sent after the answer has gone (<see cref="MailQueue"/>).
/// </summary>
internal static partial class EmailEndpoints
{
    internal const string VerificationRequested = "If the address has an unverified account, a verification link has been sent";
    internal const string PasswordResetRequested = "If the address has an account, a password reset link has been sent";

    /// <summary>How many messages of one kind an account is sent in <see cref="MailWindow"/>, however many callers ask.</summary>
    private const int MailsPerAccount = 3;

    private static readonly TimeSpan MailWindow = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan VerificationLifetime = TimeSpan.FromHours(6);
    private static readonly TimeSpan ResetLifetime = TimeSpan.FromHours(1);
    private static readonly TimeSpan RecoveryLifetime = TimeSpan.FromHours(24);

    public static void Map(IEndpointRouteBuilder app)
    {
        var email = app.MapGroup("/api/v1/email");
        email.MapPost("/send-verification", SendVerificationAsync).RequireRateLimiting(SignInLimit.MailPolicy);
        email.MapGet("/verify", VerifyAsync);
        email.MapPost("/forgot-password", ForgotPasswordAsync).RequireRateLimiting(SignInLimit.MailPolicy);
        email.MapGet("/verify-reset-token", VerifyResetTokenAsync).RequireRateLimiting(SignInLimit.Policy);
        email.MapPost("/reset-password", ResetPasswordAsync).RequireRateLimiting(SignInLimit.Policy);
    }

    private static Task<IResult> SendVerificationAsync(HttpContext context, IOpenIddictApplicationManager applications, MailQueue queue, IConfiguration configuration, IHostEnvironment environment) =>
        RequestAsync(context, applications, queue, configuration, environment, EmailToken.Verification);

    private static Task<IResult> ForgotPasswordAsync(HttpContext context, IOpenIddictApplicationManager applications, MailQueue queue, IConfiguration configuration, IHostEnvironment environment) =>
        RequestAsync(context, applications, queue, configuration, environment, EmailToken.PasswordReset);

    /// <summary>
    /// Asks for a link to be mailed to the account at the address, when there is one a link is of use to. The call
    /// answers at once and does the rest after the answer (looking the account up, counting what it was sent, making
    /// the link, mailing it), so that how long the answer takes does not say whether the address has an account.
    /// </summary>
    private static async Task<IResult> RequestAsync(HttpContext context, IOpenIddictApplicationManager applications, MailQueue queue, IConfiguration configuration, IHostEnvironment environment, string purpose)
    {
        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        var address = String(body!.Value, "email")?.Trim();
        if (!InvitationEndpoints.IsAddress(address))
        {
            return Refuse("invalid_request", "A valid email address is required.", "email");
        }

        // This installation is one tenant, so an application is not needed to tell which account is meant;
        // one that is named has to exist, as everywhere an application is named.
        var clientId = String(body.Value, "client_id");
        if (!string.IsNullOrEmpty(clientId) && await applications.FindByClientIdAsync(clientId) is null)
        {
            return Refuse("unknown_client", "client_id names no registered application", "client_id");
        }

        var baseUrl = LinkBase(context, configuration, environment);
        var locale = Messages.Negotiate(context.Request.Headers.AcceptLanguage.ToString());
        queue.Enqueue(
            purpose == EmailToken.Verification ? "verification" : "reset",
            (services, cancellation) => MailLinkAsync(services, address!, purpose, baseUrl, locale, cancellation));
        // A request that names an application also says how people come to have an account, whether or not this
        // address does (see the contract's MailRequested): that is what lets the screen tell someone who gets no
        // mail that the service is for invited people.
        var message = purpose == EmailToken.Verification ? VerificationRequested : PasswordResetRequested;
        var answer = new Dictionary<string, string> { ["message"] = message };
        if (!string.IsNullOrEmpty(clientId))
        {
            var signup = await SignUp.OfferedAsync(context);
            answer["signup_mode"] = signup.Mode;
            if (signup.Contact is { } contact)
            {
                answer["signup_contact"] = contact;
            }
        }

        return Results.Json(answer);
    }

    /// <summary>
    /// Where the screens a link opens are. A link that goes to the address the request was made at would go wherever
    /// the caller said the server is (anyone can ask for a link for anyone's address, with a Host header of their
    /// choosing), so outside development the address has to be configured (<c>Authway:Ui:BaseUrl</c>), and without it
    /// no link is mailed. An invitation's link is made the same way: the address an administrator's call reaches the
    /// server at (an internal one, from a backend) is not where the person opens the link.
    /// </summary>
    internal static string? LinkBase(HttpContext context, IConfiguration configuration, IHostEnvironment environment) =>
        configuration["Authway:Ui:BaseUrl"] is { Length: > 0 } configured ? configured.TrimEnd('/')
        : environment.IsDevelopment() ? BootstrapConfig.Origin(context)
        : null;

    private static async Task MailLinkAsync(IServiceProvider services, string address, string purpose, string? baseUrl, string locale, CancellationToken cancellation)
    {
        var users = services.GetRequiredService<UserManager<ApplicationUser>>();
        var account = await users.FindByEmailAsync(address);

        // Nothing is sent to an account that is suspended (it could not use the link), to one whose address is
        // verified already or is its administrator's word (a program's account), or to one that has been sent
        // several lately; nor to a test account, which no way in is added to.
        if (account is null || account.Suspended || account.AccountKind == AccountKinds.Test
            || (purpose == EmailToken.Verification && (account.EmailConfirmed || account.AccountKind == AccountKinds.Automation)))
        {
            return;
        }

        if (baseUrl is null)
        {
            NoLinkBase(services.GetRequiredService<ILoggerFactory>().CreateLogger("Authway.Mail"));
            return;
        }

        await MailLinkToAsync(services, account, purpose, baseUrl, locale, cancellation);
    }

    /// <summary>
    /// Mails the account a link; <c>false</c>, and nothing sent, when it has been sent several lately or no longer has the
    /// address it was found with. The link is made while no address can change: a change that comes after takes it away,
    /// so none is left that went to a mailbox the account has moved away from.
    /// </summary>
    internal static async Task<bool> MailLinkToAsync(IServiceProvider services, ApplicationUser account, string purpose, string baseUrl, string locale, CancellationToken cancellation)
    {
        var db = services.GetRequiredService<AuthwayDbContext>();
        var now = services.GetRequiredService<TimeProvider>().GetUtcNow();
        var since = now - MailWindow;
        var to = account.Email!;
        if (await db.EmailTokens.CountAsync(t => t.UserId == account.Id && t.Purpose == purpose && t.CreatedAt > since, cancellation) >= MailsPerAccount)
        {
            return false;
        }

        var (link, token) = NewLink(account.Id, purpose, now);
        var (made, _) = await services.GetRequiredService<Groups>().ChangeAsync<bool>(async () =>
        {
            if (!await db.Users.AnyAsync(u => u.Id == account.Id && u.Email == to, cancellation))
            {
                return (false, null);
            }

            db.EmailTokens.Add(link);
            await db.SaveChangesAsync(cancellation);
            return (true, null);
        });
        if (!made)
        {
            return false;
        }

        var (name, path) = purpose == EmailToken.Verification ? ("verification", "verify-email") : ("reset", "reset-password");
        await services.GetRequiredService<IMailSender>().SendAsync(
            to,
            Messages.Render(name, locale, new Dictionary<string, object?> { ["link"] = $"{baseUrl}/{path}?token={Uri.EscapeDataString(token)}" }),
            cancellation);
        return true;
    }

    private static (EmailToken Link, string Token) NewLink(Guid account, string purpose, DateTimeOffset now)
    {
        var token = InvitationEndpoints.NewToken();
        return (new EmailToken
        {
            Id = Guid.NewGuid(),
            UserId = account,
            Purpose = purpose,
            TokenHash = InvitationEndpoints.Hash(token),
            CreatedAt = now,
            ExpiresAt = now + purpose switch
            {
                EmailToken.Verification => VerificationLifetime,
                EmailToken.Recovery => RecoveryLifetime,
                _ => ResetLifetime,
            },
        }, token);
    }

    /// <summary>
    /// Makes the link with which a person whom no mail can reach chooses a new password, for the administrator who hands
    /// it over. It replaces the one made before: of two links one works, the later. None is made when, meanwhile, the
    /// administrator stopped being one or the installation began to send mail.
    /// </summary>
    internal static async Task<(string? Url, DateTimeOffset ExpiresAt, IResult? Refusal)> MakeRecoveryLinkAsync(IServiceProvider services, ApplicationUser account, ApplicationUser administrator, string baseUrl)
    {
        var db = services.GetRequiredService<AuthwayDbContext>();
        var now = services.GetRequiredService<TimeProvider>().GetUtcNow();
        var (link, token) = NewLink(account.Id, EmailToken.Recovery, now);
        link.MadeById = administrator.Id;
        link.MadeBy = administrator.DisplayName is { Length: <= EmailToken.MadeByMaxLength } name ? name : administrator.Email;
        var (_, refusal) = await services.GetRequiredService<Groups>().ChangeAsync<bool>(async () =>
        {
            if (await services.GetRequiredService<IMailSender>().SendsAsync())
            {
                return (false, PeopleEndpoints.MailAvailable());
            }

            if (!await services.GetRequiredService<People>().AdministersNowAsync(administrator.Id))
            {
                return (false, PeopleEndpoints.AdministratorRequired());
            }

            await EndAsync(db.EmailTokens.Where(t => t.UserId == account.Id && t.Purpose == EmailToken.Recovery));
            db.EmailTokens.Add(link);
            await db.SaveChangesAsync();
            return (true, null);
        });
        return refusal is null ? ($"{baseUrl}/reset-password?token={Uri.EscapeDataString(token)}", link.ExpiresAt, null) : (null, default, refusal);
    }

    /// <summary>The ways in, other than the password, left by whoever used an account before anyone proved its address.</summary>
    private static async Task RemoveEarlierWaysInAsync(AuthwayDbContext db, Guid account)
    {
        await db.Passkeys.Where(p => p.UserId == account).ExecuteDeleteAsync();
        await db.SignInTickets.Where(t => t.UserId == account).ExecuteDeleteAsync();
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "No link is mailed: Authway:Ui:BaseUrl is not set, and a link must not go to the address a request names")]
    internal static partial void NoLinkBase(ILogger logger);

    /// <summary>
    /// The links of an account that could still choose a password, spent: a password chosen makes the ones from before it
    /// moot. A recovery link runs out rather than counts as used, which the person is shown.
    /// </summary>
    internal static async Task SpendResetLinksAsync(AuthwayDbContext db, Guid userId, DateTimeOffset now)
    {
        await db.EmailTokens
            .Where(t => t.UserId == userId && t.Purpose == EmailToken.PasswordReset && t.UsedAt == null)
            .ExecuteUpdateAsync(set => set.SetProperty(t => t.UsedAt, now));
        await EndAsync(db.EmailTokens.Where(t => t.UserId == userId && t.Purpose == EmailToken.Recovery));
    }

    /// <summary>
    /// Ends the links nobody used. They ran out when they were made, and not now: whoever is answering to one at this
    /// moment read the clock a little earlier.
    /// </summary>
    internal static Task EndAsync(IQueryable<EmailToken> links) =>
        links.Where(t => t.UsedAt == null && t.ExpiresAt > t.CreatedAt).ExecuteUpdateAsync(set => set.SetProperty(t => t.ExpiresAt, t => t.CreatedAt));

    private static async Task<IResult> VerifyAsync(
        HttpContext context,
        AuthwayDbContext db,
        UserManager<ApplicationUser> users,
        IOpenIddictTokenManager tokens,
        IOpenIddictAuthorizationManager authorizations,
        TimeProvider time,
        AuditTrail audit)
    {
        if (context.Request.Query["token"].ToString() is not { Length: > 0 } token)
        {
            return Refuse("invalid_request", "Token is required");
        }

        var link = await FindAsync(db, token, EmailToken.Verification);
        if (link is null)
        {
            return Problems.Refuse(StatusCodes.Status404NotFound, "invalid_token", "Invalid or expired verification token");
        }

        var now = time.GetUtcNow();
        if (link.ExpiresAt <= now)
        {
            return Refuse("token_expired", "Verification token has expired");
        }

        // Sent before the account was suspended, or to an account that is not a person's, the link changes nothing.
        var account = await users.FindByIdAsync(link.UserId.ToString());
        if (account is null || account.Suspended || account.AccountKind != AccountKinds.Person)
        {
            return Problems.Refuse(StatusCodes.Status404NotFound, "invalid_token", "Invalid or expired verification token");
        }

        // The link may be followed again (a mail client that opens links ahead of the person is no reason
        // to refuse the person); it only ever does the one thing.
        if (!account.EmailConfirmed)
        {
            // The first proof of an address someone already signs in to the account with: they may not be the
            // owner of the mailbox, so the owner chooses a password, and the reset that sets it proves the
            // address and removes the rest. Nothing changes until then, and the link stays usable.
            if (account.PasswordHash is not null || await db.Passkeys.AnyAsync(p => p.UserId == account.Id))
            {
                var choose = NewLink(account.Id, EmailToken.PasswordReset, now);
                db.EmailTokens.Add(choose.Link);
                await db.SaveChangesAsync();
                return Problems.Refuse(
                    StatusCodes.Status409Conflict,
                    "password_reset_required",
                    "This account was used before its address was confirmed. Choose a new password to confirm the address.",
                    extra: new Dictionary<string, object> { ["reset_token"] = choose.Token });
            }

            // Sessions end before, as one still open could add a way in, and with the change, as one opened
            // meanwhile by a way in that is now gone would outlive it.
            var subject = account.Id.ToString();
            await users.UpdateSecurityStampAsync(account);
            await RemoveEarlierWaysInAsync(db, account.Id);
            account.PasswordHash = null;
            account.EmailConfirmed = true;
            var saved = await users.UpdateSecurityStampAsync(account);
            if (!saved.Succeeded)
            {
                return Problems.Refuse(StatusCodes.Status500InternalServerError, "internal_error", "Failed to update user status");
            }

            await tokens.RevokeBySubjectAsync(subject);
            await authorizations.RevokeBySubjectAsync(subject);

            await audit.RecordAsync(context, AuditActions.UserEmailVerified, "user", account.Id.ToString(), actorId: account.Id, actorEmail: account.Email);
        }

        await db.EmailTokens.Where(t => t.Id == link.Id && t.UsedAt == null).ExecuteUpdateAsync(set => set.SetProperty(t => t.UsedAt, now));
        return Results.Json(new { message = "Email verified successfully" });
    }

    private static async Task<IResult> VerifyResetTokenAsync(HttpContext context, AuthwayDbContext db, UserManager<ApplicationUser> users, TimeProvider time)
    {
        if (context.Request.Query["token"].ToString() is not { Length: > 0 } token)
        {
            return Refuse("invalid_request", "Token is required");
        }

        var (link, _, refusal) = await ResolveResetAsync(context, db, users, token, time.GetUtcNow());
        if (refusal is not null)
        {
            return refusal;
        }

        return Results.Json(new Dictionary<string, object>
        {
            ["valid"] = true,
            ["message"] = "Reset token is valid",
            ["password_min_length"] = InvitationPublicEndpoints.PasswordMinLength,
            // Made by an administrator: it removes the other ways in, which the screen says first.
            ["recovery"] = link!.Purpose == EmailToken.Recovery,
        });
    }

    private static async Task<IResult> ResetPasswordAsync(
        HttpContext context,
        AuthwayDbContext db,
        UserManager<ApplicationUser> users,
        IOpenIddictTokenManager tokens,
        IOpenIddictAuthorizationManager authorizations,
        TimeProvider time,
        People people,
        AuditTrail audit)
    {
        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        if (String(body!.Value, "token") is not { Length: > 0 } token)
        {
            return Refuse("invalid_request", "A token is required.", "token");
        }

        var password = String(body.Value, "new_password") ?? string.Empty;
        var now = time.GetUtcNow();
        var (link, account, refusal) = await ResolveResetAsync(context, db, users, token, now);
        if (refusal is not null)
        {
            return refusal;
        }

        if (password.Length < InvitationPublicEndpoints.PasswordMinLength)
        {
            return Problems.Refuse(
                StatusCodes.Status400BadRequest,
                "password_too_short",
                $"The password must be at least {InvitationPublicEndpoints.PasswordMinLength} characters.",
                field: "new_password",
                extra: new Dictionary<string, object> { ["min_length"] = InvitationPublicEndpoints.PasswordMinLength });
        }

        // All of it or none: a password must not be chosen with the ways in it was to close left open.
        var recovery = link!.Purpose == EmailToken.Recovery;
        var subject = account!.Id.ToString();
        var closes = recovery || (!account.EmailConfirmed && account.AccountKind != AccountKinds.Automation);
        await using (var transaction = await db.Database.BeginTransactionAsync())
        {
            // The link is the administrator's word, good while they are one. Either way the account's row is taken first.
            if (!await people.AdministersNowAsync(link.MadeById, also: account.Id) && recovery)
            {
                return Refuse("token_expired", "Reset token is invalid or has expired");
            }

            // The link is spent first, in one statement that only an unused, unexpired one satisfies, so that two
            // answers to the same link choose one password.
            var claimed = await db.EmailTokens
                .Where(t => t.Id == link.Id && t.UsedAt == null && t.ExpiresAt > now)
                .ExecuteUpdateAsync(set => set.SetProperty(t => t.UsedAt, now));
            if (claimed == 0)
            {
                return Refuse("token_expired", "Reset token is invalid or has expired");
            }

            var changed = await users.ResetPasswordAsync(account, await users.GeneratePasswordResetTokenAsync(account), password);
            if (changed.Errors.FirstOrDefault(e => e.Code != nameof(IdentityErrorDescriber.ConcurrencyFailure)) is { } unfit)
            {
                return Refuse("password_too_short", unfit.Description, "new_password");
            }

            // Every other link asked for before this password was chosen is moot.
            await SpendResetLinksAsync(db, account.Id, now);

            // The link reached the account's address: using it proves the address as a verification mail would. When
            // nobody had proved it before, whoever used the account until now may be someone else: no passkey of
            // theirs stays, and no sign-in ticket. A program's account is not the mailbox's to take: the password
            // signs no one in to it, and its tickets stay.
            // A link an administrator handed over removes the other ways in as well, and proves no address: whoever
            // opened it may not be its owner.
            if (closes)
            {
                await RemoveEarlierWaysInAsync(db, account.Id);
                account.EmailConfirmed = !recovery;
                changed = changed.Succeeded ? await users.UpdateSecurityStampAsync(account) : changed;
            }

            if (!changed.Succeeded)
            {
                // Someone changed the account at the same moment. The link stays good.
                return Problems.Refuse(StatusCodes.Status500InternalServerError, "internal_error", "Failed to update user status");
            }

            // Whoever held the account's sessions may not know the new password: they end (the security stamp changed
            // with the password), and what the account was given is revoked.
            await tokens.RevokeBySubjectAsync(subject);
            await authorizations.RevokeBySubjectAsync(subject);
            await transaction.CommitAsync();
        }

        if (closes)
        {
            // A session that was still good until now may have added a way in meanwhile.
            await RemoveEarlierWaysInAsync(db, account.Id);
        }

        await audit.RecordAsync(context, recovery ? AuditActions.UserRecovered : AuditActions.UserPasswordReset, "user", subject, actorId: account.Id, actorEmail: account.Email);
        return Results.Json(new { message = "Password reset successfully" });
    }

    /// <summary>
    /// The reset link and the account it is for, or the refusal to give: not a link we sent, one that is spent
    /// or expired, or one for an account an administrator has suspended since (it proves the address, so it is
    /// told why, as signing in is).
    /// </summary>
    private static async Task<(EmailToken? Link, ApplicationUser? Account, IResult? Refusal)> ResolveResetAsync(HttpContext context, AuthwayDbContext db, UserManager<ApplicationUser> users, string token, DateTimeOffset now)
    {
        var link = await FindAsync(db, token, EmailToken.PasswordReset) ?? await FindAsync(db, token, EmailToken.Recovery);
        if (link is null)
        {
            return (null, null, Refuse("invalid_token", "Invalid or expired reset token"));
        }

        if (link.UsedAt is not null || link.ExpiresAt <= now)
        {
            return (null, null, Refuse("token_expired", "Reset token is invalid or has expired"));
        }

        var account = await users.FindByIdAsync(link.UserId.ToString());
        if (account is null || account.AccountKind == AccountKinds.Test)
        {
            return (null, null, Refuse("invalid_token", "Invalid or expired reset token"));
        }

        // Whatever became of the administrator who made it, and however; or mail is sent now, by the server's configuration.
        if (link.Purpose == EmailToken.Recovery
            && (!await db.Users.AnyAsync(u => u.Id == link.MadeById && u.Administrator && !u.Suspended)
                || await context.RequestServices.GetRequiredService<IMailSender>().SendsAsync(context.RequestAborted)))
        {
            return (null, null, Refuse("token_expired", "Reset token is invalid or has expired"));
        }

        return account.Suspended
            ? (null, null, Problems.Refuse(StatusCodes.Status403Forbidden, "account_suspended", "This account is suspended"))
            : (link, account, null);
    }

    private static Task<EmailToken?> FindAsync(AuthwayDbContext db, string token, string purpose)
    {
        var hash = InvitationEndpoints.Hash(token);
        return db.EmailTokens.AsNoTracking().FirstOrDefaultAsync(t => t.TokenHash == hash && t.Purpose == purpose);
    }
}
