using System.Globalization;
using Authway.Data;
using Authway.Server.Mail;
using Authway.Server.Passkeys;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static Authway.Server.AdminRequest;

namespace Authway.Server;

/// <summary>
/// The people page (<c>/api/v1/people</c>): a people manager or an administrator invites, suspends and removes the
/// other people, with the account screen's token and no other — an application that holds a manager's token cannot
/// manage people with it. An administrator's account is out of a people manager's reach. It gives nothing else of the
/// administration.
/// </summary>
internal static class PeopleEndpoints
{
    private const int MostPerPage = 100;
    private const int DefaultPerPage = 50;

    private const string Active = "active";
    private const string Suspended = "suspended";
    private const string Invited = "invited";
    private const string Waiting = "waiting";

    /// <summary>The key of <see cref="HttpContext.Items"/> that holds the people manager a call is made by.</summary>
    private const string ManagerItem = "authway.people.manager";

    /// <summary>The key of <see cref="HttpContext.Items"/> that says whether the manager signed in recently.</summary>
    private const string RecentItem = "authway.people.recent";

    public static void Map(IEndpointRouteBuilder app)
    {
        var people = app.MapGroup("/api/v1/people").AddEndpointFilter(LetManagersInAsync);
        people.MapGet(string.Empty, ListAsync);
        people.MapGet("/organization", OrganizationAsync);
        people.MapPost("/invitations", InvitationEndpoints.CreateAsync).RequireRateLimiting(SignInLimit.InvitationPolicy);
        people.MapPost("/invitations/{id}/resend", InvitationEndpoints.ResendAsync).RequireRateLimiting(SignInLimit.InvitationPolicy);
        people.MapDelete("/invitations/{id}", InvitationEndpoints.RevokeAsync);
        people.MapPost("/signup-requests/{id}/approve", InvitationEndpoints.ApproveAsync).RequireRateLimiting(SignInLimit.InvitationPolicy);
        people.MapPost("/signup-requests/{id}/refuse", SignupRequestEndpoints.RefuseAsync);
        var groups = people.MapGroup(string.Empty).AddEndpointFilter(LetGroupsBeEditedAsync);
        groups.MapGet("/groups", GroupEndpoints.ListAsync);
        groups.MapPut("/{id}/groups/{group}", (string id, string group, HttpContext context, People all, Groups inAll, AuditTrail audit) => SetGroupAsync(id, group, true, context, all, inAll, audit));
        groups.MapDelete("/{id}/groups/{group}", (string id, string group, HttpContext context, People all, Groups inAll, AuditTrail audit) => SetGroupAsync(id, group, false, context, all, inAll, audit));
        people.MapPut("/{id}", UpdateAsync);
        people.MapDelete("/{id}", DeleteAsync);
        people.MapPost("/{id}/password-reset", SendPasswordResetAsync);
        people.MapPost("/{id}/recovery-link", MakeRecoveryLinkAsync);
        people.MapDelete("/{id}/sessions", EndSessionsAsync);
    }

    /// <summary>The person the call is made by, who looks after the people; none when it is made with the administration key.</summary>
    public static ApplicationUser? ManagerOf(HttpContext context) => context.Items[ManagerItem] as ApplicationUser;

    /// <summary>Whether that person signed in recently, as what reaches far asks for.</summary>
    public static bool SignedInRecently(HttpContext context) => context.Items[RecentItem] is true;

    private static ValueTask<object?> LetManagersInAsync(EndpointFilterInvocationContext invocation, EndpointFilterDelegate next) =>
        LetInAsync(invocation, next, user => user.ManagesPeople ? null
            : Problems.Refuse(StatusCodes.Status403Forbidden, "people_manager_required", "Only a people manager of the organization can do this."));

    /// <summary>Lets an administrator's call through.</summary>
    public static ValueTask<object?> LetAdministratorsInAsync(EndpointFilterInvocationContext invocation, EndpointFilterDelegate next) =>
        LetInAsync(invocation, next, user => user.Administrator ? null : AdministratorRequired());

    internal static IResult AdministratorRequired() =>
        Problems.Refuse(StatusCodes.Status403Forbidden, "administrator_required", "Only an administrator of the organization can do this.");

    private static async ValueTask<object?> LetInAsync(EndpointFilterInvocationContext invocation, EndpointFilterDelegate next, Func<ApplicationUser, IResult?> refuse)
    {
        var context = invocation.HttpContext;
        var (user, principal, refusal) = await UserToken.AuthenticateAccountScreenAsync(
            context,
            context.RequestServices.GetRequiredService<UserManager<ApplicationUser>>(),
            context.RequestServices.GetRequiredService<IOpenIddictApplicationManager>());
        if (user is null)
        {
            return refusal;
        }

        if (refuse(user) is { } notAllowed)
        {
            return notAllowed;
        }

        context.Items[ManagerItem] = user;
        context.Items[RecentItem] = PasskeyEndpoints.SignedInRecently(context, principal!);
        return await next(invocation);
    }

    /// <summary>Lets a call through where the installation lets its people managers change who is in its groups.</summary>
    private static async ValueTask<object?> LetGroupsBeEditedAsync(EndpointFilterInvocationContext invocation, EndpointFilterDelegate next) =>
        await invocation.HttpContext.RequestServices.GetRequiredService<InstallationSettings>().PeopleManagersEditGroupsAsync()
            ? await next(invocation)
            : Problems.Refuse(StatusCodes.Status403Forbidden, "groups_not_editable", "An administrator of the organization keeps its groups.");

    private static async Task<IResult> SetGroupAsync(string id, string group, bool member, HttpContext context, People people, Groups groups, AuditTrail audit)
    {
        // An application may give a group's members a great deal, as naming a manager does; taking someone out is as
        // suspending them.
        if (member && context.Items[RecentItem] is not true)
        {
            return PasskeyEndpoints.StaleSignIn(context, "Sign in again to put someone in a group.");
        }

        if (!Guid.TryParse(id, out var person) || !Guid.TryParse(group, out var key) || await people.FindAsync(person) is not { } user)
        {
            return NotFound();
        }

        return OutOfReach(context, user) ?? await GroupEndpoints.SetMemberAsync(key, person, member, context, groups, audit);
    }

    /// <summary>What the page shows around the list.</summary>
    private static async Task<IResult> OrganizationAsync(HttpContext context, IOpenIddictApplicationManager applications, InstallationSettings settings, IMailSender mail)
    {
        var me = ManagerOf(context)!;
        var sendsMail = await mail.SendsAsync(context.RequestAborted);
        var offered = new List<(string ClientId, string Name)>();
        await foreach (var application in applications.ListAsync())
        {
            // An application a person can be invited to is one that signs people in.
            if (!await applications.IsSystemAsync(application) && await applications.IsOnAsync(application)
                && await applications.HasPermissionAsync(application, OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode)
                && await applications.GetClientIdAsync(application) is { } clientId)
            {
                offered.Add((clientId, await applications.GetDisplayNameAsync(application) ?? clientId));
            }
        }

        return Results.Json(new
        {
            name = await settings.NameAsync(),
            me = me.Id.ToString(),
            administrator = me.Administrator,
            applications = offered.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).Select(a => new { client_id = a.ClientId, name = a.Name }),
            sends_mail = sendsMail,
            makes_recovery_links = me.Administrator && !sendsMail && SignUp.LinkBase(context) is not null,
            edits_groups = await settings.PeopleManagersEditGroupsAsync(),
        });
    }

    /// <summary>The one who asks first, then who waits to be approved, then open invitations, then everyone by name.</summary>
#pragma warning disable CA1304, CA1311 // ToLower here is the database's lower(), not this process's.
    private static async Task<IResult> ListAsync(HttpContext context, AuthwayDbContext db, People people, Groups groups, SignupRequests requests, TimeProvider time)
    {
        var query = context.Request.Query;
        var state = query["state"].ToString();
        if (state is not ("" or Active or Suspended or Invited or Waiting))
        {
            return Refuse("invalid_request", "state must be one of active, invited, suspended, waiting.", "state");
        }

        var limit = Math.Clamp(int.TryParse(query["limit"], CultureInfo.InvariantCulture, out var l) && l > 0 ? l : DefaultPerPage, 1, MostPerPage);
        var offset = Math.Max(int.TryParse(query["offset"], CultureInfo.InvariantCulture, out var o) ? o : 0, 0);
        var text = query["q"].ToString().Trim().ToLowerInvariant();
        var me = ManagerOf(context)!.Id;

        var waiting = new List<SignupRequest>();
        if (state is "" or Waiting)
        {
            // At most as many as there is room for.
            waiting = [.. (await requests.Open().OrderBy(r => r.CreatedAt).ThenBy(r => r.Id).ToListAsync())
                .Where(r => r.NormalizedEmail.Contains(text, StringComparison.Ordinal) || r.Name.Contains(text, StringComparison.OrdinalIgnoreCase))];
        }

        var invitations = new List<Invitation>();
        if (state is "" or Invited)
        {
            // Few are open at a time, and whether one is depends on the time of the question.
            var now = time.GetUtcNow();
            invitations = [.. (await db.Invitations.AsNoTracking().Where(i => i.Status == Invitation.Pending && !i.SelfRequested).ToListAsync())
                .Where(i => i.ExpiresAt > now && i.NormalizedEmail.Contains(text, StringComparison.Ordinal))
                .OrderBy(i => i.NormalizedEmail, StringComparer.Ordinal)];
        }

        var accounts = people.Accounts.AsNoTracking();
        if (state.Length > 0)
        {
            var suspended = state == Suspended;
            accounts = state is Invited or Waiting ? accounts.Where(u => false) : accounts.Where(u => u.Suspended == suspended);
        }

        if (text.Length > 0)
        {
            var pattern = Containing(text);
            accounts = accounts.Where(u => EF.Functions.Like(u.Email!.ToLower(), pattern, "\\") || EF.Functions.Like((u.DisplayName ?? string.Empty).ToLower(), pattern, "\\"));
        }

        var asker = await accounts.FirstOrDefaultAsync(u => u.Id == me);
        var others = accounts.Where(u => u.Id != me);
        var lead = (asker is null ? 0 : 1) + waiting.Count + invitations.Count;
        var total = lead + await others.CountAsync();

        var another = await people.AnotherManagesAsync(me);
        var administrators = await db.Users.Where(u => u.Administrator && !u.Suspended).Select(u => u.Id).Take(2).ToListAsync();
        Guid? lastAdministrator = administrators is [var only] ? only : null;
        var page = (asker is null ? [] : new[] { View(asker, last: !another, lastAdministrator) })
            .Concat(waiting.Select(View)).Concat(invitations.Select(View)).Skip(offset).Take(limit).ToList();
        if (page.Count < limit)
        {
            // Whoever asks looks after the people and is active, so of the others none is the last one to.
            var rest = await others.OrderBy(u => (u.DisplayName ?? u.Email)!.ToLower()).ThenBy(u => u.Id)
                .Skip(Math.Max(offset - lead, 0)).Take(limit - page.Count).ToListAsync();
            page.AddRange(rest.Select(u => View(u, last: false, lastAdministrator)));
        }

        var groupsOf = await groups.OfAsync([.. page.Select(p => Guid.Parse((string)p["id"]!))]);
        foreach (var person in page)
        {
            person["groups"] = groupsOf[Guid.Parse((string)person["id"]!)].Select(g => new { id = g.Id.ToString(), name = g.Name });
        }

        return Results.Json(new { people = page, total, limit, offset });
    }
#pragma warning restore CA1304, CA1311

    /// <summary>
    /// The LIKE pattern of what contains the text, with what LIKE gives a meaning to escaped (<c>[</c> has one on SQL
    /// Server). Null, which matches nothing, for a text with control characters: nothing here has any, PostgreSQL refuses
    /// U+0000, and SQL Server passes over some.
    /// </summary>
    internal static string? Containing(string text) => text.Any(char.IsControl) ? null : $"%{Escaped(text)}%";

    private static string Escaped(string text) =>
        text.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("%", "\\%", StringComparison.Ordinal)
            .Replace("_", "\\_", StringComparison.Ordinal).Replace("[", "\\[", StringComparison.Ordinal);

    private static async Task<IResult> UpdateAsync(string id, HttpContext context, People people, AuditTrail audit)
    {
        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        var active = Bool(body!.Value, "active");
        var manager = Bool(body.Value, "people_manager");
        var administrator = Bool(body.Value, "administrator");
        if (new[] { active, manager, administrator }.Count(v => v is not null) != 1)
        {
            return Refuse("invalid_request", "Send one of active, people_manager and administrator.");
        }

        var me = ManagerOf(context)!;
        if (administrator is not null && !me.Administrator)
        {
            return AdministratorRequired();
        }

        if (administrator is not null && context.Items[RecentItem] is not true)
        {
            return PasskeyEndpoints.StaleSignIn(context, "Sign in again to change who the administrators are.");
        }

        if (manager is not null && context.Items[RecentItem] is not true)
        {
            return PasskeyEndpoints.StaleSignIn(context, "Sign in again to change who manages people.");
        }

        if (!Guid.TryParse(id, out var key))
        {
            return NotFound();
        }

        var change = administrator is { } administers ? await people.SetAdministratorAsync(me, key, administers)
            : manager is { } named ? await people.SetManagerAsync(me, key, named)
            : await people.SetSuspendedAsync(me, key, suspended: !active!.Value);
        if (Refused(change) is { } refusal)
        {
            return refusal;
        }

        await RecordAsync(audit, context, (administrator, manager, active) switch
        {
            (true, _, _) => AuditActions.UserAdministratorNamed,
            (false, _, _) => AuditActions.UserAdministratorRemoved,
            (_, true, _) => AuditActions.UserPeopleManagerNamed,
            (_, false, _) => AuditActions.UserPeopleManagerRemoved,
            (_, _, true) => AuditActions.UserReactivated,
            _ => AuditActions.UserSuspended,
        }, key);
        return Results.Json(new { message = "Changed" });
    }

    private static async Task<IResult> DeleteAsync(string id, HttpContext context, People people, AuditTrail audit)
    {
        if (context.Items[RecentItem] is not true)
        {
            return PasskeyEndpoints.StaleSignIn(context, "Sign in again to delete an account.");
        }

        if (!Guid.TryParse(id, out var key))
        {
            return NotFound();
        }

        if (Refused(await people.DeleteAsync(ManagerOf(context)!, key)) is { } refusal)
        {
            return refusal;
        }

        await RecordAsync(audit, context, AuditActions.UserDeleted, key);
        return Results.Json(new { message = "Deleted" });
    }

    /// <summary>Ends every session of a person, who may sign in again at once.</summary>
    private static async Task<IResult> EndSessionsAsync(string id, HttpContext context, People people, AuditTrail audit)
    {
        if (!Guid.TryParse(id, out var key) || await people.FindAsync(key) is not { } user)
        {
            return NotFound();
        }

        if (OutOfReach(context, user) is { } outOfReach)
        {
            return outOfReach;
        }

        await people.EndSessionsAsync(user);
        await RecordAsync(audit, context, AuditActions.UserSessionsEnded, key);
        return Results.NoContent();
    }

    /// <summary>Mails the person a link to choose a password; the manager never sees it.</summary>
    private static async Task<IResult> SendPasswordResetAsync(string id, HttpContext context, People people, IMailSender mail, IConfiguration configuration, IHostEnvironment environment)
    {
        if (!Guid.TryParse(id, out var key) || await people.FindAsync(key) is not { } user)
        {
            return NotFound();
        }

        if (OutOfReach(context, user) is { } outOfReach)
        {
            return outOfReach;
        }

        if (user.Suspended)
        {
            return SuspendedAccount();
        }

        if (!await mail.SendsAsync(context.RequestAborted) || EmailEndpoints.LinkBase(context, configuration, environment) is not { } baseUrl)
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "mail_unavailable", "This installation sends no mail, so it cannot send a password reset.");
        }

        var locale = Messages.Negotiate(context.Request.Headers.AcceptLanguage.ToString());
        return await EmailEndpoints.MailLinkToAsync(context.RequestServices, user, EmailToken.PasswordReset, baseUrl, locale, context.RequestAborted)
            ? Results.Json(new { message = "A password reset link has been sent" }, statusCode: StatusCodes.Status202Accepted)
            : Problems.Refuse(StatusCodes.Status429TooManyRequests, "too_many_requests", "This person was sent several password reset mails lately. Try again later.");
    }

    /// <summary>
    /// Makes the link an administrator hands to someone who forgot their password where no mail is sent. Nothing about
    /// the account changes until it is opened and a password is chosen with it.
    /// </summary>
    private static async Task<IResult> MakeRecoveryLinkAsync(string id, HttpContext context, People people, IMailSender mail, AuditTrail audit)
    {
        var me = ManagerOf(context)!;
        if (!me.Administrator)
        {
            return AdministratorRequired();
        }

        if (context.Items[RecentItem] is not true)
        {
            return PasskeyEndpoints.StaleSignIn(context, "Sign in again to make a recovery link.");
        }

        if (!Guid.TryParse(id, out var key) || await people.FindAsync(key) is not { } user)
        {
            return NotFound();
        }

        if (user.Id == me.Id)
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "own_account", "Another administrator makes a recovery link for you. You can change your own password on the account screen.");
        }

        if (user.Suspended)
        {
            return SuspendedAccount();
        }

        if (await mail.SendsAsync(context.RequestAborted))
        {
            return MailAvailable();
        }

        if (SignUp.LinkBase(context) is not { } baseUrl)
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "links_unavailable", "This installation has no address for its screens (Authway:Ui:BaseUrl) to make a link with.");
        }

        var (link, expiresAt, refusal) = await EmailEndpoints.MakeRecoveryLinkAsync(context.RequestServices, user, me, baseUrl);
        if (refusal is not null)
        {
            return refusal;
        }

        await RecordAsync(audit, context, AuditActions.UserRecoveryLinkCreated, key);
        context.Response.Headers.CacheControl = "no-store";
        return Results.Json(
            new { url = link, expires_at = expiresAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture) },
            statusCode: StatusCodes.Status201Created);
    }

    internal static IResult MailAvailable() =>
        Problems.Refuse(StatusCodes.Status409Conflict, "mail_available", "This installation sends mail: a password reset goes to the person's own address.");

    private static IResult SuspendedAccount() =>
        Problems.Refuse(StatusCodes.Status409Conflict, "account_suspended", "Lift the suspension first: a suspended account cannot sign in with a new password.");

    /// <summary>A people manager does nothing to an administrator's account: the smaller mark would reach the larger one.</summary>
    private static IResult? OutOfReach(HttpContext context, ApplicationUser person) =>
        person.Administrator && !ManagerOf(context)!.Administrator ? AdministratorsAccount() : null;

    private static IResult AdministratorsAccount() =>
        Problems.Refuse(StatusCodes.Status403Forbidden, "administrators_account", "This is an administrator's account. Only an administrator can change it.");

    private static Task RecordAsync(AuditTrail audit, HttpContext context, string action, Guid person)
    {
        var me = ManagerOf(context)!;
        var severity = action is AuditActions.UserSuspended or AuditActions.UserSessionsEnded or AuditActions.UserDeleted
            or AuditActions.UserAdministratorNamed or AuditActions.UserAdministratorRemoved or AuditActions.UserRecoveryLinkCreated ? AuditTrail.Warning : AuditTrail.Info;
        return audit.RecordAsync(context, action, "user", person.ToString(), severity: severity, actorId: me.Id, actorEmail: me.Email);
    }

    private static IResult NotFound() => Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "Nobody here has that id.");

    private static IResult? Refused(PeopleChange change) => change switch
    {
        PeopleChange.NotFound => NotFound(),
        PeopleChange.NotAllowed => Problems.Refuse(StatusCodes.Status403Forbidden, "people_manager_required", "Only a people manager of the organization can do this."),
        PeopleChange.NotAdministrator => AdministratorRequired(),
        PeopleChange.AdministratorsAccount => AdministratorsAccount(),
        PeopleChange.LastAdministrator => Problems.Refuse(StatusCodes.Status409Conflict, "last_administrator", "This is the only active administrator. Name another first."),
        PeopleChange.LastManager => Problems.Refuse(StatusCodes.Status409Conflict, "last_people_manager", "This is the only active people manager. Name another first."),
        _ => null,
    };

    private static Dictionary<string, object?> View(ApplicationUser user, bool last, Guid? lastAdministrator)
    {
        var row = Row(user.Id, user.Email, user.DisplayName, user.Suspended ? Suspended : Active, user.PeopleManager, last, user.LastSignInAt, null);
        row["administrator"] = user.Administrator;
        row["last_administrator"] = user.Id == lastAdministrator;
        return row;
    }

    private static Dictionary<string, object?> View(SignupRequest request) =>
        Row(request.Id, request.Email, request.Name, Waiting, manager: false, last: false, null, request.ExpiresAt);

    private static Dictionary<string, object?> View(Invitation invitation) =>
        Row(invitation.Id, invitation.Email, null, Invited, manager: false, last: false, null, invitation.ExpiresAt);

    private static Dictionary<string, object?> Row(Guid id, string? email, string? name, string state, bool manager, bool last, DateTimeOffset? lastSignIn, DateTimeOffset? expires) => new()
    {
        ["id"] = id.ToString(),
        ["email"] = email,
        ["name"] = name ?? string.Empty,
        ["state"] = state,
        ["people_manager"] = manager,
        ["last_people_manager"] = last,
        ["administrator"] = false,
        ["last_administrator"] = false,
        ["last_login_at"] = lastSignIn?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
        ["expires_at"] = expires?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
    };
}
