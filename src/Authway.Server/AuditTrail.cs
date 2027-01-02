using System.Text.Json;
using Authway.Data;
using Authway.Server.Mail;

namespace Authway.Server;

/// <summary>What an audit entry can say happened. Every action listed is one the server records.</summary>
internal static class AuditActions
{
    public const string UserCreated = "user.created";
    public const string UserUpdated = "user.updated";
    public const string UserDeleted = "user.deleted";
    public const string UserLogin = "user.login";
    public const string UserTicketExchanged = "user.sign_in_ticket_exchanged";
    public const string UserLoginFailed = "user.login_failed";
    public const string UserLogout = "user.logout";
    public const string UserPasswordReset = "user.password_reset";
    public const string UserPasswordChanged = "user.password_changed";
    public const string UserEmailVerified = "user.email_verified";
    public const string UserEmailChangeStarted = "user.email_change_started";
    public const string UserEmailChangeWithdrawn = "user.email_change_withdrawn";
    public const string UserEmailChanged = "user.email_changed";
    public const string UserEmailChangeUndone = "user.email_change_undone";
    public const string UserAddressReleased = "user.address_released";
    public const string UserSuspended = "user.suspended";
    public const string UserSessionsEnded = "user.sessions_ended";
    public const string UserSignInTicketIssued = "user.sign_in_ticket_issued";
    public const string UserPasskeyAdded = "user.passkey_added";
    public const string UserPasskeyRemoved = "user.passkey_removed";
    public const string UserPasskeyRevoked = "user.passkey_revoked";
    public const string UserPeopleManagerNamed = "user.people_manager_named";
    public const string UserPeopleManagerRemoved = "user.people_manager_removed";
    public const string UserAdministratorNamed = "user.administrator_named";
    public const string UserAdministratorRemoved = "user.administrator_removed";
    public const string UserRecoveryLinkCreated = "user.recovery_link_created";
    public const string UserRecovered = "user.recovered";
    public const string UserTestAccountDescribed = "user.test_account_described";
    public const string GroupCreated = "group.created";
    public const string GroupUpdated = "group.updated";
    public const string GroupDeleted = "group.deleted";
    public const string GroupMemberAdded = "group.member_added";
    public const string GroupMemberRemoved = "group.member_removed";
    public const string ApplicationCreated = "application.created";
    public const string ApplicationUpdated = "application.updated";
    public const string ApplicationDeleted = "application.deleted";
    public const string ApplicationRolesDeclared = "application.roles_declared";
    public const string ApplicationClientAdded = "application.client_added";
    public const string ApplicationClientRemoved = "application.client_removed";
    public const string RoleAssigned = "role.assigned";
    public const string RoleUnassigned = "role.unassigned";
    public const string RoleManagersMayAdd = "role.managers_may_add_changed";
    public const string InvitationCreated = "invitation.created";
    public const string InvitationResent = "invitation.resent";
    public const string InvitationRevoked = "invitation.revoked";
    public const string SignupRequested = "signup.requested";
    public const string SignupRefused = "signup.refused";
    public const string TenantUpdated = "tenant.updated";
    public const string InstallationNameChanged = "installation.name_changed";
    public const string InstallationMailChanged = "installation.mail_changed";
    public const string InstallationSignupChanged = "installation.signup_changed";
    public const string UserReactivated = "user.reactivated";
    public const string ClientCreated = "client.created";
    public const string ClientUpdated = "client.updated";
    public const string ClientDeleted = "client.deleted";

    public static readonly IReadOnlyList<(string Action, string Description)> All =
    [
        (UserCreated, "User account created"),
        (UserUpdated, "User account updated"),
        (UserDeleted, "User account deleted"),
        (UserLogin, "User signed in"),
        (UserTicketExchanged, "Sign-in ticket exchanged for an access token"),
        (UserLoginFailed, "Sign-in refused"),
        (UserLogout, "User signed out"),
        (UserPasswordReset, "Password reset with an emailed link"),
        (UserPasswordChanged, "Password changed by the user"),
        (UserEmailVerified, "Email address verified"),
        (UserEmailChangeStarted, "Change of an account's address begun by its owner or proposed by an administrator"),
        (UserEmailChangeWithdrawn, "Proposed address withdrawn by an administrator"),
        (UserEmailChanged, "Address of an account changed"),
        (UserEmailChangeUndone, "Change of an account's address undone from its old address"),
        (UserAddressReleased, "Address an account moved away from freed by an administrator"),
        (UserPasskeyAdded, "Passkey registered by its owner"),
        (UserPasskeyRemoved, "Passkey removed by its owner"),
        (UserPasskeyRevoked, "Passkey removed by an administrator"),
        (UserSessionsEnded, "Every session of a user ended by an administrator"),
        (UserSuspended, "User account suspended by an administrator"),
        (UserReactivated, "User account suspension lifted by an administrator"),
        (UserPeopleManagerNamed, "User named a people manager"),
        (UserPeopleManagerRemoved, "User no longer a people manager"),
        (UserAdministratorNamed, "User named an administrator of the installation"),
        (UserAdministratorRemoved, "User no longer an administrator of the installation"),
        (UserRecoveryLinkCreated, "Recovery link made by an administrator"),
        (UserRecovered, "Password chosen with a recovery link, which removed every other way in"),
        (UserTestAccountDescribed, "Test account created or described by an administrator"),
        (GroupCreated, "Group created"),
        (GroupUpdated, "Group renamed or described"),
        (GroupDeleted, "Group deleted"),
        (GroupMemberAdded, "User added to a group"),
        (GroupMemberRemoved, "User removed from a group"),
        (ApplicationCreated, "Application created"),
        (ApplicationUpdated, "Application renamed, described or given other resource servers"),
        (ApplicationDeleted, "Application deleted, with its roles and who had them"),
        (ApplicationRolesDeclared, "Roles of an application declared"),
        (ApplicationClientAdded, "Client added to an application"),
        (ApplicationClientRemoved, "Client removed from an application"),
        (RoleAssigned, "Role given to a user or a group"),
        (RoleUnassigned, "Role taken from a user or a group"),
        (RoleManagersMayAdd, "Whether people managers may add to a group that has a role changed"),
        (InvitationCreated, "Invitation sent"),
        (InvitationResent, "Invitation sent again"),
        (InvitationRevoked, "Invitation revoked"),
        (SignupRequested, "Person who proved their address asked for an account"),
        (SignupRefused, "Sign-up request refused"),
        (InstallationNameChanged, "Name of the organization changed on the settings page"),
        (InstallationMailChanged, "Where the installation's mail goes out changed on the settings page"),
        (InstallationSignupChanged, "How people get in changed on the settings page"),
        (ClientCreated, "OAuth client created"),
        (ClientUpdated, "OAuth client updated"),
        (ClientDeleted, "OAuth client deleted"),
    ];

    /// <summary>What an administrator looking for trouble wants first: refused authentication, and accounts that stopped existing.</summary>
    public static readonly string[] Security = [UserLoginFailed, UserDeleted];

    public static readonly IReadOnlyList<(string Severity, string Description)> Severities =
    [
        (AuditTrail.Info, "Informational events"),
        (AuditTrail.Warning, "Warning events"),
        (AuditTrail.Error, "Error events"),
        (AuditTrail.Critical, "Critical security events"),
    ];

    public static bool IsKnown(string action) => All.Any(a => a.Action == action);

    public static bool IsKnownSeverity(string severity) => Severities.Any(s => s.Severity == severity);
}

/// <summary>
/// Writes the audit log. An entry is written just after the change it records, in a scope of its own, so
/// that it is not lost with a change that failed and does not disturb the one in progress; a failure to
/// write it is logged and never fails what it records.
/// </summary>
internal sealed partial class AuditTrail(IServiceScopeFactory scopes, TimeProvider time, ILogger<AuditTrail> logger, SignInNotices notices)
{
    public const string Info = "info";
    public const string Warning = "warning";
    public const string Error = "error";
    public const string Critical = "critical";

    /// <summary>The key of <see cref="HttpContext.Items"/> in which a caller who passed the administration key is marked.</summary>
    public const string ActorItem = "authway.audit.actor";

    // The widest each bounded column is (AuthwayDbContext). Some of what is recorded is what a caller typed — the
    // address of a sign-in that was refused — and an entry that does not fit would not be written at all.
    private const int MostEmail = 320;
    private const int MostActorType = 50;
    private const int MostResourceType = 100;
    private const int MostResourceId = 255;
    private const int MostIpAddress = 45;
    private const int MostUserAgent = 512;

    /// <summary>Records <paramref name="action"/> on a resource, as the caller of <paramref name="context"/> did it.</summary>
    public async Task RecordAsync(
        HttpContext? context,
        string action,
        string resourceType,
        string? resourceId,
        bool success = true,
        string severity = Info,
        string? error = null,
        Guid? actorId = null,
        string? actorEmail = null,
        IReadOnlyDictionary<string, object?>? details = null,
        string? actorType = null)
    {
        actorType ??= context?.Items[ActorItem] as string ?? (actorId is null ? "system" : "user");
        await WriteAsync(new AuditLog
        {
            Id = Guid.NewGuid(),
            TenantId = AdminEndpoints.DefaultTenantId,
            ActorId = actorId,
            ActorEmail = Truncate(actorEmail, MostEmail),
            ActorType = Truncate(actorType, MostActorType)!,
            Action = action,
            Severity = severity,
            ResourceType = Truncate(resourceType, MostResourceType),
            ResourceId = Truncate(resourceId, MostResourceId),
            IpAddress = Truncate(context?.Connection.RemoteIpAddress?.ToString(), MostIpAddress),
            UserAgent = Truncate(context?.Request.Headers.UserAgent.ToString(), MostUserAgent),
            Details = details is { Count: > 0 } ? JsonSerializer.Serialize(details) : "{}",
            Success = success,
            ErrorMsg = error,
            CreatedAt = time.GetUtcNow(),
        });

        // The owner of an account is told of a change in how it signs in whether or not its entry could be
        // written: a notice that depended on the log would be lost to anyone who can make an entry fail.
        if (success && Guid.TryParse(resourceId, out var accountId))
        {
            notices.Tell(action, accountId, context?.Request.Headers.AcceptLanguage.ToString());
        }
    }

    /// <summary>
    /// Records a refused sign-in. Whoever tried proved no one's identity, so the actor is anonymous;
    /// <paramref name="account"/>, the account the attempt was made against when it led to one, is the resource —
    /// what an administrator asks for to see the sign-ins refused at one account. <paramref name="typed"/> is the
    /// address the attempt came with.
    /// </summary>
    public Task RefusedSignInAsync(HttpContext context, Guid? account, string? typed, string error, IReadOnlyDictionary<string, object?>? details = null) =>
        RecordAsync(context, AuditActions.UserLoginFailed, "user", account?.ToString(), success: false, severity: Warning,
            error: error, actorEmail: typed, details: details, actorType: "anonymous");

    private async Task WriteAsync(AuditLog entry)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AuthwayDbContext>();
            db.AuditLogs.Add(entry);
            await db.SaveChangesAsync();
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            WriteFailed(logger, exception, entry.Action);
        }
    }

    // What a caller chose (the User-Agent above all) is cut to the column that keeps it, and never in the middle of a
    // surrogate pair: a lone half is not text the database takes, and an entry it refuses is not written at all.
    private static string? Truncate(string? value, int most)
    {
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }

        if (value.Length <= most)
        {
            return value;
        }

        return value[..(char.IsHighSurrogate(value[most - 1]) ? most - 1 : most)];
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "The audit entry for {Action} could not be written")]
    private static partial void WriteFailed(ILogger logger, Exception exception, string action);
}

/// <summary>
/// Removes the entries that are past their retention (<c>Authway:Audit:RetentionDays</c>, a year unless the
/// installation says otherwise), once when the server has started and then every day.
/// </summary>
internal sealed partial class AuditRetention(IServiceScopeFactory scopes, IConfiguration configuration, TimeProvider time, ILogger<AuditRetention> logger) : BackgroundService
{
    private static readonly TimeSpan Every = TimeSpan.FromDays(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            // Not while the server is still starting: the schema is brought up to date first.
            await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken);
            using var timer = new PeriodicTimer(Every);
            do
            {
                await PurgeAsync(stoppingToken);
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException)
        {
            // The server is stopping.
        }
    }

    private async Task PurgeAsync(CancellationToken cancellationToken)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<Authway.Data.AuthwayDbContext>();
            var days = AuditEndpoints.RetentionDays(configuration);
            var deleted = await AuditEndpoints.PurgeOlderThanAsync(db, time, days);
            if (deleted > 0)
            {
                Purged(logger, deleted, days);
            }
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            PurgeFailed(logger, exception);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Audit entries purged: {Deleted} older than {Days} days")]
    private static partial void Purged(ILogger logger, int deleted, int days);

    [LoggerMessage(Level = LogLevel.Error, Message = "The audit entries past their retention could not be removed")]
    private static partial void PurgeFailed(ILogger logger, Exception exception);
}
