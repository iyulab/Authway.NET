using System.Globalization;
using System.Text.Json;
using Authway.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static Authway.Server.AdminRequest;

namespace Authway.Server;

/// <summary>
/// The people who have an account (<c>/api/v1/users</c>), for an administrator: who they are, what they are
/// called, and removing one. What this installation does not keep — an avatar address, suspending an
/// account — is refused with the code the contract names, not accepted and ignored.
/// </summary>
internal static class UserEndpoints
{
    private const int MostPerPage = 100;
    private const int MostAvatarAddress = 2048;
    private const int DefaultPerPage = 20;
    private const int MostSearchText = 200;

    public static void Map(RouteGroupBuilder admin)
    {
        admin.MapGet("/users", ListAsync);
        admin.MapPost("/users", CreateAsync);
        admin.MapPost("/users/{id}/sign-in-tickets", IssueTicketAsync);
        admin.MapPost("/users/search", SearchAsync);
        admin.MapGet("/users/{id}", GetAsync);
        admin.MapPut("/users/{id}", UpdateAsync);
        admin.MapDelete("/users/{id}", DeleteAsync);
        admin.MapDelete("/users/{id}/sessions", EndSessionsAsync);
    }

    private static async Task<IResult> ListAsync(HttpContext context, UserManager<ApplicationUser> users)
    {
        if (TenantRefusal(context, null) is { } wrongTenant)
        {
            return wrongTenant;
        }

        var query = context.Request.Query;
        var limit = Math.Clamp(int.TryParse(query["limit"], CultureInfo.InvariantCulture, out var l) ? l : DefaultPerPage, 1, MostPerPage);
        var offset = Math.Max(int.TryParse(query["offset"], CultureInfo.InvariantCulture, out var o) ? o : 0, 0);

        var total = await users.Users.CountAsync();
        var page = await users.Users.AsNoTracking().OrderByDescending(u => u.CreatedAt).ThenBy(u => u.Id).Skip(offset).Take(limit).ToListAsync();
        return Results.Json(new Dictionary<string, object> { ["users"] = page.Select(ToJson).ToList(), ["total"] = total, ["limit"] = limit, ["offset"] = offset });
    }

    /// <summary>
    /// Creates an account without an invitation and without mail: an administrator's act, of the weight of an
    /// invitation. The address is the administrator's say-so and is kept unproved; the account has no password and
    /// signs in first by a ticket (<see cref="IssueTicketAsync"/>).
    /// </summary>
    private static async Task<IResult> CreateAsync(HttpContext context, UserManager<ApplicationUser> users, InstallationSettings settings, AuditTrail audit)
    {
        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        if (TenantRefusal(context, body!.Value) is { } wrongTenant)
        {
            return wrongTenant;
        }

        if (String(body.Value, "email")?.Trim() is not { Length: > 0 } email || !email.Contains('@', StringComparison.Ordinal))
        {
            return Refuse("invalid_request", "A valid email address is required.", "email");
        }

        if (String(body.Value, "name")?.Trim() is not { Length: > 0 } name)
        {
            return Refuse("invalid_request", "A name is required.", "name");
        }

        var kind = AccountKinds.Person;
        if (body.Value.TryGetProperty("account_kind", out var named))
        {
            kind = named.ValueKind == System.Text.Json.JsonValueKind.String ? named.GetString()! : string.Empty;
            if (kind is not (AccountKinds.Person or AccountKinds.Automation))
            {
                return Refuse("invalid_request", "account_kind is person or automation.", "account_kind");
            }
        }

        if (kind == AccountKinds.Automation && !await settings.AutomationAccountsAsync())
        {
            return Problems.Refuse(StatusCodes.Status403Forbidden, "automation_accounts_off", "This installation does not allow accounts a program operates.");
        }

        if (!(await settings.SignupAsync()).AllowsInviting(email))
        {
            return Refuse("domain_not_allowed", "This installation does not allow accounts for this address.", "email");
        }

        if (await users.FindByEmailAsync(email) is not null)
        {
            return Problems.Refuse(StatusCodes.Status409Conflict, "user_exists", "An account with this address already exists.");
        }

        var user = new ApplicationUser { UserName = email, Email = email, DisplayName = name, AccountKind = kind };
        var created = await users.CreateAsync(user);
        if (!created.Succeeded)
        {
            return HeldAddressValidator.Refused(created) ? Addresses.HeldRefusal() : Refuse("invalid_request", created.Errors.First().Description, "email");
        }

        await audit.RecordAsync(context, AuditActions.UserCreated, "user", user.Id.ToString());
        return Results.Json(new { user = ToJson(user) }, statusCode: StatusCodes.Status201Created);
    }

    /// <summary>
    /// A single-use ticket that signs the account in to one application, shown once. An account a program
    /// operates may have one whenever the installation allows such accounts; a person's account only until it has
    /// a way in of its own (a password, a passkey or a proved address). A suspended account gets none.
    /// </summary>
    private static async Task<IResult> IssueTicketAsync(
        string id,
        HttpContext context,
        UserManager<ApplicationUser> users,
        IOpenIddictApplicationManager applications,
        InstallationSettings settings,
        SignInTickets tickets,
        AuditTrail audit)
    {
        var (user, notFound) = await FindAsync(users, id);
        if (notFound is not null)
        {
            return notFound;
        }

        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        if (String(body!.Value, "client_id")?.Trim() is not { Length: > 0 } clientId)
        {
            return Refuse("invalid_request", "client_id is required.", "client_id");
        }

        // One of the installation's applications, and one that is on: a ticket for anything else could never sign in.
        if (await applications.FindByClientIdAsync(clientId) is not { } application || !await applications.IsOnAsync(application))
        {
            return Refuse("invalid_request", "There is no such application, or it is turned off.", "client_id");
        }

        // The account screen adds ways in: a ticket is for the installation's applications.
        if (await applications.IsSystemAsync(application))
        {
            return Problems.Refuse(StatusCodes.Status400BadRequest, "invalid_client", "Tickets are not issued for the account screen.", field: "client_id");
        }

        if (user!.Suspended)
        {
            return Problems.Refuse(StatusCodes.Status403Forbidden, "account_suspended", "This account has been suspended.");
        }

        var refused = user.AccountKind switch
        {
            AccountKinds.Test => "A test account is signed in to by being chosen on the login screen.",
            AccountKinds.Automation => await settings.AutomationAccountsAsync() ? null : "This installation does not allow accounts a program operates.",
            _ => await WaysIn.OfItsOwnAsync(users, user) ? "This account has a way in of its own." : null,
        };
        if (refused is not null)
        {
            return Problems.Refuse(StatusCodes.Status403Forbidden, "ticket_not_allowed", refused);
        }

        var (ticket, expiresAt) = await tickets.IssueAsync(user.Id, clientId);
        await audit.RecordAsync(context, AuditActions.UserSignInTicketIssued, "user", user!.Id.ToString());
        context.Response.Headers.CacheControl = "no-store";
        return Results.Json(
            new Dictionary<string, object>
            {
                ["ticket"] = ticket,
                ["expires_at"] = expiresAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
                ["client_id"] = clientId,
            },
            statusCode: StatusCodes.Status201Created);
    }

    private static async Task<IResult> SearchAsync(HttpContext context, UserManager<ApplicationUser> users)
    {
        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        if (TenantRefusal(context, body!.Value) is { } wrongTenant)
        {
            return wrongTenant;
        }

        var email = String(body.Value, "email")?.Trim() ?? string.Empty;
        var text = String(body.Value, "text")?.Trim() ?? string.Empty;
        if ((email.Length > 0) == (text.Length > 0))
        {
            return Refuse("invalid_request", "Give the email address, or some text of the name or the address.", "email");
        }

        if (text.Length > 0)
        {
            return await SearchTextAsync(body.Value, text, users);
        }

        if (!email.Contains('@', StringComparison.Ordinal))
        {
            return Refuse("invalid_request", "A valid email address is required.", "email");
        }

        // Addresses are compared without regard to case; Identity keeps them normalized for exactly that.
        var found = await users.FindByEmailAsync(email);
        return Results.Json(new { users = found is null ? [] : new[] { ToJson(found) }, total = found is null ? 0 : 1 });
    }

#pragma warning disable CA1304, CA1311 // ToLower here is the database's lower(), not this process's.
    private static async Task<IResult> SearchTextAsync(JsonElement body, string text, UserManager<ApplicationUser> users)
    {
        if (text.Length > MostSearchText)
        {
            return Refuse("invalid_request", $"text is at most {MostSearchText} characters.", "text");
        }

        var limit = Math.Clamp(Number(body, "limit") is { } l and > 0 ? l : DefaultPerPage, 1, MostPerPage);
        var offset = Math.Max(Number(body, "offset") ?? 0, 0);
        var pattern = PeopleEndpoints.Containing(text.ToLowerInvariant());
        var matching = users.Users.AsNoTracking()
            .Where(u => EF.Functions.Like(u.Email!.ToLower(), pattern, "\\") || EF.Functions.Like((u.DisplayName ?? string.Empty).ToLower(), pattern, "\\"));
        var total = await matching.CountAsync();
        var page = await matching.OrderBy(u => (u.DisplayName ?? u.Email)!.ToLower()).ThenBy(u => u.Id).Skip(offset).Take(limit).ToListAsync();
        return Results.Json(new { users = page.Select(ToJson).ToList(), total });
    }
#pragma warning restore CA1304, CA1311

    private static int? Number(JsonElement body, string name) =>
        body.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number) ? number : null;

    private static async Task<IResult> GetAsync(string id, UserManager<ApplicationUser> users)
    {
        var (user, refusal) = await FindAsync(users, id);
        return refusal ?? Results.Json(new { user = ToJson(user!) });
    }

    private static async Task<IResult> UpdateAsync(
        string id,
        HttpContext context,
        UserManager<ApplicationUser> users,
        People people,
        AuditTrail audit)
    {
        var (user, notFound) = await FindAsync(users, id);
        if (notFound is not null)
        {
            return notFound;
        }

        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        if (body!.Value.TryGetProperty("name", out var name))
        {
            if (name.ValueKind != System.Text.Json.JsonValueKind.String)
            {
                return Refuse("invalid_request", "A name is a string.", "name");
            }

            // An empty name clears it.
            user!.DisplayName = string.IsNullOrWhiteSpace(name.GetString()) ? null : name.GetString()!.Trim();
        }

        if (body.Value.TryGetProperty("avatar_url", out var avatar))
        {
            if (avatar.ValueKind != System.Text.Json.JsonValueKind.String || avatar.GetString()!.Length > MostAvatarAddress)
            {
                return Refuse("invalid_request", $"A picture address is a string of at most {MostAvatarAddress} characters.", "avatar_url");
            }

            // An empty address clears it.
            user!.AvatarUrl = string.IsNullOrWhiteSpace(avatar.GetString()) ? null : avatar.GetString()!.Trim();
        }

        var wasSuspended = user!.Suspended;
        if (body.Value.TryGetProperty("active", out var active))
        {
            if (active.ValueKind is not (System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False))
            {
                return Refuse("invalid_request", "active is true or false.", "active");
            }

            user.Suspended = active.ValueKind == System.Text.Json.JsonValueKind.False;
        }

        var wasManager = user.PeopleManager;
        if (body.Value.TryGetProperty("people_manager", out var manager))
        {
            if (manager.ValueKind is not (System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False))
            {
                return Refuse("invalid_request", "people_manager is true or false.", "people_manager");
            }

            user.PeopleManager = manager.ValueKind == System.Text.Json.JsonValueKind.True;
            if (user.PeopleManager && user.AccountKind != AccountKinds.Person)
            {
                return Problems.Refuse(StatusCodes.Status409Conflict, "cannot_manage_people", "Only a person's account can manage people.", field: "people_manager");
            }
        }

        // Whoever holds this key names the first administrator, and one more when none can sign in.
        var wasAdministrator = user.Administrator;
        if (body.Value.TryGetProperty("administrator", out var administrator))
        {
            if (administrator.ValueKind is not (System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False))
            {
                return Refuse("invalid_request", "administrator is true or false.", "administrator");
            }

            user.Administrator = administrator.ValueKind == System.Text.Json.JsonValueKind.True;
            if (user.Administrator && user.AccountKind != AccountKinds.Person)
            {
                return Problems.Refuse(StatusCodes.Status409Conflict, "cannot_administer", "Only a person's account can be an administrator.", field: "administrator");
            }
        }

        var updated = await users.UpdateAsync(user);
        if (!updated.Succeeded)
        {
            return Refuse("invalid_request", updated.Errors.First().Description);
        }

        if (user.Suspended && !wasSuspended)
        {
            await audit.RecordAsync(context, AuditActions.UserSuspended, "user", user!.Id.ToString(), severity: AuditTrail.Warning);
        }
        else if (!user.Suspended && wasSuspended)
        {
            await audit.RecordAsync(context, AuditActions.UserReactivated, "user", user!.Id.ToString());
        }

        if (user.Suspended && active.ValueKind == System.Text.Json.JsonValueKind.False)
        {
            // The sessions the person had are over, and what they were given stops working with them. Suspending again does it
            // again: the first call may have failed here, with the account suspended already.
            await people.EndSessionsAsync(user);
        }

        if (user.PeopleManager != wasManager)
        {
            await audit.RecordAsync(context, user.PeopleManager ? AuditActions.UserPeopleManagerNamed : AuditActions.UserPeopleManagerRemoved, "user", user!.Id.ToString());
        }

        // Said again it is done again, as above; and neither a mark that comes back nor a lifted suspension brings a link of before with it.
        if ((administrator.ValueKind != System.Text.Json.JsonValueKind.Undefined || active.ValueKind != System.Text.Json.JsonValueKind.Undefined)
            && !(user.Administrator && wasAdministrator && !user.Suspended && !wasSuspended))
        {
            await people.SpendRecoveryLinksOfAsync(user.Id);
        }

        if (user.Administrator != wasAdministrator)
        {
            await audit.RecordAsync(context, user.Administrator ? AuditActions.UserAdministratorNamed : AuditActions.UserAdministratorRemoved, "user", user.Id.ToString(), severity: AuditTrail.Warning);
        }

        await audit.RecordAsync(context, AuditActions.UserUpdated, "user", user!.Id.ToString());
        return Results.Json(new { message = "User updated.", user = ToJson(user) });
    }

    private static async Task<IResult> DeleteAsync(
        string id,
        HttpContext context,
        UserManager<ApplicationUser> users,
        People people,
        AuditTrail audit)
    {
        var (user, notFound) = await FindAsync(users, id);
        if (notFound is not null)
        {
            return notFound;
        }

        var deleted = await people.RemoveAsync(user!);
        if (!deleted.Succeeded)
        {
            return Problems.Refuse(StatusCodes.Status500InternalServerError, "internal_server_error", "The user could not be deleted.");
        }

        await audit.RecordAsync(context, AuditActions.UserDeleted, "user", user!.Id.ToString(), severity: AuditTrail.Warning);
        return Results.Json(new { message = "User deleted." });
    }

    /// <summary>Ends every session of an account, whose ways in stay as they are: it may sign in again at once.</summary>
    private static async Task<IResult> EndSessionsAsync(string id, HttpContext context, UserManager<ApplicationUser> users, People people, AuditTrail audit)
    {
        if (!Guid.TryParse(id, out _) || await users.FindByIdAsync(id) is not { } user)
        {
            return Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "There is no such user.");
        }

        await people.EndSessionsAsync(user);
        await audit.RecordAsync(context, AuditActions.UserSessionsEnded, "user", user.Id.ToString(), severity: AuditTrail.Warning);
        return Results.NoContent();
    }

    private static async Task<(ApplicationUser? User, IResult? Refusal)> FindAsync(UserManager<ApplicationUser> users, string id)
    {
        if (!Guid.TryParse(id, out _))
        {
            return (null, Refuse("invalid_request", "The user id is not valid."));
        }

        var user = await users.FindByIdAsync(id);
        return user is null
            ? (null, Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "There is no such user."))
            : (user, null);
    }

    private static Dictionary<string, object?> ToJson(ApplicationUser user)
    {
        var json = new Dictionary<string, object?>
        {
            ["id"] = user.Id.ToString(),
            ["tenant_id"] = AdminEndpoints.DefaultTenantId.ToString(),
            ["email"] = user.Email,
            ["email_verified"] = user.EmailConfirmed,
            ["account_kind"] = user.AccountKind,
            ["people_manager"] = user.PeopleManager,
            ["administrator"] = user.Administrator,
            ["active"] = !user.Suspended,
            ["avatar_url"] = user.AvatarUrl ?? string.Empty,
            ["connections"] = Array.Empty<string>(),
            ["totp_enabled"] = false,
            ["last_login_at"] = user.LastSignInAt?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
            ["created_at"] = user.CreatedAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
        };
        if (user.DisplayName is not null)
        {
            json["name"] = user.DisplayName;
        }

        return json;
    }
}
