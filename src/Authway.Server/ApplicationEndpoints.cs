using System.Globalization;
using System.Text.Json;
using static Authway.Server.AdminRequest;

namespace Authway.Server;

/// <summary>
/// The installation's applications, their roles and who has them (<c>/api/v1/applications</c>), for an administrator;
/// and the roles an application declares (<c>/api/v1/application/roles</c>), for a confidential client of it.
/// </summary>
internal static class ApplicationEndpoints
{
    public static void Map(RouteGroupBuilder admin)
    {
        var applications = admin.MapGroup(string.Empty).AddEndpointFilter(async (invocation, next) =>
            TenantRefusal(invocation.HttpContext, null) is { } wrongTenant ? wrongTenant : await next(invocation));
        applications.MapGet("/applications", ListAsync);
        applications.MapPost("/applications", CreateAsync);
        applications.MapGet("/applications/{id}", GetAsync);
        applications.MapPut("/applications/{id}", UpdateAsync);
        applications.MapDelete("/applications/{id}", DeleteAsync);
        applications.MapGet("/applications/{id}/roles", RolesAsync);
        applications.MapPut("/applications/{id}/roles", (string id, HttpContext context, Applications all, AuditTrail audit) =>
            Guid.TryParse(id, out var key) ? DeclareAsync(key, null, context, all, audit) : Task.FromResult(InvalidId()));
        applications.MapGet("/applications/{id}/clients", ClientsAsync);
        applications.MapPut("/applications/{id}/clients/{client}", (string id, string client, HttpContext context, Applications all, AuditTrail audit) => SetClientAsync(id, client, true, context, all, audit));
        applications.MapDelete("/applications/{id}/clients/{client}", (string id, string client, HttpContext context, Applications all, AuditTrail audit) => SetClientAsync(id, client, false, context, all, audit));
        applications.MapGet("/applications/{id}/assignments", AssignmentsAsync);
        MapHolders(applications, "users", "user_id", user => new(user, null));
        MapHolders(applications, "groups", "group_id", group => new(null, group));
    }

    /// <summary>What an application's own confidential client may call, by its id and secret.</summary>
    public static void MapOwn(IEndpointRouteBuilder app)
    {
        app.MapGet("/api/v1/application/roles", (HttpContext context, ClientCallers callers, Applications all) =>
            OwnAsync(context, callers, all, (application, _) => DeclaredAsync(application, all)));
        app.MapPut("/api/v1/application/roles", (HttpContext context, ClientCallers callers, Applications all, AuditTrail audit) =>
            OwnAsync(context, callers, all, (application, client) => DeclareAsync(application, client, context, all, audit)));
    }

    private static void MapHolders(RouteGroupBuilder applications, string holders, string detail, Func<Guid, RoleHolder> holder)
    {
        var route = $"/applications/{{id}}/roles/{{role}}/{holders}/{{to}}";
        applications.MapPut(route, (string id, string role, string to, HttpContext context, Applications all, AuditTrail audit) => SetAsync(id, role, to, true, context, all, audit));
        applications.MapDelete(route, (string id, string role, string to, HttpContext context, Applications all, AuditTrail audit) => SetAsync(id, role, to, false, context, all, audit));
        applications.MapGet($"/{holders}/{{id}}/roles", (string id, Applications all) =>
            Guid.TryParse(id, out var key) ? HeldAsync(holder(key), all) : Task.FromResult(InvalidId()));

        async Task<IResult> SetAsync(string id, string role, string to, bool given, HttpContext context, Applications all, AuditTrail audit)
        {
            if (!Guid.TryParse(id, out var application) || !Guid.TryParse(to, out var key))
            {
                return InvalidId();
            }

            var toWhom = holder(key);
            var (managersMayAdd, unread) = given && toWhom.Group is not null ? await ManagersMayAddAsync(context.Request) : (null, null);
            if (unread is not null)
            {
                return unread;
            }

            var (changed, refused) = await all.SetRoleAsync(application, role, toWhom, given, managersMayAdd);
            if (refused is not null)
            {
                return refused;
            }

            if (changed is not RoleChange.None)
            {
                Dictionary<string, object?> details = new() { ["role"] = role, [detail] = key.ToString() };
                if (managersMayAdd is { } may)
                {
                    details["managers_may_add"] = may;
                }

                await RecordAsync(audit, context,
                    changed is RoleChange.Managers ? AuditActions.RoleManagersMayAdd : given ? AuditActions.RoleAssigned : AuditActions.RoleUnassigned, application, details);
            }

            return Results.NoContent();
        }
    }

    /// <summary>What a body says of people managers; null when there is none, or it says nothing of them.</summary>
    private static async Task<(bool? May, IResult? Refusal)> ManagersMayAddAsync(HttpRequest request)
    {
        var (body, bad) = await ReadOptionalBodyAsync(request);
        if (body is not { } read || !read.TryGetProperty("managers_may_add", out var said))
        {
            return (null, bad);
        }

        return said.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? (said.GetBoolean(), null)
            : (null, Refuse("invalid_request", "managers_may_add is true or false.", "managers_may_add"));
    }

    private static async Task<IResult> ListAsync(HttpContext context, Applications applications)
    {
        var (limit, offset) = GroupEndpoints.Page(context);
        var (page, total) = await applications.ListAsync(context.Request.Query["q"].ToString(), limit, offset);
        return Results.Json(new { applications = page.Select(View), total, limit, offset });
    }

    private static async Task<IResult> CreateAsync(HttpContext context, Applications applications, AuditTrail audit)
    {
        var (name, description, audience, refusal) = await DescribedAsync(context);
        if (refusal is not null)
        {
            return refusal;
        }

        var (application, refused) = await applications.CreateAsync(name ?? string.Empty, description ?? string.Empty, audience ?? []);
        if (refused is not null)
        {
            return refused;
        }

        await RecordAsync(audit, context, AuditActions.ApplicationCreated, application!.Id, Details(application));
        return Results.Json(View(application), statusCode: StatusCodes.Status201Created);
    }

    private static async Task<IResult> GetAsync(string id, Applications applications) =>
        !Guid.TryParse(id, out var key) ? InvalidId()
        : await applications.FindAsync(key) is { } application ? Results.Json(View(application))
        : Applications.NoApplication();

    private static async Task<IResult> UpdateAsync(string id, HttpContext context, Applications applications, AuditTrail audit)
    {
        if (!Guid.TryParse(id, out var key))
        {
            return InvalidId();
        }

        var (name, description, audience, refusal) = await DescribedAsync(context);
        if (refusal is not null)
        {
            return refusal;
        }

        if (name is null && description is null && audience is null)
        {
            return Refuse("invalid_request", "Send name, description, audience or more than one of them.");
        }

        var (application, changed, refused) = await applications.UpdateAsync(key, name, description, audience);
        if (refused is not null)
        {
            return refused;
        }

        if (changed)
        {
            await RecordAsync(audit, context, AuditActions.ApplicationUpdated, key, Details(application!));
        }

        return Results.Json(View(application!));
    }

    private static async Task<IResult> DeleteAsync(string id, HttpContext context, Applications applications, AuditTrail audit)
    {
        if (!Guid.TryParse(id, out var key))
        {
            return InvalidId();
        }

        var (application, refused) = await applications.DeleteAsync(key);
        if (refused is not null)
        {
            return refused;
        }

        await RecordAsync(audit, context, AuditActions.ApplicationDeleted, key, Details(application!));
        return Results.NoContent();
    }

    private static Task<IResult> RolesAsync(string id, Applications applications) =>
        Guid.TryParse(id, out var key) ? DeclaredAsync(key, applications) : Task.FromResult(InvalidId());

    private static async Task<IResult> DeclaredAsync(Guid id, Applications applications)
    {
        var (roles, refused) = await applications.RolesAsync(id);
        return refused ?? Results.Json(new { roles });
    }

    /// <param name="client">The client of the application that declares; none when an administrator does.</param>
    private static async Task<IResult> DeclareAsync(Guid id, string? client, HttpContext context, Applications applications, AuditTrail audit)
    {
        var (body, bad) = await ReadBodyAsync(context.Request, RoleDeclaration.Options);
        if (bad is not null)
        {
            return bad;
        }

        var (roles, refusal) = RoleDeclaration.Read(body!.Value);
        if (refusal is not null)
        {
            return refusal;
        }

        var (changed, refused) = await applications.DeclareAsync(id, roles);
        if (refused is not null)
        {
            return refused;
        }

        if (changed)
        {
            // The whole document: what a role allowed on a given day is a question the log is asked.
            var details = new Dictionary<string, object?> { ["roles"] = roles };
            if (client is not null)
            {
                details["client_id"] = client;
            }

            await RecordAsync(audit, context, AuditActions.ApplicationRolesDeclared, id, details, client is null ? null : "client");
        }

        return Results.Json(new { roles });
    }

    private static async Task<IResult> OwnAsync(HttpContext context, ClientCallers callers, Applications applications, Func<Guid, string, Task<IResult>> answer)
    {
        var (client, refusal) = await callers.AuthenticateAsync(context, "application");
        return refusal
            ?? (await applications.ApplicationOfAsync(client) is { } application ? await answer(application, client) : Applications.OfNoApplication());
    }

    private static async Task<IResult> ClientsAsync(string id, Applications applications)
    {
        if (!Guid.TryParse(id, out var key))
        {
            return InvalidId();
        }

        var (clients, refused) = await applications.ClientsAsync(key);
        return refused ?? Results.Json(new { clients = clients.Select(c => new { id = c.Id, client_id = c.ClientId, name = c.Name }) });
    }

    private static async Task<IResult> SetClientAsync(string id, string client, bool member, HttpContext context, Applications applications, AuditTrail audit)
    {
        if (!Guid.TryParse(id, out var application) || !Guid.TryParse(client, out var key))
        {
            return InvalidId();
        }

        var (changed, refused) = await applications.SetClientAsync(application, key, member);
        if (refused is not null)
        {
            return refused;
        }

        if (changed)
        {
            await RecordAsync(audit, context, member ? AuditActions.ApplicationClientAdded : AuditActions.ApplicationClientRemoved, application, new() { ["client_id"] = key.ToString() });
        }

        return Results.NoContent();
    }

    private static async Task<IResult> AssignmentsAsync(string id, HttpContext context, Applications applications)
    {
        if (!Guid.TryParse(id, out var key))
        {
            return InvalidId();
        }

        var (limit, offset) = GroupEndpoints.Page(context);
        var (page, total, refused) = await applications.AssignmentsAsync(key, context.Request.Query["role"].ToString(), limit, offset);
        return refused ?? Results.Json(new { assignments = page.Select(View), total, limit, offset });
    }

    private static async Task<IResult> HeldAsync(RoleHolder holder, Applications applications)
    {
        var (held, refused) = await applications.HeldAsync(holder);
        return refused ?? Results.Json(new
        {
            applications = held.GroupBy(h => (h.ApplicationId, h.Application)).Select(application => new
            {
                id = application.Key.ApplicationId,
                name = application.Key.Application,
                roles = application.GroupBy(h => (h.Key, h.Name)).Select(role => new
                {
                    key = role.Key.Key,
                    name = role.Key.Name,
                    direct = holder.Group is not null || role.Any(h => h.GroupId is null),
                    groups = role.Where(h => holder.Group is null && h.GroupId is not null).Select(h => new { id = h.GroupId, name = h.GroupName }),
                }),
            }),
        });
    }

    private static async Task<(string? Name, string? Description, string[]? Audience, IResult? Refusal)> DescribedAsync(HttpContext context)
    {
        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return (null, null, null, bad);
        }

        var (name, description, refusal) = GroupEndpoints.Described(body!.Value);
        if (refusal is not null)
        {
            return (null, null, null, refusal);
        }

        if (!body.Value.TryGetProperty("audience", out var said) || said.ValueKind == JsonValueKind.Null)
        {
            return (name, description, null, null);
        }

        return said.ValueKind == JsonValueKind.Array && said.EnumerateArray().All(a => a.ValueKind == JsonValueKind.String)
            ? (name, description, [.. said.EnumerateArray().Select(a => a.GetString()!)], null)
            : (null, null, null, Refuse("invalid_request", "audience is a list of texts.", "audience"));
    }

    private static Task RecordAsync(AuditTrail audit, HttpContext context, string action, Guid id, Dictionary<string, object?> details, string? actorType = null) =>
        audit.RecordAsync(context, action, "application", id.ToString(), details: details, actorType: actorType);

    private static Dictionary<string, object?> Details(ApplicationView application) =>
        new() { ["name"] = application.Name, ["description"] = application.Description, ["audience"] = application.Audience.Order(StringComparer.Ordinal) };

    private static Dictionary<string, object> View(ApplicationView application) => new()
    {
        ["id"] = application.Id.ToString(),
        ["name"] = application.Name,
        ["description"] = application.Description,
        ["audience"] = application.Audience.Order(StringComparer.Ordinal),
        ["client_count"] = application.ClientCount,
        ["role_count"] = application.RoleCount,
        ["created_at"] = At(application.CreatedAt),
        ["updated_at"] = At(application.UpdatedAt),
    };

    private static Dictionary<string, object> View(AssignmentView assignment)
    {
        var view = new Dictionary<string, object> { ["role"] = assignment.Role, ["assigned_at"] = At(assignment.AssignedAt) };
        if (assignment.User is not { } account)
        {
            view["group"] = new { id = assignment.GroupId, name = assignment.GroupName };
            view["managers_may_add"] = assignment.ManagersMayAdd;
            return view;
        }

        var user = new Dictionary<string, object> { ["id"] = account.Id.ToString() };
        if (account.Email is not null)
        {
            user["email"] = account.Email;
        }

        if (account.Name is not null)
        {
            user["name"] = account.Name;
        }

        if (account.Suspended)
        {
            user["suspended"] = true;
        }

        view["user"] = user;
        return view;
    }

    private static string At(DateTimeOffset at) => at.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    private static IResult InvalidId() => Refuse("invalid_request", "The id is not valid.");
}
