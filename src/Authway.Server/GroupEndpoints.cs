using System.Globalization;
using System.Text.Json;
using Authway.Data;
using Microsoft.EntityFrameworkCore;
using static Authway.Server.AdminRequest;

namespace Authway.Server;

/// <summary>The groups of the installation's people (<c>/api/v1/groups</c>), for an administrator.</summary>
internal static class GroupEndpoints
{
    private const int MostPerPage = 100;
    private const int DefaultPerPage = 20;

    public static void Map(RouteGroupBuilder admin)
    {
        var groups = admin.MapGroup(string.Empty).AddEndpointFilter(async (invocation, next) =>
            TenantRefusal(invocation.HttpContext, null) is { } wrongTenant ? wrongTenant : await next(invocation));
        groups.MapGet("/groups", ListAsync);
        groups.MapPost("/groups", CreateAsync);
        groups.MapGet("/groups/{id}", GetAsync);
        groups.MapPut("/groups/{id}", UpdateAsync);
        groups.MapDelete("/groups/{id}", DeleteAsync);
        groups.MapGet("/groups/{id}/members", MembersAsync);
        groups.MapPut("/groups/{id}/members/{user}", (string id, string user, HttpContext context, Groups all, AuditTrail audit) => SetMemberAsync(id, user, true, context, all, audit));
        groups.MapDelete("/groups/{id}/members/{user}", (string id, string user, HttpContext context, Groups all, AuditTrail audit) => SetMemberAsync(id, user, false, context, all, audit));
        groups.MapGet("/users/{id}/groups", OfUserAsync);
    }

    /// <summary>A page of the groups, for an administrator and for a people manager who may change who is in them.</summary>
    internal static async Task<IResult> ListAsync(HttpContext context, Groups groups)
    {
        var (limit, offset) = Page(context);
        var (page, total) = await groups.ListAsync(context.Request.Query["q"].ToString(), limit, offset);
        return Results.Json(new { groups = page.Select(View), total, limit, offset });
    }

    private static async Task<IResult> CreateAsync(HttpContext context, Groups groups, AuditTrail audit)
    {
        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        var (name, description, refusal) = Described(body!.Value);
        if (refusal is not null)
        {
            return refusal;
        }

        var (group, refused) = await groups.CreateAsync(name ?? string.Empty, description ?? string.Empty);
        if (refused is not null)
        {
            return refused;
        }

        await RecordAsync(audit, context, AuditActions.GroupCreated, group!);
        return Results.Json(View(group!), statusCode: StatusCodes.Status201Created);
    }

    private static async Task<IResult> GetAsync(string id, Groups groups) =>
        !Guid.TryParse(id, out var key) ? InvalidId()
        : await groups.FindAsync(key) is { } group ? Results.Json(View(group))
        : Groups.NoGroup();

    private static async Task<IResult> UpdateAsync(string id, HttpContext context, Groups groups, AuditTrail audit)
    {
        if (!Guid.TryParse(id, out var key))
        {
            return InvalidId();
        }

        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        var (name, description, refusal) = Described(body!.Value);
        if (refusal is not null)
        {
            return refusal;
        }

        if (name is null && description is null)
        {
            return Refuse("invalid_request", "Send name, description or both.");
        }

        var (group, changed, refused) = await groups.UpdateAsync(key, name, description);
        if (refused is not null)
        {
            return refused;
        }

        if (changed)
        {
            await RecordAsync(audit, context, AuditActions.GroupUpdated, group!);
        }

        return Results.Json(View(group!));
    }

    private static async Task<IResult> DeleteAsync(string id, HttpContext context, Groups groups, AuditTrail audit)
    {
        if (!Guid.TryParse(id, out var key))
        {
            return InvalidId();
        }

        var (group, refused) = await groups.DeleteAsync(key);
        if (refused is not null)
        {
            return refused;
        }

        await RecordAsync(audit, context, AuditActions.GroupDeleted, group!);
        return Results.NoContent();
    }

    private static async Task<IResult> MembersAsync(string id, HttpContext context, Groups groups)
    {
        if (!Guid.TryParse(id, out var key))
        {
            return InvalidId();
        }

        if (await groups.FindAsync(key) is not { } group)
        {
            return Groups.NoGroup();
        }

        var (limit, offset) = Page(context);
        var members = (await groups.MembersAsync(key, limit, offset)).Select(m =>
        {
            var member = new Dictionary<string, object?> { ["id"] = m.Id.ToString(), ["email"] = m.Email, ["added_at"] = At(m.AddedAt) };
            if (m.Name is not null)
            {
                member["name"] = m.Name;
            }

            if (m.Suspended)
            {
                member["suspended"] = true;
            }

            return member;
        });
        return Results.Json(new { members, total = group.MemberCount, limit, offset });
    }

    private static async Task<IResult> OfUserAsync(string id, AuthwayDbContext db, Groups groups) =>
        !Guid.TryParse(id, out var key) ? InvalidId()
        : await db.Users.AnyAsync(u => u.Id == key) ? Results.Json(new { groups = (await groups.OfAsync(key)).Select(View) })
        : Groups.NoAccount();

    private static async Task<IResult> SetMemberAsync(string id, string user, bool member, HttpContext context, Groups groups, AuditTrail audit) =>
        Guid.TryParse(id, out var group) && Guid.TryParse(user, out var account)
            ? await SetMemberAsync(group, account, member, context, groups, audit)
            : InvalidId();

    /// <summary>Puts an account in a group or takes it out, and records it when that changed anything.</summary>
    internal static async Task<IResult> SetMemberAsync(Guid group, Guid account, bool member, HttpContext context, Groups groups, AuditTrail audit)
    {
        var (changed, refused) = await groups.SetMemberAsync(group, account, member, mayGiveRoles: PeopleEndpoints.ManagerOf(context) is null);
        if (refused is not null)
        {
            return refused;
        }

        if (changed)
        {
            await RecordMemberAsync(audit, context, group, account, member);
        }

        return Results.NoContent();
    }

    internal static Task RecordAsync(AuditTrail audit, HttpContext context, string action, GroupView group) =>
        audit.RecordAsync(context, action, "group", group.Id.ToString(),
            details: new Dictionary<string, object?> { ["name"] = group.Name, ["description"] = group.Description });

    internal static Task RecordMemberAsync(AuditTrail audit, HttpContext context, Guid group, Guid account, bool member)
    {
        var manager = PeopleEndpoints.ManagerOf(context);
        return audit.RecordAsync(context, member ? AuditActions.GroupMemberAdded : AuditActions.GroupMemberRemoved, "group", group.ToString(),
            actorId: manager?.Id, actorEmail: manager?.Email, details: new Dictionary<string, object?> { ["user_id"] = account.ToString() });
    }

    internal static (string? Name, string? Description, IResult? Refusal) Described(JsonElement body)
    {
        foreach (var member in new[] { "name", "description" })
        {
            if (body.TryGetProperty(member, out var value) && value.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
            {
                return (null, null, Refuse("invalid_request", $"{member} is text.", member));
            }
        }

        return (String(body, "name"), String(body, "description"), null);
    }

    internal static (int Limit, int Offset) Page(HttpContext context)
    {
        var query = context.Request.Query;
        return (Math.Clamp(int.TryParse(query["limit"], CultureInfo.InvariantCulture, out var l) && l > 0 ? l : DefaultPerPage, 1, MostPerPage),
            Math.Max(int.TryParse(query["offset"], CultureInfo.InvariantCulture, out var o) ? o : 0, 0));
    }

    private static Dictionary<string, object> View(GroupView group) => new()
    {
        ["id"] = group.Id.ToString(),
        ["name"] = group.Name,
        ["description"] = group.Description,
        ["member_count"] = group.MemberCount,
        ["created_at"] = At(group.CreatedAt),
        ["updated_at"] = At(group.UpdatedAt),
    };

    private static string At(DateTimeOffset at) => at.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    private static IResult InvalidId() => Refuse("invalid_request", "The id is not valid.");
}
