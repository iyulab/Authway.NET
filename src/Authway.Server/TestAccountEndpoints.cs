using static Authway.Server.AdminRequest;

namespace Authway.Server;

/// <summary>
/// The test accounts (<c>/api/v1/test-accounts</c>), for an administrator. Mapped only where the installation has them
/// on (<see cref="TestAccountsOption"/>).
/// </summary>
internal static class TestAccountEndpoints
{
    public static void Map(RouteGroupBuilder admin)
    {
        var accounts = admin.MapGroup("/test-accounts").AddEndpointFilter(async (invocation, next) =>
            TenantRefusal(invocation.HttpContext, null) is { } wrongTenant ? wrongTenant : await next(invocation));
        accounts.MapGet(string.Empty, async (TestAccounts all) => Results.Json(new { test_accounts = (await all.ListAsync()).Select(View) }));
        accounts.MapPut("/{key}", PutAsync);
        accounts.MapDelete("/{key}", DeleteAsync);
    }

    private static async Task<IResult> PutAsync(string key, HttpContext context, TestAccounts accounts, AuditTrail audit)
    {
        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        var (account, changes, refusal) = await accounts.PutAsync(key, body!.Value);
        if (refusal is not null)
        {
            return refusal;
        }

        await RecordAsync(audit, context, account!, changes!);
        return Results.Json(View(account!));
    }

    /// <summary>Records what describing an account did as the calls that do each part alone would.</summary>
    private static async Task RecordAsync(AuditTrail audit, HttpContext context, TestAccountView account, TestAccountChanges changes)
    {
        var id = account.User.Id;
        if (changes.Created)
        {
            await audit.RecordAsync(context, AuditActions.UserCreated, "user", id.ToString(), details: new Dictionary<string, object?> { ["account_kind"] = account.User.AccountKind });
        }

        await audit.RecordAsync(context, AuditActions.UserTestAccountDescribed, "user", id.ToString(), details: new Dictionary<string, object?> { ["key"] = account.Key });
        foreach (var group in changes.GroupsMade)
        {
            await GroupEndpoints.RecordAsync(audit, context, AuditActions.GroupCreated, group);
        }

        foreach (var group in changes.Joined)
        {
            await GroupEndpoints.RecordMemberAsync(audit, context, group, id, member: true);
        }

        foreach (var group in changes.Left)
        {
            await GroupEndpoints.RecordMemberAsync(audit, context, group, id, member: false);
        }
    }

    private static async Task<IResult> DeleteAsync(string key, HttpContext context, TestAccounts accounts, People people, AuditTrail audit)
    {
        if (await accounts.UserOfAsync(key) is not { } user)
        {
            return TestAccounts.NotFound();
        }

        if (!(await people.RemoveAsync(user)).Succeeded)
        {
            return Problems.Refuse(StatusCodes.Status500InternalServerError, "internal_server_error", "The test account could not be deleted.");
        }

        await audit.RecordAsync(context, AuditActions.UserDeleted, "user", user.Id.ToString(), severity: AuditTrail.Warning);
        return Results.NoContent();
    }

    private static Dictionary<string, object> View(TestAccountView account)
    {
        var json = new Dictionary<string, object>
        {
            ["key"] = account.Key,
            ["user_id"] = account.User.Id.ToString(),
            ["name"] = account.User.DisplayName ?? string.Empty,
            ["email"] = account.User.Email!,
            ["email_verified"] = account.User.EmailConfirmed,
            ["groups"] = account.Groups,
            ["claims"] = new Dictionary<string, object>(),
        };
        if (account.Note.Length > 0)
        {
            json["note"] = account.Note;
        }

        return json;
    }
}
