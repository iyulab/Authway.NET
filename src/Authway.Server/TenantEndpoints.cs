using System.Text.Json;
using static Authway.Server.AdminRequest;

namespace Authway.Server;

/// <summary>
/// The one tenant (<c>/api/v1/tenants/{id}</c>), for an administrator: reading it and the settings this
/// installation keeps for it. A setting this installation does not keep is refused with the field named,
/// not accepted and ignored; so is renaming the tenant or turning it off, which a one-tenant installation
/// does not do.
/// </summary>
internal static class TenantEndpoints
{
    public static void Map(RouteGroupBuilder admin)
    {
        admin.MapGet("/tenants/{id}", GetAsync);
        admin.MapPut("/tenants/{id}", UpdateAsync);
    }

    private static async Task<IResult> GetAsync(string id, InstallationSettings settings) =>
        NotTheTenant(id) ?? Results.Json(await ToJsonAsync(settings));

    private static async Task<IResult> UpdateAsync(string id, HttpContext context, InstallationSettings settings, AuditTrail audit)
    {
        if (NotTheTenant(id) is { } notFound)
        {
            return notFound;
        }

        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        bool? automation = null;
        foreach (var field in body!.Value.EnumerateObject())
        {
            if (field.Name != "settings")
            {
                return Refuse("invalid_request", $"This installation does not change {field.Name}.", field.Name);
            }

            if (field.Value.ValueKind != JsonValueKind.Object)
            {
                return Refuse("invalid_request", "settings is an object.", "settings");
            }

            // The settings replace the whole object: one that is left out is off.
            automation = false;
            foreach (var setting in field.Value.EnumerateObject())
            {
                if (setting.Name != InstallationSettings.AutomationAccounts)
                {
                    return Refuse("invalid_request", $"This installation does not keep the setting {setting.Name}.", $"settings.{setting.Name}");
                }

                if (setting.Value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                {
                    return Refuse("invalid_request", $"{setting.Name} is true or false.", $"settings.{setting.Name}");
                }

                automation = setting.Value.ValueKind == JsonValueKind.True;
            }
        }

        if (automation is { } on)
        {
            await settings.SetAutomationAccountsAsync(on);
        }

        await audit.RecordAsync(context, AuditActions.TenantUpdated, "tenant", AdminEndpoints.DefaultTenantId.ToString());
        return Results.Json(await ToJsonAsync(settings));
    }

    private static IResult? NotTheTenant(string id) =>
        string.Equals(id, AdminEndpoints.DefaultTenantId.ToString(), StringComparison.OrdinalIgnoreCase)
            ? null
            : Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "There is no such tenant.");

    private static async Task<Dictionary<string, object>> ToJsonAsync(InstallationSettings settings) => new()
    {
        ["id"] = AdminEndpoints.DefaultTenantId.ToString(),
        ["name"] = AdminEndpoints.DefaultTenantName,
        ["slug"] = "default",
        ["active"] = true,
        ["is_system"] = false,
        ["settings"] = new Dictionary<string, object>
        {
            [InstallationSettings.AutomationAccounts] = await settings.AutomationAccountsAsync(),
        },
    };
}
