using System.Text.Json;
using static Authway.Server.AdminRequest;

namespace Authway.Server;

/// <summary>
/// The one tenant (<c>/api/v1/tenants/{id}</c>), for an administrator: reading it, naming it — the name people
/// see where they are invited — and the settings this installation keeps for it. A setting this installation
/// does not keep is refused with the field named, not accepted and ignored; so is turning the tenant off, which
/// a one-tenant installation does not do.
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
        var managersEditGroups = false;
        var emailChange = false;
        IReadOnlyList<string>? domains = null;
        string? mode = null;
        string? scope = null;
        string? approval = null;
        string? contact = null;
        string? name = null;
        foreach (var field in body!.Value.EnumerateObject())
        {
            if (field.Name == "name")
            {
                name = field.Value.ValueKind == JsonValueKind.String ? field.Value.GetString()!.Trim() : null;
                if (name is null || name.Length < NameMinLength || name.Length > NameMaxLength)
                {
                    return Refuse("invalid_request", $"name is text of {NameMinLength} to {NameMaxLength} characters.", "name");
                }

                continue;
            }

            if (field.Name != "settings")
            {
                return Refuse("invalid_request", $"This installation does not change {field.Name}.", field.Name);
            }

            if (field.Value.ValueKind != JsonValueKind.Object)
            {
                return Refuse("invalid_request", "settings is an object.", "settings");
            }

            // The settings replace the whole object: one that is left out is its default.
            automation = false;
            foreach (var setting in field.Value.EnumerateObject())
            {
                var at = $"settings.{setting.Name}";
                if (setting.Name == SignupPolicy.AllowedDomains)
                {
                    if (setting.Value.ValueKind == JsonValueKind.Null)
                    {
                        continue;
                    }

                    if (setting.Value.ValueKind != JsonValueKind.Array
                        || setting.Value.EnumerateArray().Any(d => d.ValueKind != JsonValueKind.String || !SignupPolicy.IsDomain(d.GetString()!)))
                    {
                        return Refuse("invalid_request", $"{setting.Name} is a list of email domains, like example.com.", at);
                    }

                    domains = [.. setting.Value.EnumerateArray().Select(d => d.GetString()!.ToLowerInvariant()).Distinct()];
                    continue;
                }

                if (setting.Name is SignupPolicy.SignupMode or SignupPolicy.InviteScope or SignupPolicy.SignupApproval)
                {
                    string[] offered = setting.Name switch
                    {
                        SignupPolicy.SignupMode => [SignupPolicy.Closed, SignupPolicy.OfDomains],
                        SignupPolicy.InviteScope => [SignupPolicy.OfDomains, SignupPolicy.Any],
                        _ => [SignupPolicy.Auto, SignupPolicy.ByAdmin],
                    };
                    var value = setting.Value.ValueKind == JsonValueKind.String ? setting.Value.GetString() : "?";
                    if (value is { Length: > 0 } && !offered.Contains(value))
                    {
                        return Refuse("invalid_request", $"{setting.Name} is one of: {string.Join(", ", offered)}.", at);
                    }

                    if (value is { Length: > 0 })
                    {
                        (mode, scope, approval) = setting.Name switch
                        {
                            SignupPolicy.SignupMode => (value, scope, approval),
                            SignupPolicy.InviteScope => (mode, value, approval),
                            _ => (mode, scope, value),
                        };
                    }

                    continue;
                }

                if (setting.Name == SignupPolicy.SignupContact)
                {
                    var text = setting.Value.ValueKind == JsonValueKind.String ? setting.Value.GetString()! : null;
                    if (text is null || text.EnumerateRunes().Count() > SignupPolicy.ContactMaxLength || text.Any(char.IsControl))
                    {
                        return Refuse("invalid_request", $"{setting.Name} is one line of text of up to {SignupPolicy.ContactMaxLength} characters.", at);
                    }

                    contact = string.IsNullOrWhiteSpace(text) ? null : text.Trim();
                    continue;
                }

                if (setting.Name == InstallationSettings.EmailChange)
                {
                    if (setting.Value.ValueKind != JsonValueKind.String || setting.Value.GetString() is not ("" or InstallationSettings.On or InstallationSettings.Off))
                    {
                        return Refuse("invalid_request", $"{setting.Name} is one of: {InstallationSettings.Off}, {InstallationSettings.On}.", at);
                    }

                    emailChange = setting.Value.GetString() == InstallationSettings.On;
                    continue;
                }

                if (setting.Name is not (InstallationSettings.AutomationAccounts or InstallationSettings.PeopleManagersEditGroups))
                {
                    return Refuse("invalid_request", $"This installation does not keep the setting {setting.Name}.", $"settings.{setting.Name}");
                }

                if (setting.Value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                {
                    return Refuse("invalid_request", $"{setting.Name} is true or false.", $"settings.{setting.Name}");
                }

                var isOn = setting.Value.ValueKind == JsonValueKind.True;
                (automation, managersEditGroups) = setting.Name == InstallationSettings.AutomationAccounts ? (isOn, managersEditGroups) : (automation, isOn);
            }
        }

        if (automation is not null && domains is not { Count: > 0 } && (domains is not null || (await settings.SignupAsync(configuredOnly: true)).Domains.Count == 0))
        {
            // Naming no domain and speaking of them contradict each other.
            if (mode == SignupPolicy.OfDomains || scope == SignupPolicy.OfDomains)
            {
                return Refuse("invalid_request", "allowed_domains has to name at least one, as signup_mode or invite_scope is domains.", $"settings.{SignupPolicy.AllowedDomains}");
            }
        }

        if (name is not null)
        {
            await settings.SetNameAsync(name);
        }

        if (automation is { } on)
        {
            await settings.SetAutomationAccountsAsync(on);
            await settings.SetPeopleManagersEditGroupsAsync(managersEditGroups);
            await settings.SetEmailChangeAsync(emailChange);
            await settings.SetSignupAsync(domains, mode, scope, approval, contact);
        }

        await audit.RecordAsync(context, AuditActions.TenantUpdated, "tenant", AdminEndpoints.DefaultTenantId.ToString());
        return Results.Json(await ToJsonAsync(settings));
    }

    // The contract's bounds for a tenant's name.
    private const int NameMinLength = 2;
    private const int NameMaxLength = 255;

    private static IResult? NotTheTenant(string id) =>
        string.Equals(id, AdminEndpoints.DefaultTenantId.ToString(), StringComparison.OrdinalIgnoreCase)
            ? null
            : Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "There is no such tenant.");

    private static async Task<Dictionary<string, object>> ToJsonAsync(InstallationSettings settings)
    {
        var signup = await settings.SignupAsync();
        return new()
        {
            ["id"] = AdminEndpoints.DefaultTenantId.ToString(),
            ["name"] = await settings.NameAsync(),
            ["slug"] = "default",
            ["active"] = true,
            ["is_system"] = false,
            ["settings"] = new Dictionary<string, object>
            {
                [InstallationSettings.AutomationAccounts] = await settings.AutomationAccountsAsync(),
                [InstallationSettings.PeopleManagersEditGroups] = await settings.PeopleManagersEditGroupsAsync(),
                [InstallationSettings.EmailChange] = await settings.EmailChangeAsync() ? InstallationSettings.On : InstallationSettings.Off,
                [SignupPolicy.AllowedDomains] = signup.Domains,
                [SignupPolicy.SignupMode] = signup.Mode,
                [SignupPolicy.InviteScope] = signup.Scope,
                [SignupPolicy.SignupApproval] = signup.Approval,
                [SignupPolicy.SignupContact] = signup.ContactSet ?? string.Empty,
            },
        };
    }
}
