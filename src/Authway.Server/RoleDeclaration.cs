using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Authway.Data;
using static Authway.Server.AdminRequest;

namespace Authway.Server;

/// <summary>A role as an application declares it: a key code and tokens use, what people read, and what it allows.</summary>
internal sealed record DeclaredRole(
    [property: JsonPropertyName("key")] string Key,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("description")] string Description,
    [property: JsonPropertyName("permissions")] IReadOnlyList<RolePermission> Permissions);

/// <summary>An action a role allows on a type of the application's resources, under the conditions it names.</summary>
internal sealed record RolePermission(
    [property: JsonPropertyName("resource")] string Resource,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("when"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] RoleCondition? When);

/// <summary>What has to hold beside having the role, every one that is named: a closed set of what Authway can tell about a person and a sign-in.</summary>
internal sealed record RoleCondition(
    [property: JsonPropertyName("max_age"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? MaxAge,
    [property: JsonPropertyName("mfa"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool Mfa,
    [property: JsonPropertyName("account_kind"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? AccountKind);

/// <summary>
/// Reads what an application declares. What it does not know is refused: passed over, a condition of a newer form
/// would allow more than was written.
/// </summary>
internal static partial class RoleDeclaration
{
    private const int MostRoles = 50;
    private const int MostPermissions = 500;
    private const int MostName = 100;
    private const int MostDescription = 500;

    /// <summary>The longest a <c>max_age</c> may be, in seconds: thirty days.</summary>
    private const int MostAge = 30 * 24 * 60 * 60;

    /// <summary>A member given twice would leave open which of the two is meant.</summary>
    public static readonly JsonDocumentOptions Options = new() { AllowDuplicateProperties = false };

    /// <summary>Whether the text can be a role's key, a resource or an action: they stand in code, in tokens and in addresses.</summary>
    public static bool IsWord(string text) => Word().IsMatch(text);

    public static (IReadOnlyList<DeclaredRole> Roles, IResult? Refusal) Read(JsonElement body)
    {
        if (Unknown(body, string.Empty, "roles") is { } unknown)
        {
            return ([], unknown);
        }

        if (!body.TryGetProperty("roles", out var declared) || declared.ValueKind != JsonValueKind.Array)
        {
            return ([], Refuse("invalid_request", "Send roles as a list; an empty one declares none.", "roles"));
        }

        if (declared.GetArrayLength() > MostRoles)
        {
            return ([], Refuse("invalid_request", $"An application may declare at most {MostRoles} roles.", "roles"));
        }

        var roles = new List<DeclaredRole>();
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var permissions = 0;
        foreach (var (item, at) in declared.EnumerateArray().Select((item, i) => (item, $"roles[{i}]")))
        {
            var (role, refusal) = ReadRole(item, at);
            if (refusal is not null)
            {
                return ([], refusal);
            }

            if (!keys.Add(role!.Key))
            {
                return ([], Refuse("invalid_request", $"The key {role.Key} is declared twice; keys that differ only in case count as one.", $"{at}.key"));
            }

            permissions += role.Permissions.Count;
            if (permissions > MostPermissions)
            {
                return ([], Refuse("invalid_request", $"An application may declare at most {MostPermissions} permissions over all of its roles.", $"{at}.permissions"));
            }

            roles.Add(role);
        }

        return (roles, null);
    }

    /// <summary>Why a name and a description, already trimmed, cannot be those of an application or a role; null when they can.</summary>
    public static IResult? RefusalOf(string name, string description, string at = "")
    {
        if (name.Length == 0 || Groups.Characters(name) > MostName || name.Any(char.IsControl))
        {
            return Refuse("invalid_request", $"A name is 1 to {MostName} characters on one line.", at + "name");
        }

        return Groups.Characters(description) > MostDescription || description.Any(c => char.IsControl(c) && c is not ('\n' or '\r' or '\t'))
            ? Refuse("invalid_request", $"A description is at most {MostDescription} characters.", at + "description")
            : null;
    }

    private static (DeclaredRole? Role, IResult? Refusal) ReadRole(JsonElement role, string at)
    {
        if (role.ValueKind != JsonValueKind.Object)
        {
            return (null, Refuse("invalid_request", "A role is an object.", at));
        }

        if ((Unknown(role, at + ".", "key", "name", "description", "permissions") ?? NotText(role, at + ".", "name", "description")) is { } refusal)
        {
            return (null, refusal);
        }

        if (String(role, "key") is not { } key || !IsWord(key))
        {
            return (null, Refuse("invalid_request", "A role's key is 1 to 64 letters, digits and . _ : -, and starts with a letter or a digit.", $"{at}.key"));
        }

        var name = String(role, "name")?.Trim() is { Length: > 0 } said ? said : key;
        var description = String(role, "description")?.Trim() ?? string.Empty;
        if (RefusalOf(name, description, at + ".") is { } unfit)
        {
            return (null, unfit);
        }

        var permissions = new List<RolePermission>();
        if (Given(role, "permissions", out var allowed))
        {
            if (allowed.ValueKind != JsonValueKind.Array)
            {
                return (null, Refuse("invalid_request", "permissions is a list.", $"{at}.permissions"));
            }

            foreach (var (item, place) in allowed.EnumerateArray().Select((item, i) => (item, $"{at}.permissions[{i}]")))
            {
                var (permission, refused) = ReadPermission(item, place);
                if (refused is not null)
                {
                    return (null, refused);
                }

                permissions.Add(permission!);
            }
        }

        return (new(key, name, description, permissions), null);
    }

    private static (RolePermission? Permission, IResult? Refusal) ReadPermission(JsonElement permission, string at)
    {
        if (permission.ValueKind != JsonValueKind.Object)
        {
            return (null, Refuse("invalid_request", "A permission is an object.", at));
        }

        if (Unknown(permission, at + ".", "resource", "action", "when") is { } unknown)
        {
            return (null, unknown);
        }

        foreach (var member in new[] { "resource", "action" })
        {
            if (String(permission, member) is not { } word || !IsWord(word))
            {
                return (null, Refuse("invalid_request", $"{member} is 1 to 64 letters, digits and . _ : -, and starts with a letter or a digit.", $"{at}.{member}"));
            }
        }

        RoleCondition? when = null;
        if (Given(permission, "when", out var said))
        {
            (when, var refusal) = ReadCondition(said, at + ".when");
            if (refusal is not null)
            {
                return (null, refusal);
            }
        }

        return (new(String(permission, "resource")!, String(permission, "action")!, when), null);
    }

    private static (RoleCondition? Condition, IResult? Refusal) ReadCondition(JsonElement when, string at)
    {
        if (when.ValueKind != JsonValueKind.Object)
        {
            return (null, Refuse("invalid_request", "when is an object that names conditions.", at));
        }

        if (Unknown(when, at + ".", "max_age", "mfa", "account_kind") is { } unknown)
        {
            return (null, unknown);
        }

        int? maxAge = null;
        if (when.TryGetProperty("max_age", out var age))
        {
            if (age.ValueKind != JsonValueKind.Number || !age.TryGetInt32(out var seconds) || seconds is < 1 or > MostAge)
            {
                return (null, Refuse("invalid_request", $"max_age is 1 to {MostAge} seconds.", $"{at}.max_age"));
            }

            maxAge = seconds;
        }

        if (when.TryGetProperty("mfa", out var mfa) && mfa.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            return (null, Refuse("invalid_request", "mfa is true or false.", $"{at}.mfa"));
        }

        var kind = String(when, "account_kind");
        if (when.TryGetProperty("account_kind", out _) && kind is not (AccountKinds.Person or AccountKinds.Automation))
        {
            return (null, Refuse("invalid_request", $"account_kind is {AccountKinds.Person} or {AccountKinds.Automation}.", $"{at}.account_kind"));
        }

        var condition = new RoleCondition(maxAge, Bool(when, "mfa") is true, kind);
        return (condition == new RoleCondition(null, false, null) ? null : condition, null);
    }

    private static bool Given(JsonElement item, string member, out JsonElement value) =>
        item.TryGetProperty(member, out value) && value.ValueKind != JsonValueKind.Null;

    private static IResult? NotText(JsonElement item, string at, params string[] members) =>
        members.FirstOrDefault(m => Given(item, m, out var value) && value.ValueKind != JsonValueKind.String) is { } member
            ? Refuse("invalid_request", $"{member} is text.", at + member)
            : null;

    private static IResult? Unknown(JsonElement item, string at, params string[] known) =>
        item.EnumerateObject().Select(p => p.Name).FirstOrDefault(name => !known.Contains(name, StringComparer.Ordinal)) is { } unknown
            ? Refuse("invalid_request", $"{unknown} is not known here; there is {string.Join(", ", known)}.", at + unknown)
            : null;

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex Word();
}
