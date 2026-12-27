using System.Text.RegularExpressions;

namespace Authway.Server;

/// <summary>
/// Who may have an account: the people of the company's email domains, who sign up by themselves, and whomever an
/// administrator invites. The contract's tenant settings of the same names; opening the installation to anyone
/// (<c>open</c>) is not offered here.
/// </summary>
internal sealed partial record SignupPolicy(IReadOnlyList<string> Domains, string? ModeSet, string? ScopeSet, string? ApprovalSet = null, string? ContactSet = null)
{
    public const string AllowedDomains = "allowed_domains";
    public const string SignupMode = "signup_mode";
    public const string InviteScope = "invite_scope";

    public const string SignupApproval = "signup_approval";
    public const string SignupContact = "signup_contact";
    public const int ContactMaxLength = 200;

    /// <summary>No one makes an account without an invitation.</summary>
    public const string Closed = "closed";

    /// <summary>As a mode, the people of the domains sign up by themselves; as a scope, only they may be invited.</summary>
    public const string OfDomains = "domains";

    /// <summary>Anyone may be invited.</summary>
    public const string Any = "any";

    /// <summary>Signing up is enough.</summary>
    public const string Auto = "auto";

    /// <summary>Somebody approves each person who signs up.</summary>
    public const string ByAdmin = "admin";

    /// <summary>What applies: naming the company's domains is enough to let its people in.</summary>
    public string Mode => ModeSet == Closed || Domains.Count == 0 ? Closed : OfDomains;

    public string Scope => ScopeSet == OfDomains ? OfDomains : Any;

    public string Approval => ApprovalSet == ByAdmin ? ByAdmin : Auto;

    /// <summary>Whom someone without an invitation asks for one: nobody where people sign up by themselves.</summary>
    public string? Contact => Mode == Closed && !string.IsNullOrWhiteSpace(ContactSet) ? ContactSet.Trim() : null;

    public bool AllowsSignup(string email) => Mode == OfDomains && InDomains(email);

    public bool AllowsInviting(string email) => Scope == Any || InDomains(email);

    /// <summary>The domain of the address is one of them exactly: a subdomain is a different domain.</summary>
    private bool InDomains(string email) =>
        email.LastIndexOf('@') is var at and >= 0 && Domains.Contains(email[(at + 1)..], StringComparer.OrdinalIgnoreCase);

    public static bool IsDomain(string value) => Domain().IsMatch(value);

    [GeneratedRegex(@"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex Domain();
}
