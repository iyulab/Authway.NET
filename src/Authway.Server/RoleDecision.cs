using Authway.Data;

namespace Authway.Server;

/// <summary>What a decision rests on beside the roles.</summary>
/// <param name="Automation">Whether a program uses the account; whoever else does is a person.</param>
/// <param name="SignedInAt">When the person proved who they are; null when it is not known.</param>
/// <param name="Methods">How they did (<c>amr</c>).</param>
internal sealed record SignInFacts(bool Automation, DateTimeOffset? SignedInAt, IReadOnlyList<string> Methods, DateTimeOffset Now);

/// <summary>Whether roles allow something, and why not. A caller acts on the reason: it has the person sign in again, or with a second factor.</summary>
internal static class RoleDecision
{
    public const string NotPermitted = "not_permitted";
    public const string SignInTooOld = "sign_in_too_old";
    public const string SecondFactorNeeded = "second_factor_needed";
    public const string AccountKind = "account_kind";
    public const string ActingForUser = "acting_for_user";

    /// <summary>How far ahead of this clock a sign-in may lie.</summary>
    private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(1);

    /// <summary>The reasons by how little the person has to do about them.</summary>
    private static readonly string[] Curable = [SignInTooOld, SecondFactorNeeded, AccountKind];

    /// <summary>
    /// Null when one of the roles allows the action on the type of resource; else why none does: the reason that is
    /// easiest to cure.
    /// </summary>
    public static string? Refusal(IEnumerable<DeclaredRole> roles, string resource, string action, SignInFacts facts)
    {
        var unmet = roles.SelectMany(r => r.Permissions).Where(p => p.Resource == resource && p.Action == action).Select(p => Unmet(p.When, facts)).ToList();
        return unmet.Contains(null) ? null : Curable.FirstOrDefault(unmet.Contains) ?? NotPermitted;
    }

    /// <summary>
    /// Which condition does not hold, or null. When several do not, it is the one whose cure comes last: signing in
    /// anew with a second factor cures an old sign-in too.
    /// </summary>
    private static string? Unmet(RoleCondition? when, SignInFacts facts)
    {
        if (when?.AccountKind is { } kind && (kind == AccountKinds.Automation) != facts.Automation)
        {
            return AccountKind;
        }

        if (when is { Mfa: true } && !facts.Methods.Contains("mfa", StringComparer.Ordinal))
        {
            return SecondFactorNeeded;
        }

        if (when?.MaxAge is { } most)
        {
            var age = facts.Now - facts.SignedInAt;
            return age is null || age < -ClockSkew || age > TimeSpan.FromSeconds(most) ? SignInTooOld : null;
        }

        return null;
    }
}
