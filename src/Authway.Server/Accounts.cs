using Authway.Data;

namespace Authway.Server;

/// <summary>
/// Whether an account may be used at all. Whatever issues a token, answers about an account or says what it may do goes
/// by this one rule, so that nobody is allowed what they could not get a token for.
/// </summary>
internal sealed class AccountStanding(TestAccountsOption testAccounts, InstallationSettings settings)
{
    /// <summary>
    /// Why nothing is issued for the account and what it was given stops being good, or null: it is suspended, or
    /// the installation does not have, or no longer has, accounts of its kind. A lock-out after wrong passwords is no
    /// reason: it holds up whoever guesses the password, and would let anybody stop somebody else's account.
    /// </summary>
    public async Task<string?> StoppedAsync(ApplicationUser user) =>
        user.Suspended ? "suspended"
        : !testAccounts.Admits(user) ? "test accounts are off"
        : user.AccountKind == AccountKinds.Automation && !await settings.AutomationAccountsAsync() ? "accounts a program operates are not allowed"
        : null;
}
