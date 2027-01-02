namespace Authway.Server;

/// <summary>
/// What this installation offers (the contract's <c>capabilities</c>), so that the screens show only
/// what works here. This server is one tenant, signs people in by password or passkey and has none of
/// the other extras the contract lists, and says so: the document is the same one every implementation
/// answers, with its own values.
/// </summary>
internal static class CapabilitiesEndpoint
{
    /// <summary>Who may sign up without an invitation: no one, or the people of the company's email domains.</summary>
    private static readonly string[] SignupModes = [SignupPolicy.Closed, SignupPolicy.OfDomains];

    /// <summary>Whether signing up is enough, or an administrator approves each person.</summary>
    private static readonly string[] SignupApprovals = [SignupPolicy.Auto, SignupPolicy.ByAdmin];

    public static void Map(IEndpointRouteBuilder app) => app.MapGet("/api/v1/capabilities", async (HttpContext context, Passkeys.RelyingParty relyingParty, TestAccountsOption testAccounts) => Results.Json(
        new Dictionary<string, object>
        {
            ["multi_tenant"] = false,
            ["providers"] = Array.Empty<string>(),
            ["magic_link"] = false,
            ["mfa"] = Array.Empty<string>(),
            ["signup_modes"] = SignupModes,
            ["signup_approvals"] = SignupApprovals,
            ["signup_link"] = true,
            ["account_deletion"] = false,
            ["custom_claims"] = false,
            ["backchannel_logout"] = false,
            ["token_introspection"] = false,
            ["device_authorization"] = false,
            ["terms_acceptance"] = false,
            ["token_exchange"] = false,
            ["ticket_exchange"] = true,
            ["agent_access"] = false,
            ["approval_requests"] = false,
            // Where the screens' host can be a relying party (a domain name, not an IP address).
            ["passkeys"] = relyingParty.Of(context) is not null,
            ["breached_password_check"] = false,
            ["webhooks"] = false,
            ["client_provider_apps"] = false,
            ["ciba"] = false,
            ["administrator_created_accounts"] = true,
            ["email_change"] = await EmailChangeEndpoints.OfferedAsync(context),
            ["signed_in_devices"] = true,
            ["groups"] = true,
            ["application_roles"] = true,
            ["access_evaluation"] = true,
            ["installation_settings"] = true,
            ["test_accounts"] = testAccounts.Enabled,
        }));
}
