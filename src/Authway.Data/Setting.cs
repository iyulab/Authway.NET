namespace Authway.Data;

/// <summary>
/// One of the settings an administrator keeps for the installation (the contract's tenant settings), by name.
/// The value is the setting's JSON.
/// </summary>
public class Setting
{
    /// <summary>The setting's name, as the contract names it (<c>automation_accounts</c>).</summary>
    public required string Name { get; set; }

    /// <summary>The setting's value, as JSON.</summary>
    public required string Value { get; set; }
}
