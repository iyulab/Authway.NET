namespace Authway.Data;

/// <summary>
/// One of the settings an administrator keeps for the installation (the contract's tenant settings), by name.
/// The value is the setting's JSON.
/// </summary>
public class Setting
{
    /// <summary>
    /// Not a setting but the row that changes to groups, test accounts and addresses hold while they last, so that they take
    /// turns. The migrations put it there.
    /// </summary>
    public const string DirectoryLock = "directory_lock";

    /// <summary>The setting's name, as the contract names it (<c>automation_accounts</c>).</summary>
    public required string Name { get; set; }

    /// <summary>The setting's value, as JSON.</summary>
    public required string Value { get; set; }
}
