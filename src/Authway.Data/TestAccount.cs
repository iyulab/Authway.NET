namespace Authway.Data;

/// <summary>What is kept of a test account besides the account itself (<see cref="AccountKinds.Test"/>).</summary>
public class TestAccount
{
    public Guid UserId { get; set; }

    /// <summary>The short name the login screen, scripts and tests choose it by.</summary>
    public required string Key { get; set; }

    /// <summary>What the login screen says of it.</summary>
    public string Note { get; set; } = string.Empty;
}
