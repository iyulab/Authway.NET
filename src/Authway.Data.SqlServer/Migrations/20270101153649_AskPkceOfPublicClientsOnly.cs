using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Authway.Data.SqlServer.Migrations;

/// <inheritdoc />
public partial class _20270101153649_AskPkceOfPublicClientsOnly : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        // An application registered with a secret was written down as one that must use PKCE; only a public one must.
        migrationBuilder.Sql(
            """
            UPDATE [OpenIddictApplications] SET [Requirements] = NULL WHERE [ClientType] = N'confidential' AND [Requirements] = N'["ft:pkce"]'
            """);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        // Earlier versions ask PKCE of every application whatever is written down.
    }
}
