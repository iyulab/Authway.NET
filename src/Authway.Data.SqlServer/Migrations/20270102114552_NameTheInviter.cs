using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Authway.Data.SqlServer.Migrations;

/// <inheritdoc />
public partial class _20270102114552_NameTheInviter : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<Guid>(
            name: "InviterId",
            table: "invitations",
            type: "uniqueidentifier",
            nullable: true);

        // What an invitation no person sent was named by, as Authway names it.
        migrationBuilder.Sql("UPDATE invitations SET \"InviterName\" = 'system' WHERE \"InviterName\" = 'Authway'");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "InviterId",
            table: "invitations");
    }
}
