using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Authway.Data.SqlServer.Migrations;

/// <inheritdoc />
public partial class _20261215030155_AddServerKeys : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "server_keys",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                Use = table.Column<string>(type: "nvarchar(8)", maxLength: 8, nullable: false),
                Generation = table.Column<int>(type: "int", nullable: false),
                KeyId = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                ProtectedKey = table.Column<string>(type: "nvarchar(max)", nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_server_keys", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_server_keys_Use_Generation",
            table: "server_keys",
            columns: new[] { "Use", "Generation" },
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "server_keys");
    }
}
