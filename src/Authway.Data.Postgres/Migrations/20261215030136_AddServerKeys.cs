using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Authway.Data.Postgres.Migrations;

/// <inheritdoc />
public partial class _20261215030136_AddServerKeys : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "server_keys",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uuid", nullable: false),
                Use = table.Column<string>(type: "character varying(8)", maxLength: 8, nullable: false),
                Generation = table.Column<int>(type: "integer", nullable: false),
                KeyId = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                ProtectedKey = table.Column<string>(type: "text", nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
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
