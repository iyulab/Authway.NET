using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Authway.Data.Postgres.Migrations;

/// <inheritdoc />
public partial class _20261227184752_AddChangesOfAddress : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "held_addresses",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uuid", nullable: false),
                UserId = table.Column<Guid>(type: "uuid", nullable: false),
                Email = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                NormalizedEmail = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                UndoTokenHash = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                UndoToken = table.Column<string>(type: "text", nullable: true),
                Locale = table.Column<string>(type: "character varying(35)", maxLength: 35, nullable: false),
                TellAfter = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                ChangedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                HeldUntil = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_held_addresses", x => x.Id);
                table.ForeignKey(
                    name: "FK_held_addresses_users_UserId",
                    column: x => x.UserId,
                    principalTable: "users",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "proposed_addresses",
            columns: table => new
            {
                UserId = table.Column<Guid>(type: "uuid", nullable: false),
                FromEmail = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                Email = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_proposed_addresses", x => x.UserId);
                table.ForeignKey(
                    name: "FK_proposed_addresses_users_UserId",
                    column: x => x.UserId,
                    principalTable: "users",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "IX_held_addresses_NormalizedEmail",
            table: "held_addresses",
            column: "NormalizedEmail",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_held_addresses_UndoTokenHash",
            table: "held_addresses",
            column: "UndoTokenHash");

        migrationBuilder.CreateIndex(
            name: "IX_held_addresses_UserId",
            table: "held_addresses",
            column: "UserId");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "held_addresses");

        migrationBuilder.DropTable(
            name: "proposed_addresses");
    }
}
