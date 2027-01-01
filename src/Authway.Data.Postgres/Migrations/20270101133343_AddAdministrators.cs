using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Authway.Data.Postgres.Migrations;

/// <inheritdoc />
public partial class _20270101133343_AddAdministrators : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>(
            name: "Administrator",
            table: "users",
            type: "boolean",
            nullable: false,
            defaultValue: false);

        migrationBuilder.AddColumn<string>(
            name: "MadeBy",
            table: "email_tokens",
            type: "character varying(320)",
            maxLength: 320,
            nullable: true);

        migrationBuilder.AddColumn<Guid>(
            name: "MadeById",
            table: "email_tokens",
            type: "uuid",
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "Administrator",
            table: "users");

        migrationBuilder.DropColumn(
            name: "MadeBy",
            table: "email_tokens");

        migrationBuilder.DropColumn(
            name: "MadeById",
            table: "email_tokens");
    }
}
