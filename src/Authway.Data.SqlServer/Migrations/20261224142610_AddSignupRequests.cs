using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Authway.Data.SqlServer.Migrations;

/// <inheritdoc />
public partial class _20261224142610_AddSignupRequests : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<Guid>(
            name: "SignupRequestId",
            table: "invitations",
            type: "uniqueidentifier",
            nullable: true);

        migrationBuilder.CreateTable(
            name: "signup_requests",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                Email = table.Column<string>(type: "nvarchar(320)", maxLength: 320, nullable: false),
                NormalizedEmail = table.Column<string>(type: "nvarchar(320)", maxLength: 320, nullable: false),
                Name = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                ClientId = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: true),
                Locale = table.Column<string>(type: "nvarchar(35)", maxLength: 35, nullable: false),
                Status = table.Column<string>(type: "nvarchar(16)", maxLength: 16, nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                ExpiresAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                AnsweredAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_signup_requests", x => x.Id);
            });

        migrationBuilder.CreateIndex(
            name: "IX_signup_requests_NormalizedEmail",
            table: "signup_requests",
            column: "NormalizedEmail",
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "signup_requests");

        migrationBuilder.DropColumn(
            name: "SignupRequestId",
            table: "invitations");
    }
}
