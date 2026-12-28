using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Authway.Data.SqlServer.Migrations;

/// <inheritdoc />
public partial class _20261228125812_AddApplicationRoles : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "applications",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                Name = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                NormalizedName = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                Description = table.Column<string>(type: "nvarchar(1000)", maxLength: 1000, nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                UpdatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_applications", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "application_audiences",
            columns: table => new
            {
                Audience = table.Column<string>(type: "nvarchar(500)", maxLength: 500, nullable: false, collation: "Latin1_General_100_BIN2"),
                ApplicationId = table.Column<Guid>(type: "uniqueidentifier", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_application_audiences", x => x.Audience)
                    .Annotation("SqlServer:Clustered", false);
                table.ForeignKey(
                    name: "FK_application_audiences_applications_ApplicationId",
                    column: x => x.ApplicationId,
                    principalTable: "applications",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "application_clients",
            columns: table => new
            {
                ClientId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                ApplicationId = table.Column<Guid>(type: "uniqueidentifier", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_application_clients", x => x.ClientId);
                table.ForeignKey(
                    name: "FK_application_clients_OpenIddictApplications_ClientId",
                    column: x => x.ClientId,
                    principalTable: "OpenIddictApplications",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_application_clients_applications_ApplicationId",
                    column: x => x.ApplicationId,
                    principalTable: "applications",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "application_roles",
            columns: table => new
            {
                ApplicationId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                Key = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false, collation: "Latin1_General_100_BIN2"),
                Name = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                Description = table.Column<string>(type: "nvarchar(1000)", maxLength: 1000, nullable: false),
                Permissions = table.Column<string>(type: "nvarchar(max)", nullable: false),
                Position = table.Column<int>(type: "int", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_application_roles", x => new { x.ApplicationId, x.Key });
                table.ForeignKey(
                    name: "FK_application_roles_applications_ApplicationId",
                    column: x => x.ApplicationId,
                    principalTable: "applications",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "role_assignments",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                ApplicationId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                RoleKey = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false, collation: "Latin1_General_100_BIN2"),
                UserId = table.Column<Guid>(type: "uniqueidentifier", nullable: true),
                GroupId = table.Column<Guid>(type: "uniqueidentifier", nullable: true),
                AssignedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_role_assignments", x => x.Id);
                table.CheckConstraint("CK_role_assignments_one_holder", "(\"UserId\" IS NOT NULL AND \"GroupId\" IS NULL) OR (\"UserId\" IS NULL AND \"GroupId\" IS NOT NULL)");
                table.ForeignKey(
                    name: "FK_role_assignments_application_roles_ApplicationId_RoleKey",
                    columns: x => new { x.ApplicationId, x.RoleKey },
                    principalTable: "application_roles",
                    principalColumns: new[] { "ApplicationId", "Key" });
                table.ForeignKey(
                    name: "FK_role_assignments_applications_ApplicationId",
                    column: x => x.ApplicationId,
                    principalTable: "applications",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_role_assignments_groups_GroupId",
                    column: x => x.GroupId,
                    principalTable: "groups",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_role_assignments_users_UserId",
                    column: x => x.UserId,
                    principalTable: "users",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "IX_application_audiences_ApplicationId",
            table: "application_audiences",
            column: "ApplicationId");

        migrationBuilder.CreateIndex(
            name: "IX_application_clients_ApplicationId",
            table: "application_clients",
            column: "ApplicationId");

        migrationBuilder.CreateIndex(
            name: "IX_applications_NormalizedName",
            table: "applications",
            column: "NormalizedName",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_role_assignments_ApplicationId_RoleKey",
            table: "role_assignments",
            columns: new[] { "ApplicationId", "RoleKey" });

        migrationBuilder.CreateIndex(
            name: "IX_role_assignments_GroupId_ApplicationId_RoleKey",
            table: "role_assignments",
            columns: new[] { "GroupId", "ApplicationId", "RoleKey" },
            unique: true,
            filter: "[GroupId] IS NOT NULL");

        migrationBuilder.CreateIndex(
            name: "IX_role_assignments_UserId_ApplicationId_RoleKey",
            table: "role_assignments",
            columns: new[] { "UserId", "ApplicationId", "RoleKey" },
            unique: true,
            filter: "[UserId] IS NOT NULL");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "application_audiences");

        migrationBuilder.DropTable(
            name: "application_clients");

        migrationBuilder.DropTable(
            name: "role_assignments");

        migrationBuilder.DropTable(
            name: "application_roles");

        migrationBuilder.DropTable(
            name: "applications");
    }
}
