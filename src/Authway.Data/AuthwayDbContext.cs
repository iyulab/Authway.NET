using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using OpenIddict.EntityFrameworkCore.Models;

namespace Authway.Data;

/// <summary>
/// Everything Authway stores, in the one database the installation points at:
/// the accounts (ASP.NET Core Identity), what the authorization server keeps
/// (OpenIddict's applications, authorizations, scopes and tokens) and the data
/// protection key ring. The model is provider-neutral; each provider keeps its
/// own migrations (Authway.Data.Postgres, Authway.Data.SqlServer), chosen when
/// the context is configured.
/// </summary>
public class AuthwayDbContext(DbContextOptions<AuthwayDbContext> options)
    : IdentityDbContext<ApplicationUser, IdentityRole<Guid>, Guid, IdentityUserClaim<Guid>, IdentityUserRole<Guid>,
        IdentityUserLogin<Guid>, IdentityRoleClaim<Guid>, IdentityUserToken<Guid>, UserPasskey>(options),
      IDataProtectionKeyContext
{
    /// <summary>The passkeys accounts sign in with.</summary>
    public DbSet<UserPasskey> Passkeys => Set<UserPasskey>();

    /// <summary>The keys ASP.NET Core's data protection keeps its secrets under.</summary>
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();

    /// <summary>The invitations to sign up.</summary>
    public DbSet<Invitation> Invitations => Set<Invitation>();

    /// <summary>The people who wait for an account to be approved.</summary>
    public DbSet<SignupRequest> SignupRequests => Set<SignupRequest>();

    /// <summary>The links mailed to prove an address or to choose a new password.</summary>
    public DbSet<EmailToken> EmailTokens => Set<EmailToken>();

    /// <summary>The addresses accounts moved away from lately.</summary>
    public DbSet<HeldAddress> HeldAddresses => Set<HeldAddress>();

    /// <summary>The addresses administrators ask people to move to.</summary>
    public DbSet<ProposedAddress> ProposedAddresses => Set<ProposedAddress>();

    /// <summary>The tickets administrators asked for to sign an account in.</summary>
    public DbSet<SignInTicket> SignInTickets => Set<SignInTicket>();

    /// <summary>The settings an administrator keeps for the installation.</summary>
    public DbSet<Setting> Settings => Set<Setting>();

    /// <summary>The groups of the installation's people.</summary>
    public DbSet<Group> Groups => Set<Group>();

    /// <summary>Who is in which group.</summary>
    public DbSet<GroupMember> GroupMembers => Set<GroupMember>();

    /// <summary>The applications the installation keeps the roles of.</summary>
    public DbSet<Application> Applications => Set<Application>();

    /// <summary>Which application a client is of.</summary>
    public DbSet<ApplicationClient> ApplicationClients => Set<ApplicationClient>();

    /// <summary>Which application a resource server is of.</summary>
    public DbSet<ApplicationAudience> ApplicationAudiences => Set<ApplicationAudience>();

    /// <summary>The roles applications declare.</summary>
    public DbSet<ApplicationRole> ApplicationRoles => Set<ApplicationRole>();

    /// <summary>Who has which role.</summary>
    public DbSet<RoleAssignment> RoleAssignments => Set<RoleAssignment>();

    /// <summary>The accounts for trying applications.</summary>
    public DbSet<TestAccount> TestAccounts => Set<TestAccount>();

    /// <summary>What was done, by whom: the audit log.</summary>
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();

    /// <summary>The keys the authorization server signs and encrypts its tokens with.</summary>
    public DbSet<ServerKey> ServerKeys => Set<ServerKey>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        // Table names follow the rest of Authway: lower case, plural, no prefix of a framework.
        builder.Entity<ApplicationUser>(user =>
        {
            user.ToTable("users");
            user.Property(u => u.AvatarUrl).HasMaxLength(2048);
            user.Property(u => u.AccountKind).HasMaxLength(16).HasDefaultValue(AccountKinds.Person);
        });
        builder.Entity<IdentityRole<Guid>>().ToTable("roles");
        builder.Entity<IdentityUserRole<Guid>>().ToTable("user_roles");
        builder.Entity<IdentityUserClaim<Guid>>().ToTable("user_claims");
        builder.Entity<IdentityUserLogin<Guid>>().ToTable("user_logins");
        builder.Entity<IdentityUserToken<Guid>>().ToTable("user_tokens");
        builder.Entity<IdentityRoleClaim<Guid>>().ToTable("role_claims");
        // Identity maps its passkey table only under its third schema, which the options choose and which
        // would change other tables too; the model here is fixed, so the passkey table is mapped as that
        // schema maps it (the credential id is the key, what the device reported is one JSON value).
        builder.Entity<UserPasskey>(passkey =>
        {
            passkey.ToTable("user_passkeys");
            passkey.HasKey(p => p.CredentialId);
            passkey.Property(p => p.CredentialId).HasMaxLength(1024);
            passkey.HasAlternateKey(p => p.Id);
            passkey.ComplexProperty(p => p.Data).ToJson();
            passkey.HasOne<ApplicationUser>().WithMany().HasForeignKey(p => p.UserId).IsRequired();
            passkey.HasIndex(p => p.UserId);
        });
        builder.Entity<DataProtectionKey>().ToTable("data_protection_keys");

        builder.Entity<Invitation>(invitation =>
        {
            invitation.ToTable("invitations");
            invitation.HasKey(i => i.Id);
            invitation.Property(i => i.Email).HasMaxLength(320);
            invitation.Property(i => i.NormalizedEmail).HasMaxLength(320);
            invitation.Property(i => i.InviterName).HasMaxLength(256);
            invitation.Property(i => i.ClientId).HasMaxLength(256);
            invitation.Property(i => i.TokenHash).HasMaxLength(64);
            invitation.Property(i => i.Status).HasMaxLength(16);
            invitation.HasIndex(i => i.TokenHash).IsUnique();
            invitation.HasIndex(i => new { i.NormalizedEmail, i.Status });
        });

        builder.Entity<SignupRequest>(request =>
        {
            request.ToTable("signup_requests");
            request.HasKey(r => r.Id);
            request.Property(r => r.Email).HasMaxLength(320);
            request.Property(r => r.NormalizedEmail).HasMaxLength(320);
            request.Property(r => r.Name).HasMaxLength(200);
            request.Property(r => r.ClientId).HasMaxLength(256);
            request.Property(r => r.Locale).HasMaxLength(35);
            request.Property(r => r.Status).HasMaxLength(16);
            // An address has one request.
            request.HasIndex(r => r.NormalizedEmail).IsUnique();
        });

        builder.Entity<EmailToken>(token =>
        {
            token.ToTable("email_tokens");
            token.HasKey(t => t.Id);
            token.Property(t => t.Purpose).HasMaxLength(16);
            token.Property(t => t.TokenHash).HasMaxLength(64);
            token.Property(t => t.MadeBy).HasMaxLength(EmailToken.MadeByMaxLength);
            token.HasIndex(t => t.TokenHash).IsUnique();
            // How many links an account was sent lately.
            token.HasIndex(t => new { t.UserId, t.Purpose, t.CreatedAt });
        });

        builder.Entity<HeldAddress>(held =>
        {
            held.ToTable("held_addresses");
            held.HasKey(h => h.Id);
            held.Property(h => h.Email).HasMaxLength(256);
            held.Property(h => h.NormalizedEmail).HasMaxLength(256);
            held.Property(h => h.UndoTokenHash).HasMaxLength(64);
            held.Property(h => h.Locale).HasMaxLength(35);
            held.HasOne<ApplicationUser>().WithMany().HasForeignKey(h => h.UserId).IsRequired();
            // An address is held once.
            held.HasIndex(h => h.NormalizedEmail).IsUnique();
            held.HasIndex(h => h.UndoTokenHash);
        });

        builder.Entity<ProposedAddress>(proposed =>
        {
            proposed.ToTable("proposed_addresses");
            proposed.HasKey(p => p.UserId);
            proposed.Property(p => p.FromEmail).HasMaxLength(256);
            proposed.Property(p => p.Email).HasMaxLength(256);
            proposed.HasOne<ApplicationUser>().WithOne().HasForeignKey<ProposedAddress>(p => p.UserId).IsRequired();
        });

        builder.Entity<SignInTicket>(ticket =>
        {
            ticket.ToTable("sign_in_tickets");
            ticket.HasKey(t => t.Id);
            ticket.Property(t => t.ClientId).HasMaxLength(256);
            ticket.Property(t => t.TokenHash).HasMaxLength(64);
            ticket.HasIndex(t => t.TokenHash).IsUnique();
            ticket.HasIndex(t => t.UserId);
        });

        builder.Entity<Setting>(setting =>
        {
            setting.ToTable("settings");
            setting.HasKey(s => s.Name);
            setting.Property(s => s.Name).HasMaxLength(64);
            setting.HasData(new Setting { Name = Setting.DirectoryLock, Value = "true" });
        });

        // Lengths are twice the contract's: it counts characters, a database may count UTF-16 units.
        builder.Entity<Group>(group =>
        {
            group.ToTable("groups");
            group.HasKey(g => g.Id);
            group.Property(g => g.Name).HasMaxLength(200);
            group.Property(g => g.NormalizedName).HasMaxLength(200);
            group.Property(g => g.Description).HasMaxLength(1000);
            group.HasIndex(g => g.NormalizedName).IsUnique();
        });

        builder.Entity<GroupMember>(member =>
        {
            member.ToTable("group_members");
            member.HasKey(m => new { m.GroupId, m.UserId });
            member.HasOne<Group>().WithMany().HasForeignKey(m => m.GroupId).IsRequired();
            member.HasOne<ApplicationUser>().WithMany().HasForeignKey(m => m.UserId).IsRequired();
            member.HasIndex(m => m.UserId);
        });

        builder.Entity<Application>(application =>
        {
            application.ToTable("applications");
            application.HasKey(a => a.Id);
            application.Property(a => a.Name).HasMaxLength(200);
            application.Property(a => a.NormalizedName).HasMaxLength(200);
            application.Property(a => a.Description).HasMaxLength(1000);
            application.HasIndex(a => a.NormalizedName).IsUnique();
        });

        builder.Entity<ApplicationClient>(client =>
        {
            client.ToTable("application_clients");
            // The key is the client: it is of one application at most.
            client.HasKey(c => c.ClientId);
            client.HasOne<OpenIddictEntityFrameworkCoreApplication<Guid>>().WithOne().HasForeignKey<ApplicationClient>(c => c.ClientId).IsRequired();
            client.HasOne<Application>().WithMany().HasForeignKey(c => c.ApplicationId).IsRequired();
        });

        builder.Entity<ApplicationAudience>(audience =>
        {
            audience.ToTable("application_audiences");
            audience.HasKey(a => a.Audience);
            audience.Property(a => a.Audience).HasMaxLength(500);
            audience.HasOne<Application>().WithMany().HasForeignKey(a => a.ApplicationId).IsRequired();
        });

        builder.Entity<ApplicationRole>(role =>
        {
            role.ToTable("application_roles");
            role.HasKey(r => new { r.ApplicationId, r.Key });
            role.Property(r => r.Key).HasMaxLength(64);
            role.Property(r => r.Name).HasMaxLength(200);
            role.Property(r => r.Description).HasMaxLength(1000);
            role.HasOne<Application>().WithMany().HasForeignKey(r => r.ApplicationId).IsRequired();
        });

        builder.Entity<RoleAssignment>(assignment =>
        {
            assignment.ToTable("role_assignments", table => table.HasCheckConstraint(
                "CK_role_assignments_one_holder",
                "(\"UserId\" IS NOT NULL AND \"GroupId\" IS NULL) OR (\"UserId\" IS NULL AND \"GroupId\" IS NOT NULL)"));
            assignment.HasKey(a => a.Id);
            assignment.Property(a => a.RoleKey).HasMaxLength(64);
            assignment.HasOne<Application>().WithMany().HasForeignKey(a => a.ApplicationId).IsRequired();
            // Not deleted with the role: a role somebody has stays declared. Checked when the statement ends, so that
            // deleting the application takes both.
            assignment.HasOne<ApplicationRole>().WithMany().HasForeignKey(a => new { a.ApplicationId, a.RoleKey }).IsRequired().OnDelete(DeleteBehavior.NoAction);
            assignment.HasOne<ApplicationUser>().WithMany().HasForeignKey(a => a.UserId).OnDelete(DeleteBehavior.Cascade);
            assignment.HasOne<Group>().WithMany().HasForeignKey(a => a.GroupId).OnDelete(DeleteBehavior.Cascade);
            assignment.HasIndex(a => new { a.UserId, a.ApplicationId, a.RoleKey }).IsUnique();
            assignment.HasIndex(a => new { a.GroupId, a.ApplicationId, a.RoleKey }).IsUnique();
        });

        if (Database.ProviderName == "Microsoft.EntityFrameworkCore.SqlServer")
        {
            // Where a database compares text without its case unless told otherwise, these are told: "Editor" is not "editor".
            const string ByCharacter = "Latin1_General_100_BIN2";
            foreach (var text in new PropertyBuilder<string>[]
            {
                builder.Entity<ApplicationAudience>().Property(a => a.Audience),
                builder.Entity<ApplicationRole>().Property(r => r.Key),
                builder.Entity<RoleAssignment>().Property(a => a.RoleKey),
            })
            {
                text.UseCollation(ByCharacter);
                // The provider takes keys that differ in case for one, whatever the collation, and would make an
                // update of leaving one out and adding the other.
                var byCharacter = new ValueComparer<string>(favorStructuralComparisons: false);
                text.Metadata.SetValueComparer(byCharacter);
                text.Metadata.SetProviderValueComparer(byCharacter);
            }

            // A clustered key is at most 900 bytes there, and an audience may take a thousand.
            builder.Entity<ApplicationAudience>().HasKey(a => a.Audience).HasAnnotation("SqlServer:Clustered", false);
        }

        builder.Entity<TestAccount>(account =>
        {
            account.ToTable("test_accounts");
            account.HasKey(a => a.UserId);
            account.Property(a => a.Key).HasMaxLength(40);
            account.Property(a => a.Note).HasMaxLength(400);
            account.HasOne<ApplicationUser>().WithOne().HasForeignKey<TestAccount>(a => a.UserId).IsRequired();
            account.HasIndex(a => a.Key).IsUnique();
        });

        builder.Entity<AuditLog>(entry =>
        {
            entry.ToTable("audit_logs");
            entry.HasKey(e => e.Id);
            entry.Property(e => e.ActorEmail).HasMaxLength(320);
            entry.Property(e => e.ActorType).HasMaxLength(50);
            entry.Property(e => e.Action).HasMaxLength(100);
            entry.Property(e => e.Severity).HasMaxLength(20);
            entry.Property(e => e.ResourceType).HasMaxLength(100);
            entry.Property(e => e.ResourceId).HasMaxLength(255);
            entry.Property(e => e.IpAddress).HasMaxLength(45);
            entry.Property(e => e.UserAgent).HasMaxLength(512);
            // Newest first, by when, by what, by whom, by what it was about.
            entry.HasIndex(e => e.CreatedAt);
            entry.HasIndex(e => e.Action);
            entry.HasIndex(e => e.ActorId);
            entry.HasIndex(e => e.ResourceId);
        });

        builder.Entity<ServerKey>(key =>
        {
            key.ToTable("server_keys");
            key.HasKey(k => k.Id);
            key.Property(k => k.Use).HasMaxLength(8);
            key.Property(k => k.KeyId).HasMaxLength(64);
            key.HasIndex(k => new { k.Use, k.Generation }).IsUnique();
        });
    }
}
