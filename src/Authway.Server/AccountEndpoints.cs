using System.Globalization;
using Authway.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static Authway.Server.AdminRequest;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Authway.Server;

/// <summary>
/// What a signed-in person does with their own account, called with their own access token: read the profile
/// and choose another password. A password changed because it leaked must not leave the leak signed in, so
/// the sessions opened with the old one end.
/// </summary>
internal static class AccountEndpoints
{
    /// <summary>How long a person is shown that a recovery link was made for their account.</summary>
    private static readonly TimeSpan RecoveryShown = TimeSpan.FromDays(30);

    public static void Map(IEndpointRouteBuilder app)
    {
        app.MapGet("/api/v1/profile/me", ProfileAsync);
        app.MapPost("/api/v1/users/password", ChangePasswordAsync).RequireRateLimiting(SignInLimit.Policy);
        app.MapGet("/api/v1/account-entry", AccountEntryAsync);
        app.MapGet("/api/v1/users/mfa/status", SecondFactorStatusAsync);

        // What a person may ask of their own account and this server does not have. Without these the path would name a
        // user to the administration's GET /users/{id}, which answers that the caller's token is no good.
        foreach (var absent in new[] { "connections", "delegations" })
        {
            app.MapGet($"/api/v1/users/{absent}", () => Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "This installation does not offer this."));
        }
    }

    /// <summary>
    /// How the account screen signs a person in when an application links to it: the account screen's client
    /// (registered the first time it is asked for) and the application that linked, by name.
    /// </summary>
    private static async Task<IResult> AccountEntryAsync(HttpContext context, IConfiguration configuration, IHostEnvironment environment, IOpenIddictApplicationManager applications)
    {
        if (context.Request.Query["client_id"].ToString().Trim() is not { Length: > 0 } clientId)
        {
            return Problems.Refuse(StatusCodes.Status400BadRequest, "invalid_request", "client_id is required.", field: "client_id");
        }

        if (await applications.FindByClientIdAsync(clientId) is not { } linking || !await applications.IsOnAsync(linking)
            || await applications.IsSystemAsync(linking))
        {
            return Problems.Refuse(StatusCodes.Status404NotFound, "unknown_client", "There is no such application.");
        }

        // The account screen's client takes its redirect address from the configured screens' address, never from the
        // request: anyone may call here, with a Host header of their choosing, and a redirect address taken from it
        // would send the account screen's codes to them. Outside development the address has to be configured; in
        // development the server's own address registers the client once and never changes it.
        object account;
        string ui;
        if (configuration["Authway:Ui:BaseUrl"] is { Length: > 0 } configured)
        {
            ui = configured.TrimEnd('/');
            account = await ClientEndpoints.EnsureAccountClientAsync(applications, ui, update: true);
        }
        else if (environment.IsDevelopment())
        {
            account = await ClientEndpoints.EnsureAccountClientAsync(applications, BootstrapConfig.Origin(context), update: false);
            ui = (await applications.GetRedirectUrisAsync(account)).Single().Replace("/account/callback", string.Empty, StringComparison.Ordinal);
        }
        else
        {
            return Problems.Refuse(StatusCodes.Status503ServiceUnavailable, "account_unavailable",
                "The account screen is not available: the screens' address (Authway:Ui:BaseUrl) is not configured.");
        }

        var properties = await applications.GetPropertiesAsync(linking);
        var clientUri = properties.TryGetValue("client_uri", out var uri) && uri.ValueKind == System.Text.Json.JsonValueKind.String ? uri.GetString() : string.Empty;
        return Results.Json(new
        {
            client_id = await applications.GetClientIdAsync(account),
            redirect_uri = ui + "/account/callback",
            scope = "openid email profile",
            app = new { name = await applications.GetDisplayNameAsync(linking) ?? clientId, client_uri = clientUri },
        });
    }

    /// <summary>This installation offers no second factor: every account has none. The account screen reads it first.</summary>
    private static async Task<IResult> SecondFactorStatusAsync(HttpContext context, UserManager<ApplicationUser> users)
    {
        var (user, _) = await UserToken.AuthenticateAsync(context, users);
        return user is null ? UserToken.Unauthorized() : Results.Json(new { enabled = false, recovery_codes_left = 0 });
    }

    private static async Task<IResult> ProfileAsync(HttpContext context, UserManager<ApplicationUser> users, AuthwayDbContext db, TimeProvider time)
    {
        var (user, principal) = await UserToken.AuthenticateAsync(context, users);
        if (user is null)
        {
            return UserToken.Unauthorized();
        }

        // What the token may say about the person is what its scopes name, as at userinfo: the address with
        // email, the name with profile. An application that asked for openid alone learns who signed in.
        var profile = new Dictionary<string, object?>
        {
            ["id"] = user.Id.ToString(),
            ["has_password"] = await users.HasPasswordAsync(user),
            ["created_at"] = user.CreatedAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
        };
        if (principal!.HasScope(Scopes.Email))
        {
            profile["email"] = user.Email;
            profile["email_verified"] = user.EmailConfirmed;
        }

        if (principal!.HasScope(Scopes.Profile))
        {
            profile["name"] = user.DisplayName;
        }

        // Only the account screen, where the person looks after their account, tells them of a link made for it.
        if (await context.RequestServices.GetRequiredService<IOpenIddictApplicationManager>().IsAccountScreenTokenAsync(principal!))
        {
            var since = time.GetUtcNow() - RecoveryShown;
            var made = await db.EmailTokens.AsNoTracking()
                .Where(t => t.UserId == user.Id && t.Purpose == EmailToken.Recovery && t.CreatedAt > since)
                .OrderByDescending(t => t.CreatedAt).FirstOrDefaultAsync();
            if (made is not null)
            {
                profile["recovery_link"] = new Dictionary<string, object?>
                {
                    ["made_by"] = made.MadeBy,
                    ["made_at"] = made.CreatedAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
                    ["used_at"] = made.UsedAt?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
                };
            }
        }

        return Results.Json(profile);
    }

    private static async Task<IResult> ChangePasswordAsync(
        HttpContext context,
        AuthwayDbContext db,
        UserManager<ApplicationUser> users,
        SignInManager<ApplicationUser> signIn,
        IOpenIddictTokenManager tokens,
        IOpenIddictAuthorizationManager authorizations,
        AuditTrail audit)
    {
        var (user, _) = await UserToken.AuthenticateAsync(context, users);
        if (user is null)
        {
            return UserToken.Unauthorized();
        }

        // Everyone who chooses a test account shares it: one of them would shut out the others.
        if (user.AccountKind == AccountKinds.Test)
        {
            return Problems.Refuse(StatusCodes.Status403Forbidden, "test_account_not_allowed", "A test account cannot change itself; an administrator describes it.");
        }

        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        if (String(body!.Value, "new_password") is not { } password)
        {
            return Refuse("invalid_request", "A new password is required.", "new_password");
        }

        // The current password proves it is the person; wrong ones count like wrong sign-ins and lock the account out alike.
        // An account with no password has none to prove with — setting a first one is the account screen's, which this
        // installation does not have, since it signs people in by password alone.
        var current = String(body.Value, "current_password") ?? string.Empty;
        var proved = await users.HasPasswordAsync(user) && (await signIn.CheckPasswordSignInAsync(user, current, lockoutOnFailure: true)).Succeeded;
        if (!proved)
        {
            return Refuse("invalid_current_password", "The current password is not right.", "current_password");
        }

        if (password.Length < InvitationPublicEndpoints.PasswordMinLength)
        {
            return Problems.Refuse(
                StatusCodes.Status400BadRequest,
                "password_too_short",
                $"The password must be at least {InvitationPublicEndpoints.PasswordMinLength} characters.",
                field: "new_password",
                extra: new Dictionary<string, object> { ["min_length"] = InvitationPublicEndpoints.PasswordMinLength });
        }

        var changed = await users.ChangePasswordAsync(user, current, password);
        if (!changed.Succeeded)
        {
            return Refuse("password_too_short", changed.Errors.FirstOrDefault()?.Description ?? "The password cannot be used.", "new_password");
        }

        // Every session ends: the browsers' with the account's security stamp, and what the person was given (access
        // and refresh tokens, remembered consents) is revoked. A session is not told from another here: a sign-in to an
        // application the person has already agreed to reuses that agreement, so tokens of two sign-ins share it, and
        // keeping "this" session would keep the others. The caller signs in again with the password it just chose.
        var subject = user.Id.ToString();
        await tokens.RevokeBySubjectAsync(subject);
        await authorizations.RevokeBySubjectAsync(subject);

        // A link to choose a password that was asked for before this one was chosen is moot.
        await EmailEndpoints.SpendResetLinksAsync(db, user.Id, DateTimeOffset.UtcNow);
        await audit.RecordAsync(context, AuditActions.UserPasswordChanged, "user", subject, actorId: user.Id, actorEmail: user.Email);
        return Results.Json(new Dictionary<string, object> { ["message"] = "Password changed successfully", ["sessions_ended"] = "all" });
    }
}
