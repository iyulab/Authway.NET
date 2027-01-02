using Authway.Server.Mail;
using Authway.Data;
using Authway.Server;
using Authway.Server.Flows;
using Authway.Data.Postgres;
using Authway.Data.SqlServer;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

var builder = WebApplication.CreateBuilder(args);

// Started by the Windows service control manager, the server speaks its protocol (start, stop, the
// content root at the install directory, the event log); started any other way — a console, IIS,
// a container, the tests — this does nothing.
builder.Host.UseWindowsService(options => options.ServiceName = "Authway");

// The database is read when the context is first built, not here: a host that
// is started with its configuration supplied afterwards (the integration tests)
// is then configured the same way as one that reads it from the start.
builder.Services.AddDbContext<AuthwayDbContext>((services, options) =>
{
    var configuration = services.GetRequiredService<IConfiguration>();
    var provider = configuration.GetValue("Authway:Database:Provider", DatabaseProvider.PostgreSql);
    var connectionString = configuration.GetConnectionString("Authway")
        ?? throw new InvalidOperationException("ConnectionStrings:Authway is not set: Authway needs the database it stores its accounts in.");
    _ = provider switch
    {
        DatabaseProvider.PostgreSql => options.UseAuthwayPostgres(connectionString),
        DatabaseProvider.SqlServer => options.UseAuthwaySqlServer(connectionString),
        _ => throw new InvalidOperationException($"Unknown database provider {provider}."),
    };
});

// The schema is brought up to date when the server starts (the host's configuration is read by then) — first of
// the services that start with the host: those after it read the database (the key ring loads at start), and on a
// new installation's empty database they would fail, and say so, before the schema is there.
if (builder.Configuration.GetValue("Authway:Database:MigrateOnStart", true))
{
    builder.Services.AddHostedService<MigrateOnStart>();
}

// Then the stored key ring is brought under the installation's certificate, before anything reads it.
var keyRingCertificates = new KeyRingCertificates(builder.Configuration);
builder.Services.AddSingleton(keyRingCertificates);
builder.Services.AddHostedService<ProtectKeyRing>();

builder.Services
    .AddIdentity<ApplicationUser, IdentityRole<Guid>>(options =>
    {
        options.User.RequireUniqueEmail = true;

        // The contract's rule for a password: its length, and nothing about what it is made of.
        options.Password.RequiredLength = InvitationPublicEndpoints.PasswordMinLength;
        options.Password.RequireDigit = false;
        options.Password.RequireLowercase = false;
        options.Password.RequireUppercase = false;
        options.Password.RequireNonAlphanumeric = false;

        options.ClaimsIdentity.UserNameClaimType = Claims.Name;
        options.ClaimsIdentity.UserIdClaimType = Claims.Subject;
        options.ClaimsIdentity.RoleClaimType = Claims.Role;
    })
    .AddEntityFrameworkStores<AuthwayDbContext>()
    .AddUserValidator<HeldAddressValidator>()
    .AddDefaultTokenProviders();

// The cookie is the session: it answers 401 to a caller that is not signed in rather than
// sending it to a page, since the sign-in screen is reached by the flow, not by a redirect.
builder.Services.ConfigureApplicationCookie(options =>
{
    options.Cookie.Name = "authway_session";
    options.Cookie.SecurePolicy = builder.Environment.IsDevelopment() ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
    options.Events.OnRedirectToLogin = context =>
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return Task.CompletedTask;
    };
    options.Events.OnRedirectToAccessDenied = context =>
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    };
});

// The key ring that protects the session cookie and the server's own keys is kept in the database, so neither is
// lost when the server restarts or moves to another machine.
KeyRingCertificates.Add(
    builder.Services.AddDataProtection().SetApplicationName("Authway").PersistKeysToDbContext<AuthwayDbContext>(),
    keyRingCertificates);
builder.Services.AddSingleton<Microsoft.Extensions.Options.IConfigureOptions<OpenIddict.Server.OpenIddictServerOptions>, ServerKeys>();

builder.Services.AddAuthwayMail();
builder.Services.AddSingleton<RegisteredOrigins>();
builder.Services.AddSingleton<MailQueue>();
builder.Services.AddSingleton<SignInNotices>();
builder.Services.AddSingleton<Authway.Server.Passkeys.RelyingParty>();
builder.Services.AddSingleton<Authway.Server.Passkeys.PasskeyCeremonies>();
builder.Services.AddHostedService(services => services.GetRequiredService<MailQueue>());
builder.Services.ConfigureHttpJsonOptions(options =>
    options.SerializerOptions.PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.SnakeCaseLower);

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<AuditTrail>();
builder.Services.AddHostedService<AuditRetention>();
builder.Services.AddHostedService<GrantCare>();
builder.Services.AddHostedService<SignupRequestCare>();
builder.Services.AddHostedService<AddressCare>();
builder.Services.AddSingleton<PendingEmailChanges>();
builder.Services.AddSingleton<MailTries>();
builder.Services.AddScoped<Addresses>();
SignInLimit.Add(builder.Services);
builder.Services.AddSingleton<IFlowStore, MemoryFlowStore>();
builder.Services.AddScoped<Consents>();
builder.Services.AddScoped<SessionGrants>();
builder.Services.AddScoped<SignInTickets>();
builder.Services.AddScoped<TicketExchange>();
builder.Services.AddScoped<People>();
builder.Services.AddScoped<InstallationSettings>();
builder.Services.AddScoped<SignupRequests>();
builder.Services.AddScoped<Groups>();
builder.Services.AddScoped<Applications>();
builder.Services.AddScoped<AccountStanding>();
builder.Services.AddSingleton<ClientCallers>();
builder.Services.AddScoped<TestAccounts>();
builder.Services.AddSingleton<TestAccountsOption>();
builder.Services.AddSingleton<TicketSignIns>();

if (builder.Environment.IsDevelopment() && builder.Configuration.GetValue("Authway:Dev:Seed", false))
{
    builder.Services.AddHostedService<DevSeed>();
}

builder.Services.AddAuthorization();

// Behind a proxy that ends TLS, the person's address comes from the proxy's headers — from the proxies named only.
ProxyHeaders.Add(builder.Services);
HttpsOnly.Add(builder.Services);

// A sign-in is checked against the account at every request that relies on it, not every half hour: ending
// every session of a person (POST /api/v1/logout) takes effect at once.
builder.Services.Configure<SecurityStampValidatorOptions>(options => options.ValidationInterval = TimeSpan.Zero);

builder.Services.AddOpenIddict()
    .AddCore(options =>
    {
        options.UseEntityFrameworkCore().UseDbContext<AuthwayDbContext>().ReplaceDefaultEntities<Guid>();

        // A native application's loopback redirect is valid at any port (RFC 8252 §7.3).
        options.ReplaceApplicationManager(typeof(LoopbackRedirectApplicationManager<>));
    })
    .AddServer(options =>
    {
        // The metadata is served where OpenID Connect Discovery has it and at the address of RFC 8414.
        options.SetConfigurationEndpointUris(".well-known/openid-configuration", ".well-known/oauth-authorization-server");

        options.SetAuthorizationEndpointUris("connect/authorize")
               .SetTokenEndpointUris("connect/token")
               .SetUserInfoEndpointUris("connect/userinfo")
               .SetEndSessionEndpointUris("connect/logout");

        // PKCE is asked of a public client, by its registration (ClientSpec); one that proves itself with a
        // secret may send it, and is then held to it.
        options.AllowAuthorizationCodeFlow()
               .AllowRefreshTokenFlow()
               .AllowClientCredentialsFlow();

        options.RegisterScopes(Scopes.Email, Scopes.Profile, Scopes.OfflineAccess, GroupsTold.Scope, RolesTold.Scope);

        ErrorPage.Add(options);
        SecretMethods.Add(options);
        TicketExchange.Add(options);

        // What a token says, as the discovery document advertises it.
        options.RegisterClaims(Claims.Subject, Identities.TenantId, Claims.Email, Claims.EmailVerified, Claims.Name, Claims.AuthenticationTime, Claims.AuthenticationMethodReference, GroupsTold.Claim, RolesTold.Claim);

        // A client proves itself with its secret — in the body of the request or as HTTP Basic, whichever it was
        // registered with (SecretMethods). The metadata does not offer a signed assertion: no client can be registered
        // to use one, and discovery says only what a client can use. (It runs after the handlers that fill the
        // document in.)
        options.AddEventHandler<OpenIddict.Server.OpenIddictServerEvents.HandleConfigurationRequestContext>(builder =>
            builder.UseInlineHandler(context =>
            {
                context.TokenEndpointAuthenticationMethods.Remove(ClientAuthenticationMethods.PrivateKeyJwt);
                context.Metadata.Remove("token_endpoint_auth_signing_alg_values_supported");

                // What this server does not do is said, not left out: no front-channel logout, no request objects by reference.
                context.Metadata["frontchannel_logout_supported"] = false;
                context.Metadata["request_uri_parameter_supported"] = false;
                return default;
            }).SetOrder(int.MaxValue - 1));

        // OpenIddict answers a scope the application may not ask for with invalid_request; the error for it is
        // invalid_scope (RFC 6749 §4.1.2.1), which tells the application's developer what to change.
        options.AddEventHandler<OpenIddict.Server.OpenIddictServerEvents.ValidateAuthorizationRequestContext>(builder =>
            builder.UseInlineHandler(async context =>
            {
                var applications = context.Transaction.GetHttpRequest()!.HttpContext.RequestServices.GetRequiredService<IOpenIddictApplicationManager>();
                if (await applications.FindByClientIdAsync(context.ClientId!) is not { } application)
                {
                    return;
                }

                foreach (var scope in context.Request.GetScopes())
                {
                    if (scope is not (Scopes.OpenId or Scopes.OfflineAccess) && !await applications.HasPermissionAsync(application, Permissions.Prefixes.Scope + scope))
                    {
                        context.Reject(Errors.InvalidScope, "This application is not registered for a scope it asked for.");
                        return;
                    }
                }
            }).SetOrder(OpenIddict.Server.OpenIddictServerHandlers.Authentication.ValidateScopePermissions.Descriptor.Order - 1));

        // An application is registered for the resource servers its tokens are for (its `audience`), which the token
        // endpoint holds a request to: OpenIddict's per-application permissions for them are not used, and a request
        // may name the resource server (`audience`, as the contract has it) outside a token exchange.
        options.IgnoreAudiencePermissions();
        options.RemoveEventHandler(OpenIddict.Server.OpenIddictServerHandlers.Exchange.ValidateAudienceParameter.Descriptor);
        options.RemoveEventHandler(OpenIddict.Server.OpenIddictServerHandlers.Exchange.ValidateAudiences.Descriptor);

        // The same list is what a request may name with `resource` (RFC 8707): the authorization and token endpoints
        // hold a request to it (ResourceIndicators), and answer a malformed indicator as RFC 8707 does, with
        // invalid_target at the application — not with OpenIddict's server-wide list of resources, its per-application
        // permissions or its invalid_request on the server's own error page.
        options.DisableResourceValidation();
        options.IgnoreResourcePermissions();
        options.RemoveEventHandler(OpenIddict.Server.OpenIddictServerHandlers.Authentication.ValidateResourceParameter.Descriptor);
        options.RemoveEventHandler(OpenIddict.Server.OpenIddictServerHandlers.Exchange.ValidateResourceParameter.Descriptor);

        // The contract's `aud` is a list even when it names one resource server.
        options.Configure(server => server.JsonWebTokenHandler = new AudienceAsListTokenHandler());

        // A refresh token is used once: the one that was exchanged is not accepted again, not even for a
        // while (the default leeway lets a retry through, and a stolen token with it).
        options.SetRefreshTokenReuseLeeway(TimeSpan.Zero);

        // Access tokens are signed JWTs a resource server reads with the published keys (the
        // contract's JwtAccessToken), not tokens only this server can open.
        options.DisableAccessTokenEncryption();

        // S256 only: a challenge sent as itself proves nothing to anyone who saw the request.
        options.Configure(server => server.CodeChallengeMethods.Remove(CodeChallengeMethods.Plain));

        // The keys are the installation's own, kept in its database (ServerKeys), in every environment.

        var aspNetCore = options.UseAspNetCore()
               .EnableAuthorizationEndpointPassthrough()
               .EnableEndSessionEndpointPassthrough()
               .EnableTokenEndpointPassthrough()
               .EnableUserInfoEndpointPassthrough();

        if (builder.Environment.IsDevelopment())
        {
            // Development runs over plain http; everywhere else the server answers only over https.
            aspNetCore.DisableTransportSecurityRequirement();
        }
    })
    // The access tokens this server issued, checked where a route of its own asks for the person's token; a token
    // that was revoked, or whose authorization was, is not accepted.
    .AddValidation(options =>
    {
        options.UseLocalServer();
        options.UseAspNetCore();
        options.EnableTokenEntryValidation();
        options.EnableAuthorizationEntryValidation();
    });

var app = builder.Build();

// Refuses to start where the option is on and may not be, before anything is served.
_ = app.Services.GetRequiredService<TestAccountsOption>();

ProxyHeaders.Use(app);
HttpsOnly.Use(app);

LoginUi.Use(app);

// Which pages may call the server from a browser.
BrowserOrigins.Use(app);

app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", (AuthwayDbContext db) => Results.Json(new Dictionary<string, object>
{
    ["status"] = "ok",
    ["service"] = "authway",
    ["version"] = BootstrapConfig.Version,
    // The migrations this build ships, oldest first: a deployment checks the database against them.
    ["migrations"] = db.Database.GetMigrations().ToArray(),
    ["timestamp"] = DateTimeOffset.UtcNow.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
}));

app.MapMethods("/connect/authorize", [HttpMethods.Get, HttpMethods.Post], AuthorizationEndpoint.HandleAsync).DisableAntiforgery();
app.MapPost("/connect/token", TokenEndpoint.HandleAsync).DisableAntiforgery();
app.MapMethods("/connect/userinfo", [HttpMethods.Get, HttpMethods.Post], UserInfoEndpoint.HandleAsync).DisableAntiforgery();
app.MapMethods("/connect/logout", [HttpMethods.Get, HttpMethods.Post], EndSessionEndpoint.HandleAsync).DisableAntiforgery();

CapabilitiesEndpoint.Map(app);
BootstrapConfig.Map(app);
LoginFlowEndpoints.Map(app);
SignUp.Map(app);
LogoutFlowEndpoints.Map(app);
ConsentFlowEndpoints.Map(app);
AdminEndpoints.Map(app);
ApplicationEndpoints.MapOwn(app);
EvaluationEndpoint.Map(app);
InvitationPublicEndpoints.Map(app);
EmailEndpoints.Map(app);
AccountEndpoints.Map(app);
EmailChangeEndpoints.Map(app);
PeopleEndpoints.Map(app);
InstallationEndpoints.Map(app);
Authway.Server.Passkeys.PasskeyEndpoints.Map(app);
SignOutEverywhere.Map(app);
SignedInDevices.Map(app);

app.Run();

/// <summary>Makes the host reachable from the integration tests.</summary>
public partial class Program;
