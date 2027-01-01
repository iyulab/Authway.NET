using System.Globalization;
using Authway.Data;
using Authway.Server.Mail;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace Authway.Server;

/// <summary>
/// The requests of people who proved their address and wait for somebody to approve them, where the installation asks
/// for that (<see cref="SignupPolicy.SignupApproval"/>). Approving one sends an invitation.
/// </summary>
internal sealed partial class SignupRequests(AuthwayDbContext db, InstallationSettings settings, IMailSender mail, TimeProvider time, ILogger<SignupRequests> logger)
{
    /// <summary>How many wait at most; past that a new one is not taken.</summary>
    private const int Room = 1000;

    private const int LongestName = 200;

    private static readonly TimeSpan Waits = TimeSpan.FromDays(30);

    /// <summary>How long a refused address makes no new request.</summary>
    private static readonly TimeSpan RefusalStands = TimeSpan.FromDays(30);

    private static readonly TimeSpan TellEvery = TimeSpan.FromDays(1);

    /// <summary>What an answered request is kept for: longer than a refusal stands.</summary>
    private static readonly TimeSpan Kept = TimeSpan.FromDays(90);

    /// <summary>What it is at <paramref name="now"/>: waiting, approved, refused, or expired.</summary>
    public static string StatusOf(SignupRequest request, DateTimeOffset now) =>
        request.Status == SignupRequest.Waiting && request.ExpiresAt <= now ? "expired" : request.Status;

    /// <summary>The ones that can still be answered; who got an account another way needs no answer.</summary>
#pragma warning disable CA1304, CA1311, CA1862 // ToLower here is the database's lower(), not this process's.
    public IQueryable<SignupRequest> Open()
    {
        var now = time.GetUtcNow();
        return db.SignupRequests.AsNoTracking()
            .Where(r => r.Status == SignupRequest.Waiting && r.ExpiresAt > now && !db.Users.Any(u => u.Email!.ToLower() == r.NormalizedEmail));
    }
#pragma warning restore CA1304, CA1311, CA1862

    public Task<SignupRequest?> FindAsync(Guid id) => db.SignupRequests.AsNoTracking().FirstOrDefaultAsync(r => r.Id == id);

    /// <summary>
    /// Makes a request of an address that was proved. None is made, and none returned, of one that waits already, was
    /// refused lately or finds no room: what the person is told is the same.
    /// </summary>
    public async Task<SignupRequest?> AskAsync(string email, string? name, string? clientId, string locale)
    {
        var now = time.GetUtcNow();
        var normalized = InvitationEndpoints.Normalize(email);
        var before = await db.SignupRequests.AsNoTracking().FirstOrDefaultAsync(r => r.NormalizedEmail == normalized);
        if (before is not null && (StatusOf(before, now) == SignupRequest.Waiting || (before.Status == SignupRequest.Refused && before.AnsweredAt > now - RefusalStands)))
        {
            return null;
        }

        if (await Open().CountAsync() >= Room)
        {
            NoRoom(logger);
            return null;
        }

        name = name?.Trim() ?? string.Empty;
        var request = new SignupRequest
        {
            Id = Guid.NewGuid(),
            Email = email,
            NormalizedEmail = normalized,
            Name = name.Length > LongestName ? name[..LongestName] : name,
            ClientId = clientId,
            Locale = locale,
            Status = SignupRequest.Waiting,
            CreatedAt = now,
            ExpiresAt = now + Waits,
        };
        try
        {
            await using var transaction = await db.Database.BeginTransactionAsync();
            if (before is not null)
            {
                await db.SignupRequests.Where(r => r.Id == before.Id).ExecuteDeleteAsync();
            }

            db.SignupRequests.Add(request);
            await db.SaveChangesAsync();
            await transaction.CommitAsync();
            return request;
        }
        catch (DbUpdateException) when (db.SignupRequests.AsNoTracking().Any(r => r.NormalizedEmail == normalized && r.Id != request.Id))
        {
            // Asked twice at once: the other one waits.
            db.Entry(request).State = EntityState.Detached;
            return null;
        }
    }

    /// <summary>Closes a request that waits, in one step: of two answers one counts.</summary>
    public async Task<bool> AnswerAsync(Guid id, string status)
    {
        var now = time.GetUtcNow();
        return await db.SignupRequests.Where(r => r.Id == id && r.Status == SignupRequest.Waiting && r.ExpiresAt > now)
            .ExecuteUpdateAsync(set => set.SetProperty(r => r.Status, status).SetProperty(r => r.AnsweredAt, now)) == 1;
    }

    /// <summary>An invitation the address was sent answers the request it had.</summary>
    public Task InvitedAsync(string normalizedEmail)
    {
        var now = time.GetUtcNow();
        return db.SignupRequests.Where(r => r.NormalizedEmail == normalizedEmail && r.Status == SignupRequest.Waiting)
            .ExecuteUpdateAsync(set => set.SetProperty(r => r.Status, SignupRequest.Approved).SetProperty(r => r.AnsweredAt, now));
    }

    public Task PurgeAsync(CancellationToken cancellation)
    {
        var before = time.GetUtcNow() - Kept;
        return db.SignupRequests.Where(r => (r.AnsweredAt ?? r.ExpiresAt) < before).ExecuteDeleteAsync(cancellation);
    }

    /// <summary>
    /// Mails those who look after the people that requests wait, at most once a day and only when one came since the last mail.
    /// Run one at a time (<see cref="MailQueue"/>). With nobody to tell, the next request tries again.
    /// </summary>
    public async Task TellAsync(string baseUrl, CancellationToken cancellation)
    {
        var now = time.GetUtcNow();
        var told = await settings.SignupRequestsToldAtAsync();
        if (!await mail.SendsAsync(cancellation) || told > now - TellEvery || await Open().OrderByDescending(r => r.CreatedAt).FirstOrDefaultAsync(cancellation) is not { } newest || newest.CreatedAt <= told)
        {
            return;
        }

        var managers = await db.Users.AsNoTracking().Where(u => (u.PeopleManager || u.Administrator) && !u.Suspended && u.AccountKind == AccountKinds.Person).Select(u => u.Email!).ToListAsync(cancellation);
        if (managers.Count == 0)
        {
            return;
        }

        await settings.SetSignupRequestsToldAtAsync(now);
        var waiting = await Open().CountAsync(cancellation);
        // They read what the person who asked reads: no other language is known here.
        var message = Messages.Render("signuprequests", newest.Locale, new Dictionary<string, object?>
        {
            ["link"] = $"{baseUrl}/people?client_id={Uri.EscapeDataString(newest.ClientId ?? string.Empty)}",
            ["organization"] = await settings.NameAsync(),
            ["waiting"] = waiting.ToString(CultureInfo.InvariantCulture),
            ["full"] = waiting >= Room,
        });
        foreach (var manager in managers)
        {
            try
            {
                await mail.SendAsync(manager, message, cancellation);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                NotTold(logger, exception);
            }
        }
    }

    public static async Task<Dictionary<string, object?>> ToJsonAsync(IOpenIddictApplicationManager applications, SignupRequest request, DateTimeOffset now)
    {
        var json = new Dictionary<string, object?>
        {
            ["id"] = request.Id.ToString(),
            ["tenant_id"] = AdminEndpoints.DefaultTenantId.ToString(),
            ["email"] = request.Email,
            ["name"] = request.Name,
            ["status"] = StatusOf(request, now),
            ["created_at"] = Iso(request.CreatedAt),
            ["expires_at"] = Iso(request.ExpiresAt),
            ["answered_at"] = request.AnsweredAt is { } at ? Iso(at) : null,
        };
        if (request.ClientId is not null && await applications.FindByClientIdAsync(request.ClientId) is { } application)
        {
            json["client"] = await InvitationEndpoints.InvitationApp(applications, application, request.ClientId);
        }

        return json;
    }

    private static string Iso(DateTimeOffset at) => at.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    [LoggerMessage(Level = LogLevel.Warning, Message = "No room for another sign-up request: answer some that wait")]
    private static partial void NoRoom(ILogger logger);

    [LoggerMessage(Level = LogLevel.Error, Message = "A people manager could not be mailed that sign-up requests wait")]
    private static partial void NotTold(ILogger logger, Exception exception);
}

/// <summary>Removes the requests nobody needs any more, and tells of the ones that came after the day's mail.</summary>
internal sealed partial class SignupRequestCare(IServiceScopeFactory scopes, MailQueue queue, IConfiguration configuration, ILogger<SignupRequestCare> logger) : BackgroundService
{
    private static readonly TimeSpan Every = TimeSpan.FromHours(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            using var timer = new PeriodicTimer(Every);
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                await LookAfterAsync(stoppingToken);
            }
        }
        catch (OperationCanceledException)
        {
            // The server is stopping.
        }
    }

    private async Task LookAfterAsync(CancellationToken cancellation)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            await scope.ServiceProvider.GetRequiredService<SignupRequests>().PurgeAsync(cancellation);
            if (configuration["Authway:Ui:BaseUrl"] is { Length: > 0 } baseUrl)
            {
                queue.Enqueue("sign-up requests", (services, stop) => services.GetRequiredService<SignupRequests>().TellAsync(baseUrl.TrimEnd('/'), stop));
            }
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            Failed(logger, exception);
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "The sign-up requests could not be looked after")]
    private static partial void Failed(ILogger logger, Exception exception);
}

/// <summary>
/// The sign-up requests, next to the invitations: whoever may invite answers them — an administrator
/// (<c>/api/v1/signup-requests</c>) or a people manager on the people page.
/// </summary>
internal static class SignupRequestEndpoints
{
    private const int MostPerPage = 100;
    private const int DefaultPerPage = 20;

    public static void Map(RouteGroupBuilder admin)
    {
        admin.MapGet("/signup-requests", ListAsync);
        admin.MapGet("/signup-requests/{id}", GetAsync);
        admin.MapPost("/signup-requests/{id}/approve", InvitationEndpoints.ApproveAsync);
        admin.MapPost("/signup-requests/{id}/refuse", RefuseAsync);
    }

    private static async Task<IResult> ListAsync(HttpContext context, SignupRequests requests, IOpenIddictApplicationManager applications, TimeProvider time)
    {
        if (AdminRequest.TenantRefusal(context, null) is { } wrongTenant)
        {
            return wrongTenant;
        }

        var query = context.Request.Query;
        var limit = int.TryParse(query["limit"], CultureInfo.InvariantCulture, out var l) && l > 0 ? Math.Min(l, MostPerPage) : DefaultPerPage;
        var offset = Math.Max(int.TryParse(query["offset"], CultureInfo.InvariantCulture, out var o) ? o : 0, 0);
        var total = await requests.Open().CountAsync();
        var page = await requests.Open().OrderBy(r => r.CreatedAt).ThenBy(r => r.Id).Skip(offset).Take(limit).ToListAsync();
        var shown = new List<Dictionary<string, object?>>();
        foreach (var request in page)
        {
            shown.Add(await SignupRequests.ToJsonAsync(applications, request, time.GetUtcNow()));
        }

        return Results.Json(new { signup_requests = shown, total, limit, offset });
    }

    private static async Task<IResult> GetAsync(string id, HttpContext context, SignupRequests requests, IOpenIddictApplicationManager applications, TimeProvider time)
    {
        var (request, refusal) = await FindAsync(id, context, requests);
        return refusal ?? Results.Json(new { signup_request = await SignupRequests.ToJsonAsync(applications, request!, time.GetUtcNow()) });
    }

    /// <summary>Answers a request no. The person is not told.</summary>
    internal static async Task<IResult> RefuseAsync(string id, HttpContext context, SignupRequests requests, AuditTrail audit)
    {
        var (request, refusal) = await FindAsync(id, context, requests);
        if (refusal is not null)
        {
            return refusal;
        }

        if (!await requests.AnswerAsync(request!.Id, SignupRequest.Refused))
        {
            return Answered();
        }

        var manager = PeopleEndpoints.ManagerOf(context);
        await audit.RecordAsync(context, AuditActions.SignupRefused, "signup_request", request.Id.ToString(), actorId: manager?.Id, actorEmail: manager?.Email,
            details: new Dictionary<string, object?> { ["email"] = request.Email });
        return Results.Json(new { message = "Sign-up request refused." });
    }

    internal static async Task<(SignupRequest? Request, IResult? Refusal)> FindAsync(string id, HttpContext context, SignupRequests requests)
    {
        if (AdminRequest.TenantRefusal(context, null) is { } wrongTenant)
        {
            return (null, wrongTenant);
        }

        if (!Guid.TryParse(id, out var key))
        {
            return (null, AdminRequest.Refuse("invalid_request", "The sign-up request id is not valid."));
        }

        return await requests.FindAsync(key) is { } request
            ? (request, null)
            : (null, Problems.Refuse(StatusCodes.Status404NotFound, "not_found", "There is no such sign-up request."));
    }

    internal static IResult Answered() =>
        Problems.Refuse(StatusCodes.Status409Conflict, "signup_request_answered", "That sign-up request no longer waits.");
}
