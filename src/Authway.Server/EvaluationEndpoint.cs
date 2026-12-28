using System.Text.Json;
using Authway.Data;
using Microsoft.AspNetCore.Identity;
using static Authway.Server.AdminRequest;

namespace Authway.Server;

/// <summary>
/// Answers an application that asks whether a person may do something in it, in the shape of the OpenID AuthZEN
/// Authorization API 1.0. It judges by the roles the person has now, never by the application's own data: true is what
/// is needed, not all that is needed.
/// </summary>
internal static partial class EvaluationEndpoint
{
    private const string Path = "/access/v1/evaluation";

    /// <summary>The latest <c>auth_time</c> read as seconds; milliseconds are far above it.</summary>
    private const double LatestSeconds = int.MaxValue * 4d;

    public static void Map(IEndpointRouteBuilder app)
    {
        app.MapPost(Path, EvaluateAsync);
        app.MapGet("/.well-known/authzen-configuration", (HttpContext context) =>
        {
            var server = $"{BootstrapConfig.Origin(context)}{context.Request.PathBase}";
            return Results.Json(new { policy_decision_point = server, access_evaluation_endpoint = server + Path });
        });
    }

    private static async Task<IResult> EvaluateAsync(HttpContext context, ClientCallers callers, ILoggerFactory loggers)
    {
        // The answer is about now.
        context.Response.Headers.CacheControl = "no-store";
        if (context.Request.Headers["X-Request-ID"].ToString() is { Length: > 0 } request && request.All(c => c is >= ' ' and <= '~'))
        {
            context.Response.Headers["X-Request-ID"] = request;
        }

        try
        {
            var (clientId, refusal) = await callers.AuthenticateAsync(context, "evaluation");
            return refusal ?? await AnswerAsync(context, clientId);
        }
        catch (Exception exception) when (exception is not OperationCanceledException and not BadHttpRequestException)
        {
            NotJudged(loggers.CreateLogger(typeof(EvaluationEndpoint).FullName!), exception);
            return Problems.Refuse(StatusCodes.Status500InternalServerError, "internal_server_error", "The question could not be judged.");
        }
    }

    private static async Task<IResult> AnswerAsync(HttpContext context, string clientId)
    {
        var (body, bad) = await ReadBodyAsync(context.Request);
        if (bad is not null)
        {
            return bad;
        }

        // What the question carries beside this is passed over, as the standard asks.
        var asked = new Dictionary<string, string>();
        foreach (var (of, member) in new[] { ("subject", "type"), ("subject", "id"), ("action", "name"), ("resource", "type"), ("resource", "id") })
        {
            var name = $"{of}.{member}";
            if (!body!.Value.TryGetProperty(of, out var part) || part.ValueKind != JsonValueKind.Object || String(part, member) is not { Length: > 0 } value)
            {
                return Refuse("invalid_request", $"{name} is required, as text.", name);
            }

            asked[name] = value;
        }

        // What the application read in the token it checked.
        if (body!.Value.GetProperty("subject").TryGetProperty("properties", out var token) && token.ValueKind is not (JsonValueKind.Object or JsonValueKind.Null))
        {
            return Refuse("invalid_request", "subject.properties is an object.", "subject.properties");
        }

        var applications = context.RequestServices.GetRequiredService<Applications>();
        if (await applications.ApplicationOfAsync(clientId) is not { } application)
        {
            return Applications.OfNoApplication();
        }

        var why = await WhyNotAsync(context.RequestServices, applications, application, asked, token);
        return why is null ? Results.Json(new { decision = true }) : Results.Json(new { decision = false, context = new { reason = why } });
    }

    private static async Task<string?> WhyNotAsync(IServiceProvider services, Applications applications, Guid application, Dictionary<string, string> asked, JsonElement token)
    {
        if (asked["subject.type"] != "user" || !Guid.TryParse(asked["subject.id"], out var id))
        {
            return RoleDecision.NotPermitted;
        }

        if (Said(token, "act") is { ValueKind: not JsonValueKind.Null })
        {
            return RoleDecision.ActingForUser;
        }

        var user = await services.GetRequiredService<UserManager<ApplicationUser>>().FindByIdAsync(id.ToString());
        if (user is null || await services.GetRequiredService<AccountStanding>().StoppedAsync(user) is not null)
        {
            return RoleDecision.NotPermitted;
        }

        var facts = new SignInFacts(user.AccountKind == AccountKinds.Automation, SignedInAt(Said(token, "auth_time")), Methods(Said(token, "amr")), services.GetRequiredService<TimeProvider>().GetUtcNow());
        return RoleDecision.Refusal(await applications.RolesOfAsync(application, id), asked["resource.type"], asked["action.name"], facts);
    }

    private static JsonElement? Said(JsonElement token, string claim) =>
        token.ValueKind == JsonValueKind.Object && token.TryGetProperty(claim, out var value) ? value : null;

    /// <summary>A time as a token states it, in seconds; anything else is not one.</summary>
    private static DateTimeOffset? SignedInAt(JsonElement? claim) =>
        claim is { ValueKind: JsonValueKind.Number } said && said.TryGetDouble(out var seconds) && seconds is > 0 and <= LatestSeconds
            ? DateTimeOffset.FromUnixTimeSeconds((long)seconds)
            : null;

    /// <summary>A list of names; another type is not a fact.</summary>
    private static string[] Methods(JsonElement? claim) =>
        claim is { ValueKind: JsonValueKind.Array } said && said.EnumerateArray().All(m => m.ValueKind == JsonValueKind.String)
            ? [.. said.EnumerateArray().Select(m => m.GetString()!)]
            : [];

    [LoggerMessage(Level = LogLevel.Error, Message = "A permission could not be evaluated.")]
    private static partial void NotJudged(ILogger logger, Exception exception);
}
