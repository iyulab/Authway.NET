using System.Text.Json;
using Authway.Data;
using Authway.Server.Flows;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Authway.Server;

/// <summary>
/// Signing out, as the sign-out screen asks for it (the contract's
/// <c>logout-flows</c>): the person's session ends and what they were given in
/// it stops working, then the browser goes on to where the application asked.
/// A sign-out no application asked for with the person's ID token is confirmed
/// first: any page can send a browser to one.
/// </summary>
internal static class LogoutFlowEndpoints
{
    public static void Map(IEndpointRouteBuilder app) =>
        app.MapPost("/api/v1/logout-flows/{flow}", CompleteAsync).RefuseCrossSite();

    private static async Task<IResult> CompleteAsync(
        string flow,
        HttpContext context,
        IFlowStore store,
        SignInManager<ApplicationUser> signIn,
        IOpenIddictTokenManager tokens,
        IOpenIddictAuthorizationManager authorizations,
        SessionGrants grants,
        AuditTrail audit)
    {
        var state = store.Find(flow, FlowKind.Logout, out var open);
        if (state != FlowState.Open)
        {
            return state == FlowState.Unknown ? Problems.UnknownFlow() : Problems.ExpiredFlow();
        }

        var session = await context.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        var subject = session.Principal?.FindFirst(Claims.Subject)?.Value;

        // An application that says whom it is signing out (the ID token it holds) does not get to sign out someone
        // else who happens to be using this browser: if that is not the person signed in here, nothing of theirs ends.
        if (open!.Subject is not null && open.Subject != subject)
        {
            store.Complete(flow);
            return Results.Json(new { next = "redirect", redirect_to = open.ContinueTo }, LoginFlowJson.Options);
        }

        if (open.Subject is null && subject is not null && !await ConfirmedAsync(context.Request))
        {
            return Results.Json(new { next = "confirm" }, LoginFlowJson.Options);
        }

        await signIn.SignOutAsync();
        if (subject is not null)
        {
            // What the person was given in this browser stops working. Their other browsers and devices go on:
            // POST /api/v1/logout ends those. A session begun before browsers were told apart ends everything.
            if (BrowserId.Of(context) is { } browser)
            {
                await grants.EndAsync(browser, subject, open.ClientId);
            }
            else
            {
                await tokens.RevokeBySubjectAsync(subject);
                await authorizations.RevokeBySubjectAsync(subject);
            }

            var details = new Dictionary<string, object?> { ["scope"] = "session" };
            if (open.ClientId.Length > 0)
            {
                details["client_id"] = open.ClientId;
            }

            await audit.RecordAsync(context, AuditActions.UserLogout, "user", subject,
                actorId: Guid.TryParse(subject, out var person) ? person : null, actorEmail: session.Principal?.FindFirst(Claims.Email)?.Value,
                details: details);
        }

        store.Complete(flow);
        return Results.Json(new { next = "redirect", redirect_to = open.ContinueTo }, LoginFlowJson.Options);
    }

    /// <summary>Whether the screen says the person was asked. Anything it does not say clearly is a no.</summary>
    private static async Task<bool> ConfirmedAsync(HttpRequest request)
    {
        if (!request.HasJsonContentType())
        {
            return false;
        }

        try
        {
            using var body = await JsonDocument.ParseAsync(request.Body, cancellationToken: request.HttpContext.RequestAborted);
            return body.RootElement.ValueKind == JsonValueKind.Object
                && body.RootElement.TryGetProperty("confirmed", out var confirmed)
                && confirmed.ValueKind == JsonValueKind.True;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
