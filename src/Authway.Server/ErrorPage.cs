using Microsoft.AspNetCore;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Authway.Server;

/// <summary>
/// A request that cannot be answered to the application — it named no address, or one that is not registered —
/// must not be answered by sending the browser to that address, and a bare error body is no answer to a
/// person. It is sent to the sign-in screens' error page, which says what went wrong
/// (<c>/error?error=…&amp;error_description=…</c>); a request that can be answered to the application keeps
/// its error in the application's redirect, as the standards have it.
/// </summary>
internal static class ErrorPage
{
    public static void Add(OpenIddictServerBuilder options)
    {
        options.AddEventHandler<ApplyAuthorizationResponseContext>(builder =>
            builder.UseInlineHandler(AnswerTheApplicationAsync).SetOrder(OpenIddictServerHandlers.Authentication.AttachRedirectUri.Descriptor.Order + 1));
        options.AddEventHandler<ApplyAuthorizationResponseContext>(builder =>
            builder.UseInlineHandler(context => Redirect(context, context.Response.Error, context.Response.ErrorDescription, context.RedirectUri)));
        options.AddEventHandler<ApplyEndSessionResponseContext>(builder =>
            builder.UseInlineHandler(context => Redirect(context, context.Response.Error, context.Response.ErrorDescription, context.PostLogoutRedirectUri)));
    }

    /// <summary>
    /// OpenIddict keeps to itself every error it finds while it checks a request — a scope the application may not ask
    /// for, a request object, a missing challenge. The application is told when the address the request named is one it
    /// registered (RFC 6749 §4.1.2.1): it is the application's mistake, and the person can do nothing about it.
    /// </summary>
    private static async ValueTask AnswerTheApplicationAsync(ApplyAuthorizationResponseContext context)
    {
        if (string.IsNullOrEmpty(context.Response.Error) || !string.IsNullOrEmpty(context.RedirectUri)
            || context.Request is not { ClientId.Length: > 0, RedirectUri.Length: > 0 } request
            || request.ResponseMode is not (null or ResponseModes.Query or ResponseModes.Fragment or ResponseModes.FormPost)
            || context.Transaction.GetHttpRequest()?.HttpContext is not { } http)
        {
            return;
        }

        var applications = http.RequestServices.GetRequiredService<IOpenIddictApplicationManager>();
        if (await applications.FindByClientIdAsync(request.ClientId) is { } application
            && await applications.ValidateRedirectUriAsync(application, request.RedirectUri))
        {
            context.RedirectUri = request.RedirectUri;
            if (!request.HasResponseType(ResponseTypes.Token) && !request.HasResponseType(ResponseTypes.IdToken))
            {
                // How to answer follows from the response type: without one that is known, the query, where a code goes.
                request.ResponseMode ??= ResponseModes.Query;
            }
        }
    }

    private static ValueTask Redirect(BaseRequestContext context, string? error, string? description, string? answerTo)
    {
        if (error is null || !string.IsNullOrEmpty(answerTo) || context.Transaction.GetHttpRequest()?.HttpContext is not { } http)
        {
            return ValueTask.CompletedTask;
        }

        http.Response.Redirect(Address(http, error, description));
        context.HandleRequest();
        return ValueTask.CompletedTask;
    }

    /// <summary>The error page's address for an error.</summary>
    public static string Address(HttpContext http, string error, string? description)
    {
        var ui = BootstrapConfig.UiAddress(http, http.RequestServices.GetRequiredService<IConfiguration>());
        var query = $"error={Uri.EscapeDataString(error)}" + (string.IsNullOrEmpty(description) ? string.Empty : $"&error_description={Uri.EscapeDataString(description)}");
        return $"{ui}/error?{query}";
    }
}
