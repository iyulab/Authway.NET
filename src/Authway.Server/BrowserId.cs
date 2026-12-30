namespace Authway.Server;

/// <summary>
/// Which browser this is: an id of the browser's own, given to it at the first sign-in, that says nothing about who uses
/// it. A person who signs in again — asked to by an application, or after the session ran out — has a new session in the
/// same browser, and signing out is about the browser (<see cref="SessionGrants"/>).
/// </summary>
internal static class BrowserId
{
    /// <summary>The browser's id; null for one that has none, or a made-up one.</summary>
    public static string? Of(HttpContext context) =>
        Guid.TryParseExact(context.Request.Cookies[Name(context)], "N", out var id) ? id.ToString("N") : null;

    /// <summary>Has the browser keep its id, a new one when it has none, and answers it.</summary>
    public static string Keep(HttpContext context)
    {
        var id = Of(context) ?? Guid.NewGuid().ToString("N");
        context.Response.Cookies.Append(Name(context), id, new CookieOptions
        {
            HttpOnly = true,
            Secure = context.Request.IsHttps,
            SameSite = SameSiteMode.Lax,
            Path = "/",
            // As long as browsers keep a cookie.
            MaxAge = TimeSpan.FromDays(400),
            IsEssential = true,
        });
        return id;
    }

    private static string Name(HttpContext context) => context.Request.IsHttps ? "__Host-authway_browser_id" : "authway_browser_id";
}
