using System.Globalization;
using Authway.Data;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;

namespace Authway.Server;

/// <summary>What is kept of the browser a grant was made in: what its person would call it, and nothing that tells where it is or which of two alike it is.</summary>
/// <param name="Browser">Its name, as Chrome; empty when not known.</param>
/// <param name="System">The name of its system, as Windows or iPhone; empty when not known.</param>
internal sealed record Device(string Browser, string System)
{
    // The first that matches counts: a browser also names the ones it is built on or wants to pass for.
    private static readonly (string Name, string[] Said)[] Browsers =
    [
        ("Edge", ["Edg/", "EdgA/", "EdgiOS/"]),
        ("Opera", ["OPR/", "OPT/"]),
        ("Samsung Internet", ["SamsungBrowser/"]),
        ("Whale", ["Whale/"]),
        ("Firefox", ["Firefox/", "FxiOS/"]),
        ("Chrome", ["Chrome/", "CriOS/"]),
        ("Safari", ["Safari/"]),
    ];

    private static readonly (string Name, string[] Said)[] Systems =
    [
        ("iPhone", ["iPhone"]),
        ("iPad", ["iPad"]),
        ("Android", ["Android"]),
        ("Windows", ["Windows NT"]),
        ("ChromeOS", ["CrOS"]),
        ("macOS", ["Macintosh"]),
        ("Linux", ["Linux"]),
    ];

    /// <summary>The browser and the system a User-Agent header names.</summary>
    public static Device Of(string userAgent) => new(NameIn(Browsers, userAgent), NameIn(Systems, userAgent));

    private static string NameIn((string Name, string[] Said)[] known, string userAgent) =>
        known.FirstOrDefault(k => k.Said.Any(s => userAgent.Contains(s, StringComparison.Ordinal))).Name ?? string.Empty;
}

/// <summary>
/// <c>GET /api/v1/users/signed-in-devices</c>: the browsers the person is signed in on, each once, this one first. For the
/// account screen: what else a person uses is not another application's to know.
/// </summary>
internal static class SignedInDevices
{
    public static void Map(IEndpointRouteBuilder app) => app.MapGet("/api/v1/users/signed-in-devices", ListAsync);

    private static async Task<IResult> ListAsync(
        HttpContext context, UserManager<ApplicationUser> users, IOpenIddictApplicationManager applications, SessionGrants grants)
    {
        var (user, principal, refusal) = await UserToken.AuthenticateAccountScreenAsync(context, users, applications);
        if (refusal is not null)
        {
            return refusal;
        }

        var here = principal!.GetAuthorizationId();
        var devices = (await grants.WorkingAsync(user!.Id.ToString()))
            .GroupBy(g => g.Browser)
            .Select(browser =>
            {
                var last = browser.MaxBy(g => g.SignedInAt ?? DateTimeOffset.MinValue)!;
                return (last.Device, last.SignedInAt, Current: browser.Any(g => g.Id == here));
            })
            .OrderByDescending(d => d.Current).ThenByDescending(d => d.SignedInAt ?? DateTimeOffset.MinValue)
            .Select(d =>
            {
                var device = new Dictionary<string, object> { ["browser"] = d.Device.Browser, ["system"] = d.Device.System, ["current"] = d.Current };
                if (d.SignedInAt is { } at)
                {
                    device["signed_in_at"] = at.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
                }

                return device;
            });
        return Results.Json(new { devices });
    }
}
