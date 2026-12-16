using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;

namespace Authway.Server.Tests;

/// <summary>
/// How an installation starts and is reached, as the person installing it sees it: on an empty database the server
/// makes its schema and its keys without reporting a failure on the way, and a browser that comes over plain http is
/// sent to https and told to stay there.
/// </summary>
public abstract partial class ServerTests
{
    [Fact]
    public async Task ANewInstallation_StartsOnAnEmptyDatabase_WithoutReportingAFailure()
    {
        var logs = new LogRecorder();
        var browser = server.CreateClientIn(
            "Production",
            new Dictionary<string, string?> { ["ConnectionStrings:Authway"] = server.EmptyDatabase() },
            services => services.AddSingleton<ILoggerProvider>(logs));

        var health = await browser.GetAsync(new Uri("/health", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(new Uri("/.well-known/jwks", UriKind.Relative))).StatusCode);

        Assert.Empty(logs.Entries.Where(e => e.Level >= LogLevel.Error).Select(e => $"{e.Category}: {e.Message}"));
    }

    private HttpClient InstallationBehindAProxy() => server.CreateClientIn(
        "Production",
        new Dictionary<string, string?>
        {
            ["Authway:Proxy:ForwardedHeaders"] = "true",
            ["Authway:Proxy:KnownProxies:0"] = "192.0.2.10",
            ["Authway:Admin:ApiKey"] = AdminKey,
        },
        services => services.TryAddEnumerable(ServiceDescriptor.Singleton<IStartupFilter>(new ComesFrom("192.0.2.10"))));

    private static HttpRequestMessage Through(string path, string scheme)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, new Uri(path, UriKind.Relative));
        request.Headers.Add("X-Forwarded-Proto", scheme);
        request.Headers.Add("X-Forwarded-Host", "auth.example.test");
        return request;
    }

    [Fact]
    public async Task ABrowserThatCameOverHttp_IsSentToHttps_AndOneOverHttpsIsToldToStayThere()
    {
        using var browser = InstallationBehindAProxy();

        using var plain = await browser.SendAsync(Through("/sign-in?flow=x", "http"));
        Assert.Equal(HttpStatusCode.PermanentRedirect, plain.StatusCode);
        Assert.Equal("https://auth.example.test/sign-in?flow=x", plain.Headers.Location!.ToString());
        Assert.False(plain.Headers.Contains("Strict-Transport-Security"));

        using var secure = await browser.SendAsync(Through("/", "https"));
        Assert.Equal(HttpStatusCode.OK, secure.StatusCode);
        Assert.StartsWith("max-age=", secure.Headers.GetValues("Strict-Transport-Security").Single(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task OnlyPagesAreRedirected_NotAProbeOrAProgramCallingTheApi()
    {
        // A container's or a load balancer's probe asks over plain http, from inside, and is not sent anywhere.
        using var browser = InstallationBehindAProxy();
        using var probe = await browser.SendAsync(Through("/health", "http"));
        Assert.Equal(HttpStatusCode.OK, probe.StatusCode);

        // A backend calling the API at an internal http address is answered, not redirected: it would not follow.
        using var api = Through("/api/v1/tenants", "http");
        api.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", AdminKey);
        using var answered = await browser.SendAsync(api);
        Assert.Equal(HttpStatusCode.OK, answered.StatusCode);
    }

    /// <summary>Keeps what the server logs, to be read by the test.</summary>
    private sealed class LogRecorder : ILoggerProvider
    {
        public ConcurrentQueue<(LogLevel Level, string Category, string Message)> Entries { get; } = new();

        public ILogger CreateLogger(string categoryName) => new Logger(this, categoryName);

        public void Dispose()
        {
        }

        private sealed class Logger(LogRecorder recorder, string category) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                recorder.Entries.Enqueue((logLevel, category, formatter(state, exception)));
        }
    }
}
