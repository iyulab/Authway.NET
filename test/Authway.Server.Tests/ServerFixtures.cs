using Authway.Data;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Testcontainers.MsSql;
using Testcontainers.PostgreSql;

namespace Authway.Server.Tests;

/// <summary>A real database of one provider, and the server running against it.</summary>
public interface IServerFixture
{
    HttpClient Client { get; }

    /// <summary>A client of its own: with a browser's cookies, and following redirects or not as the test needs.</summary>
    HttpClient CreateClient(bool followRedirects);

    /// <summary>A client of a server of its own on the same database, run with this configuration on top.</summary>
    HttpClient CreateClientWith(IReadOnlyDictionary<string, string?> configuration);

    /// <summary>As above, with some of the server's services replaced (a mail sender that records what it is given, say).</summary>
    HttpClient CreateClientWith(IReadOnlyDictionary<string, string?> configuration, Action<IServiceCollection> services);

    /// <summary>
    /// A browser of a server of its own on the same database, run in another environment (<c>Production</c>, as an
    /// installation runs) and reached over https, as such a server requires.
    /// </summary>
    HttpClient CreateClientIn(string environment, IReadOnlyDictionary<string, string?>? configuration = null, Action<IServiceCollection>? services = null);

    IServiceProvider Services { get; }

    /// <summary>The connection string of a database of its own, on the same server, that nothing has made yet.</summary>
    string EmptyDatabase();
}

public abstract class ServerFixture : IAsyncLifetime, IServerFixture
{
    private WebApplicationFactory<Program>? _factory;

    /// <summary>A stand-in for the build of the sign-in screens, which the server serves.</summary>
    public string UiDirectory { get; } = Path.Combine(Path.GetTempPath(), $"authway-ui-{Guid.NewGuid():N}");

    protected abstract DatabaseProvider Provider { get; }

    protected abstract Task StartDatabaseAsync();

    protected abstract Task StopDatabaseAsync();

    protected abstract string ConnectionString { get; }

    public HttpClient Client => _factory!.CreateClient();

    public HttpClient CreateClient(bool followRedirects) =>
        _factory!.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = followRedirects, HandleCookies = true });

    public HttpClient CreateClientWith(IReadOnlyDictionary<string, string?> configuration) =>
        _factory!
            .WithWebHostBuilder(builder => builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(configuration)))
            .CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });

    public HttpClient CreateClientWith(IReadOnlyDictionary<string, string?> configuration, Action<IServiceCollection> services) =>
        _factory!
            .WithWebHostBuilder(builder =>
            {
                builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(configuration));
                builder.ConfigureServices(services);
            })
            .CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });

    public HttpClient CreateClientIn(string environment, IReadOnlyDictionary<string, string?>? configuration = null, Action<IServiceCollection>? services = null) =>
        _factory!
            .WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment(environment);
                // There from the first line of the program, as an installation's settings are, and over the fixture's own.
                foreach (var (name, value) in configuration ?? new Dictionary<string, string?>())
                {
                    builder.UseSetting(name, value);
                }

                builder.ConfigureAppConfiguration((_, config) => config.AddInMemoryCollection(configuration ?? new Dictionary<string, string?>()));
                builder.ConfigureServices(services ?? (_ => { }));
            })
            .CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true, BaseAddress = new Uri("https://localhost") });

    public IServiceProvider Services => _factory!.Services;

    public string EmptyDatabase() =>
        new System.Data.Common.DbConnectionStringBuilder { ConnectionString = ConnectionString, ["Database"] = $"empty{Guid.NewGuid():N}" }.ConnectionString;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(Path.Combine(UiDirectory, "assets"));
        await File.WriteAllTextAsync(Path.Combine(UiDirectory, "index.html"), "<!doctype html><title>sign-in screens</title>");
        await File.WriteAllTextAsync(Path.Combine(UiDirectory, "assets", "app.js"), "console.log('screen');");
        await StartDatabaseAsync();
        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Development");
            builder.ConfigureAppConfiguration((_, configuration) => configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Authway:Database:Provider"] = Provider.ToString(),
                ["ConnectionStrings:Authway"] = ConnectionString,
                ["Authway:Ui:Directory"] = UiDirectory,
                // Every test of the settings page is one and the same installation's tries.
                ["Authway:Limits:MailTriesPer15Minutes"] = "1000",
                ["Authway:Limits:SignInPerMinute"] = "5000",
            }));
        });
        // The server creates the schema it runs on when it starts.
        using var scope = _factory.Services.CreateScope();
        await Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions.MigrateAsync(scope.ServiceProvider.GetRequiredService<AuthwayDbContext>().Database);
    }

    public async Task DisposeAsync()
    {
        if (_factory is not null)
        {
            await _factory.DisposeAsync();
        }

        await StopDatabaseAsync();
        Directory.Delete(UiDirectory, recursive: true);
    }
}

public sealed class PostgresServerFixture : ServerFixture
{
    private readonly PostgreSqlContainer _container = new PostgreSqlBuilder("postgres:17-alpine").Build();

    protected override DatabaseProvider Provider => DatabaseProvider.PostgreSql;

    protected override string ConnectionString => _container.GetConnectionString();

    protected override Task StartDatabaseAsync() => _container.StartAsync();

    protected override Task StopDatabaseAsync() => _container.DisposeAsync().AsTask();
}

public sealed class SqlServerServerFixture : ServerFixture
{
    private readonly MsSqlContainer _container = new MsSqlBuilder("mcr.microsoft.com/mssql/server:2022-latest").Build();

    protected override DatabaseProvider Provider => DatabaseProvider.SqlServer;

    protected override string ConnectionString => _container.GetConnectionString();

    protected override Task StartDatabaseAsync() => _container.StartAsync();

    protected override Task StopDatabaseAsync() => _container.DisposeAsync().AsTask();
}
