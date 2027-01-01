using OpenIddict.Abstractions;

namespace Authway.Server;

/// <summary>
/// Removes the records of tokens that have expired or were taken back, and of grants that have ended, once when the
/// server has started and then every day. They are kept for <see cref="Kept"/> from when they were made, so that a
/// refresh token used twice is still recognized and a grant being made has the time to get its tokens.
/// </summary>
internal sealed partial class GrantCare(IServiceScopeFactory scopes, TimeProvider time, ILogger<GrantCare> logger) : BackgroundService
{
    internal static readonly TimeSpan Kept = TimeSpan.FromDays(14);

    private static readonly TimeSpan Every = TimeSpan.FromDays(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            // Not while the server is still starting: the schema is brought up to date first.
            await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken);
            using var timer = new PeriodicTimer(Every);
            do
            {
                await RemoveAsync(stoppingToken);
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException)
        {
            // The server is stopping.
        }
    }

    private async Task RemoveAsync(CancellationToken cancellationToken)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var (tokens, grants) = await RemoveAsync(
                scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>(),
                scope.ServiceProvider.GetRequiredService<IOpenIddictAuthorizationManager>(),
                time.GetUtcNow() - Kept,
                cancellationToken);
            if (tokens > 0 || grants > 0)
            {
                Removed(logger, tokens, grants);
            }
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            RemoveFailed(logger, exception);
        }
    }

    /// <summary>Removes what was made before and is of no more use. The tokens go first: a grant ends with its last one.</summary>
    internal static async Task<(long Tokens, long Grants)> RemoveAsync(
        IOpenIddictTokenManager tokens, IOpenIddictAuthorizationManager authorizations, DateTimeOffset before, CancellationToken cancellationToken)
    {
        var ended = await tokens.PruneAsync(before, cancellationToken);
        return (ended, await authorizations.PruneAsync(before, cancellationToken));
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Records removed of {Tokens} ended tokens and {Grants} ended grants")]
    private static partial void Removed(ILogger logger, long tokens, long grants);

    [LoggerMessage(Level = LogLevel.Error, Message = "The records of ended tokens and grants could not be removed")]
    private static partial void RemoveFailed(ILogger logger, Exception exception);
}
