using Authway.Server.Mail;

namespace Authway.Server.Tests;

/// <summary>How often one account is told of a change in how it signs in.</summary>
public class NoticeLimitTests
{
    private static readonly DateTimeOffset Start = new(2026, 11, 18, 10, 0, 0, TimeSpan.Zero);

    [Fact]
    public void OneAccount_IsToldOfAtMostTheLimitInAnHour()
    {
        var limit = new NoticeLimit();
        var account = Guid.NewGuid();

        var allowed = Enumerable.Range(0, NoticeLimit.PerAccountPerHour + 5).Count(i => limit.Allow(account, Start.AddMinutes(i)));

        Assert.Equal(NoticeLimit.PerAccountPerHour, allowed);
    }

    [Fact]
    public void AnotherAccount_HasACountOfItsOwn()
    {
        var limit = new NoticeLimit();
        var account = Guid.NewGuid();
        for (var i = 0; i < NoticeLimit.PerAccountPerHour; i++)
        {
            Assert.True(limit.Allow(account, Start));
        }

        Assert.False(limit.Allow(account, Start));
        Assert.True(limit.Allow(Guid.NewGuid(), Start));
    }

    [Fact]
    public void WhenTheHourIsOver_TheAccountIsToldAgain()
    {
        var limit = new NoticeLimit();
        var account = Guid.NewGuid();
        for (var i = 0; i < NoticeLimit.PerAccountPerHour; i++)
        {
            limit.Allow(account, Start);
        }

        Assert.False(limit.Allow(account, Start.AddMinutes(59)));
        Assert.True(limit.Allow(account, Start.AddHours(1)));
    }
}
