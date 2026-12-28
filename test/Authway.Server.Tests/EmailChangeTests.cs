using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Authway.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Authway.Server.Tests;

/// <summary>
/// A person moves their account to another address with the code that address got; the old one is held for a week and can
/// undo it. An administrator only proposes an address. What the shared conformance scenarios show end to end is not
/// repeated: these are the rules behind them, on both databases.
/// </summary>
public abstract partial class ServerTests
{
    private static readonly Uri OwnEmailChange = new("/api/v1/users/email-change", UriKind.Relative);
    private static readonly Uri ConfirmEmailChange = new("/api/v1/users/email-change/confirm", UriKind.Relative);
    private static readonly Uri UndoEmailChange = new("/api/v1/email-changes/undo", UriKind.Relative);

    private static Uri EmailChangeOf(string id) => new($"/api/v1/users/{id}/email-change", UriKind.Relative);

    private static string AnotherAddress() => $"moved-{Guid.NewGuid():N}@example.test";

    /// <summary>A person whose address is proved, on the account screen of an installation whose mail is recorded.</summary>
    private sealed class Mover(HttpClient admin, MailRecorder mail, string application, string address, string id, string token)
    {
        public HttpClient Admin => admin;

        public MailRecorder Mail => mail;

        public string Application => application;

        public string Address => address;

        public string Id => id;

        public async Task<HttpResponseMessage> AsAsync(HttpMethod method, Uri uri, object? body = null)
        {
            using var request = new HttpRequestMessage(method, uri) { Content = body is null ? null : JsonContent.Create(body) };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            return await admin.SendAsync(request);
        }

        public Task<HttpResponseMessage> StartAsync(string to) => AsAsync(HttpMethod.Post, OwnEmailChange, new { email = to });

        public Task<HttpResponseMessage> ConfirmAsync(string code) => AsAsync(HttpMethod.Post, ConfirmEmailChange, new { code });

        public Task<HttpResponseMessage> ProposeAsync(string to) => admin.PostAsJsonAsync(EmailChangeOf(id), new { email = to });

        /// <summary>The latest mail the address got that holds this.</summary>
        public async Task<string> MailedToAsync(string to, string holding)
        {
            for (var waited = 0; waited < 100; waited++)
            {
                if (MailRecorder.SentByAny.LastOrDefault(m => m.Recipient == to && m.Message.Text.Contains(holding, StringComparison.Ordinal)) is { Recipient: not null } found)
                {
                    return found.Message.Text;
                }

                await Task.Delay(50);
            }

            throw new InvalidOperationException($"{to} was not mailed «{holding}»: {string.Join("; ", mail.Sent.Select(m => $"{m.Recipient} {m.Message.Subject}"))}");
        }

        public async Task<string> CodeAsync(string to) =>
            Regex.Match(await MailedToAsync(to, "Confirm your new address"), @"\b[B-Z]{4}-[B-Z]{4}\b", RegexOptions.None, TimeSpan.FromSeconds(1)).Value;

        public async Task<string> UndoTokenAsync(string from) =>
            Uri.UnescapeDataString(Regex.Match(await MailedToAsync(from, "/undo-email-change"), @"/undo-email-change\?token=(\S+)", RegexOptions.None, TimeSpan.FromSeconds(1)).Groups[1].Value);

        public async Task MoveAsync(string to)
        {
            var asked = await StartAsync(to);
            Assert.True(asked.StatusCode == HttpStatusCode.OK, await asked.Content.ReadAsStringAsync());
            var moved = await ConfirmAsync(await CodeAsync(to));
            Assert.True(moved.StatusCode == HttpStatusCode.OK, await moved.Content.ReadAsStringAsync());
        }
    }

    private async Task<Mover> MoverAsync(bool proved = true)
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        await WithDatabaseAsync(db => db.Users.Where(u => u.Email == address).ExecuteUpdateAsync(set => set.SetProperty(u => u.EmailConfirmed, proved)));
        var mail = new MailRecorder();
        return new Mover(AdminClientRecording(mail), mail, application, address, await PersonIdAsync(address), await AccountScreenTokenAsync(application, address));
    }

    private async Task<T> WithDatabaseAsync<T>(Func<AuthwayDbContext, Task<T>> work)
    {
        using var scope = server.Services.CreateScope();
        return await work(scope.ServiceProvider.GetRequiredService<AuthwayDbContext>());
    }

    /// <summary>Lets people choose an address while the test runs.</summary>
    private async Task WhilePeopleMayChooseAsync(Func<Task> test)
    {
        var admin = AdminClient(AdminKey);
        Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync(TheTenant, new { settings = new { email_change = "on" } })).StatusCode);
        try
        {
            await test();
        }
        finally
        {
            await admin.PutAsJsonAsync(TheTenant, new { settings = new { email_change = "off" } });
        }
    }

    private async Task<IdentityResult> CreateAccountAsync(string address)
    {
        using var scope = server.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>().CreateAsync(new ApplicationUser { UserName = address, Email = address }, Password);
    }

    [Fact]
    public async Task EmailChange_IsOfferedOnlyWhereMailIsSent()
    {
        var capabilities = new Uri("/api/v1/capabilities", UriKind.Relative);
        Assert.False((await BodyOfAsync(await server.Client.GetAsync(capabilities))).GetProperty("email_change").GetBoolean());
        Assert.True((await BodyOfAsync(await AdminClientRecording(new MailRecorder()).GetAsync(capabilities))).GetProperty("email_change").GetBoolean());

        var (application, address) = await RegisterApplicationAndPersonAsync();
        var token = await AccountScreenTokenAsync(application, address);
        await AssertRefusedAsync(await AsAsync(token, HttpMethod.Get, OwnEmailChange), HttpStatusCode.NotFound, "email_change_unavailable");
        await AssertRefusedAsync(await AdminClient(AdminKey).GetAsync(EmailChangeOf(await PersonIdAsync(address))), HttpStatusCode.NotFound, "email_change_unavailable");
    }

    [Fact]
    public async Task EmailChange_TheSettingIsOffOrOn()
    {
        var admin = AdminClient(AdminKey);
        async Task<string?> KeptAsync() => (await BodyOfAsync(await admin.GetAsync(TheTenant))).GetProperty("settings").GetProperty("email_change").GetString();
        Assert.Equal("off", await KeptAsync());
        await WhilePeopleMayChooseAsync(async () => Assert.Equal("on", await KeptAsync()));
        Assert.Equal("off", await KeptAsync());
        await AssertRefusedAsync(await admin.PutAsJsonAsync(TheTenant, new { settings = new { email_change = "yes" } }), HttpStatusCode.BadRequest, "invalid_request", "settings.email_change");
        await AssertRefusedAsync(await admin.PutAsJsonAsync(TheTenant, new { settings = new { email_change = true } }), HttpStatusCode.BadRequest, "invalid_request", "settings.email_change");
    }

    [Fact]
    public Task EmailChange_TheOldAddressIsHeld_FromEveryWayToAnAccount() => WhilePeopleMayChooseAsync(async () =>
    {
        var person = await MoverAsync();
        var to = AnotherAddress();
        Assert.Equal(HttpStatusCode.Created, (await person.Admin.PostAsJsonAsync(Invitations, new { email = to })).StatusCode);
        await person.MoveAsync(to);

        // What waited for someone to come in with the new address is over: they are in.
        Assert.Equal(Invitation.Accepted, await WithDatabaseAsync(db => db.Invitations.Where(i => i.Email == to).Select(i => i.Status).SingleAsync()));
        Assert.Equal(HttpStatusCode.Unauthorized, (await person.AsAsync(HttpMethod.Get, OwnEmailChange)).StatusCode);

        await AssertRefusedAsync(await person.Admin.PostAsJsonAsync(Invitations, new { email = person.Address.ToUpperInvariant() }), HttpStatusCode.Conflict, "address_held", "email");
        await AssertRefusedAsync(await person.Admin.PostAsJsonAsync(new Uri("/api/v1/users", UriKind.Relative), new { email = person.Address, name = "Stranger" }), HttpStatusCode.Conflict, "address_held", "email");
        Assert.False((await CreateAccountAsync(person.Address)).Succeeded);
        await AssertRefusedAsync(await (await MoverAsync()).ProposeAsync(person.Address), HttpStatusCode.Conflict, "address_held", "email");
        await AssertRefusedAsync(
            await DescribeAsync(WithTestAccounts(), $"held-{Guid.NewGuid().ToString("N")[..8]}", new { name = "Held", email = person.Address }), HttpStatusCode.Conflict, "user_exists", "email");

        // Its week is over.
        await WithDatabaseAsync(db => db.HeldAddresses.Where(h => h.Email == person.Address).ExecuteUpdateAsync(set => set.SetProperty(h => h.HeldUntil, DateTimeOffset.UtcNow.AddMinutes(-1))));
        Assert.True((await CreateAccountAsync(person.Address)).Succeeded);
    });

    [Fact]
    public Task EmailChange_ACodeStopsAfterFiveWrongOnes_AndAnAccountGetsFive() => WhilePeopleMayChooseAsync(async () =>
    {
        var person = await MoverAsync();
        var to = AnotherAddress();
        Assert.Equal(HttpStatusCode.OK, (await person.StartAsync(to)).StatusCode);
        var code = await person.CodeAsync(to);
        for (var attempt = 0; attempt < 5; attempt++)
        {
            await AssertRefusedAsync(await person.ConfirmAsync(code == "BCDF-GHJK" ? "BCDF-GHJL" : "BCDF-GHJK"), HttpStatusCode.BadRequest, "invalid_code");
        }

        await AssertRefusedAsync(await person.ConfirmAsync(code), HttpStatusCode.Conflict, "no_email_change");
        for (var again = 1; again < 5; again++)
        {
            Assert.Equal(HttpStatusCode.OK, (await person.StartAsync(AnotherAddress())).StatusCode);
        }

        var refused = await person.StartAsync(AnotherAddress());
        await AssertRefusedAsync(refused, HttpStatusCode.TooManyRequests, "too_many_requests");
        Assert.Equal(900, (await BodyOfAsync(refused)).GetProperty("retry_after").GetInt32());
    });

    [Fact]
    public Task EmailChange_AnotherSignInNeitherSeesNorFinishesIt() => WhilePeopleMayChooseAsync(async () =>
    {
        var person = await MoverAsync();
        var to = AnotherAddress();
        Assert.Equal(HttpStatusCode.OK, (await person.StartAsync(to)).StatusCode);
        // Sign-ins are told apart by when they were, to the second.
        await Task.Delay(1100);
        var elsewhere = new Mover(person.Admin, person.Mail, person.Application, person.Address, person.Id, await AccountScreenTokenAsync(person.Application, person.Address));
        Assert.Equal(JsonValueKind.Null, (await BodyOfAsync(await elsewhere.AsAsync(HttpMethod.Get, OwnEmailChange))).GetProperty("pending").ValueKind);
        await AssertRefusedAsync(await elsewhere.ConfirmAsync(await person.CodeAsync(to)), HttpStatusCode.Conflict, "no_email_change");
        Assert.Equal(to, (await BodyOfAsync(await person.AsAsync(HttpMethod.Get, OwnEmailChange))).GetProperty("pending").GetProperty("email").GetString());
    });

    [Fact]
    public Task EmailChange_AnUnprovedAddressIsNotLeft() => WhilePeopleMayChooseAsync(async () =>
    {
        var person = await MoverAsync(proved: false);
        await AssertRefusedAsync(await person.StartAsync(AnotherAddress()), HttpStatusCode.Conflict, "address_unproved");
        await AssertRefusedAsync(await person.ProposeAsync(AnotherAddress()), HttpStatusCode.Conflict, "address_unproved");
    });

    [Fact]
    public Task EmailChange_UndoingTakesWhatWasAddedSinceOrShortlyBefore() => WhilePeopleMayChooseAsync(async () =>
    {
        var person = await MoverAsync();
        async Task PasskeyAsync(string address, byte mark, TimeSpan ago)
        {
            using var scope = server.Services.CreateScope();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var passkey = new UserPasskeyInfo([mark, .. Guid.NewGuid().ToByteArray()], [2, 4], DateTimeOffset.UtcNow - ago, 0, null, true, false, false, [1], [1]) { Name = $"{mark}" };
            Assert.True((await users.AddOrUpdatePasskeyAsync((await users.FindByEmailAsync(address))!, passkey)).Succeeded);
        }

        await PasskeyAsync(person.Address, 1, TimeSpan.FromDays(8));
        await PasskeyAsync(person.Address, 2, TimeSpan.FromHours(1));
        var to = AnotherAddress();
        await person.MoveAsync(to);
        await PasskeyAsync(to, 3, TimeSpan.Zero);
        var token = await person.UndoTokenAsync(person.Address);

        var undone = await BodyOfAsync(await person.Admin.PostAsJsonAsync(UndoEmailChange, new { token }));
        Assert.Equal(person.Address, undone.GetProperty("email").GetString());
        Assert.True(undone.GetProperty("reset_mailed").GetBoolean());
        await person.MailedToAsync(person.Address, "/reset-password");

        var id = Guid.Parse(person.Id);
        var account = await WithDatabaseAsync(db => db.Users.AsNoTracking().SingleAsync(u => u.Id == id));
        Assert.Equal((person.Address, person.Address, true, null), (account.Email, account.UserName, account.EmailConfirmed, account.PasswordHash));
        var left = await WithDatabaseAsync(db => db.Passkeys.AsNoTracking().Where(p => p.UserId == id).ToListAsync());
        Assert.Equal("1", Assert.Single(left).Data.Name);
        // The address it was moved to is anyone's again.
        Assert.True((await CreateAccountAsync(to)).Succeeded);
        await AssertRefusedAsync(await person.Admin.PostAsJsonAsync(UndoEmailChange, new { token }), HttpStatusCode.BadRequest, "invalid_token");
        await AssertRefusedAsync(await person.Admin.PostAsJsonAsync(UndoEmailChange, new { }), HttpStatusCode.BadRequest, "invalid_token");
    });

    [Fact]
    public Task EmailChange_AnOldAddressIsToldOnceItsMailGoesOut() => WhilePeopleMayChooseAsync(async () =>
    {
        var person = await MoverAsync();
        var to = AnotherAddress();
        Assert.Equal(HttpStatusCode.OK, (await person.StartAsync(to)).StatusCode);
        var code = await person.CodeAsync(to);
        person.Mail.Fails = true;
        Assert.Equal(HttpStatusCode.OK, (await person.ConfirmAsync(code)).StatusCode);

        Task<HeldAddress> HeldAsync() => WithDatabaseAsync(db => db.HeldAddresses.AsNoTracking().SingleAsync(h => h.Email == person.Address));
        for (var waited = 0; waited < 100 && (await HeldAsync()).TellAfter <= DateTimeOffset.UtcNow; waited++)
        {
            await Task.Delay(50);
        }

        var kept = await HeldAsync();
        Assert.True(kept.TellAfter > DateTimeOffset.UtcNow, "due again later");
        Assert.NotNull(kept.UndoToken);

        // Due again, and told with whatever mail there is by then.
        person.Mail.Fails = false;
        await WithDatabaseAsync(db => db.HeldAddresses.Where(h => h.Id == kept.Id).ExecuteUpdateAsync(set => set.SetProperty(h => h.TellAfter, DateTimeOffset.UtcNow)));
        await (await MoverSharingAsync(person)).MoveAsync(AnotherAddress());
        var token = await person.UndoTokenAsync(person.Address);
        for (var waited = 0; waited < 100 && (await HeldAsync()).TellAfter is not null; waited++)
        {
            await Task.Delay(50);
        }

        var told = await HeldAsync();
        Assert.Null(told.UndoToken);
        Assert.Null(told.TellAfter);
        Assert.Equal(HttpStatusCode.OK, (await person.Admin.PostAsJsonAsync(UndoEmailChange, new { token })).StatusCode);
    });

    /// <summary>Another person on the same installation, whose change has the server look for addresses to tell.</summary>
    private async Task<Mover> MoverSharingAsync(Mover with)
    {
        var (application, address) = await RegisterApplicationAndPersonAsync();
        await WithDatabaseAsync(db => db.Users.Where(u => u.Email == address).ExecuteUpdateAsync(set => set.SetProperty(u => u.EmailConfirmed, true)));
        return new Mover(with.Admin, with.Mail, application, address, await PersonIdAsync(address), await AccountScreenTokenAsync(application, address));
    }

    [Fact]
    public async Task EmailChange_AProposedOneHasNoUndo_AndItsOldAddressIsToldEvenWhenFreed()
    {
        var person = await MoverAsync();
        var to = AnotherAddress();
        Assert.Equal(HttpStatusCode.OK, (await person.ProposeAsync(AnotherAddress())).StatusCode);
        Assert.Equal(to, (await BodyOfAsync(await person.ProposeAsync(to))).GetProperty("proposed").GetProperty("email").GetString());
        // People may not choose an address here: the proposed one is all this person may move to.
        await AssertRefusedAsync(await person.StartAsync(AnotherAddress()), HttpStatusCode.Forbidden, "email_change_off");
        Assert.Equal(HttpStatusCode.OK, (await person.StartAsync(to)).StatusCode);
        var code = await person.CodeAsync(to);
        person.Mail.Fails = true;
        Assert.Equal(HttpStatusCode.OK, (await person.ConfirmAsync(code)).StatusCode);

        var held = Assert.Single((await BodyOfAsync(await person.Admin.GetAsync(EmailChangeOf(person.Id)))).GetProperty("held").EnumerateArray());
        Assert.False(held.GetProperty("undoable").GetBoolean());
        var free = new Uri($"/api/v1/users/{person.Id}/held-addresses/{held.GetProperty("id").GetString()}", UriKind.Relative);
        Assert.Equal(HttpStatusCode.NoContent, (await person.Admin.DeleteAsync(free)).StatusCode);
        await AssertRefusedAsync(await person.Admin.DeleteAsync(free), HttpStatusCode.NotFound, "not_found");
        Assert.True((await CreateAccountAsync(person.Address)).Succeeded);

        person.Mail.Fails = false;
        await WithDatabaseAsync(db => db.HeldAddresses.Where(h => h.Email == person.Address).ExecuteUpdateAsync(set => set.SetProperty(h => h.TellAfter, DateTimeOffset.UtcNow)));
        var next = await MoverSharingAsync(person);
        var there = AnotherAddress();
        Assert.Equal(HttpStatusCode.OK, (await next.ProposeAsync(there)).StatusCode);
        await next.MoveAsync(there);
        Assert.DoesNotContain("/undo-email-change", await person.MailedToAsync(person.Address, "The address of your account changed"), StringComparison.Ordinal);
    }

    /// <summary>Has the request wait for its turn to change the directory, and what else is done to the account come first.</summary>
    private Task<T> OvertakenAsync<T>(Func<Task<T>> request, string person, Action<ApplicationUser> first) => OvertakenAsync(request, async db =>
    {
        var id = Guid.Parse(person);
        first(await db.Users.SingleAsync(u => u.Id == id));
        await db.SaveChangesAsync();
    });

    /// <summary>Has the request wait for its turn to change the directory, and another change come first.</summary>
    private Task<T> OvertakenAsync<T>(Func<Task<T>> request, Func<AuthwayDbContext, Task> first) => WithDatabaseAsync(async db =>
    {
        await using var transaction = await db.Database.BeginTransactionAsync();
        await db.Settings.Where(s => s.Name == Setting.DirectoryLock).ExecuteUpdateAsync(set => set.SetProperty(s => s.Value, "true"));
        var answer = request();
        await Task.Delay(1500);
        await first(db);
        await transaction.CommitAsync();
        return await answer;
    });

    [Fact]
    public Task EmailChange_AConfirmationLetInBeforeThePasswordWasSetAgain_IsRefused() => WhilePeopleMayChooseAsync(async () =>
    {
        var person = await MoverAsync();
        var to = AnotherAddress();
        Assert.Equal(HttpStatusCode.OK, (await person.StartAsync(to)).StatusCode);
        var code = await person.CodeAsync(to);
        var answer = await OvertakenAsync(() => person.ConfirmAsync(code), person.Id, user => user.SecurityStamp = Guid.NewGuid().ToString());
        await AssertRefusedAsync(answer, HttpStatusCode.Conflict, "no_email_change");
        Assert.True(await WithDatabaseAsync(db => db.Users.AnyAsync(u => u.Email == person.Address)));
    });

    [Fact]
    public async Task EmailChange_NoLinkGoesToAnAddressTheAccountIsJustLeaving()
    {
        var person = await MoverAsync();
        var to = AnotherAddress();
        Task<HttpResponseMessage> AskAsync(string address) => person.Admin.PostAsJsonAsync(ForgotPassword, new { email = address });
        var asked = await OvertakenAsync(() => AskAsync(person.Address), person.Id, user =>
            (user.Email, user.NormalizedEmail, user.UserName, user.NormalizedUserName) = (to, to.ToUpperInvariant(), to, to.ToUpperInvariant()));
        Assert.True(asked.IsSuccessStatusCode);

        // Mails go out in the order they were asked for.
        Assert.True((await AskAsync(to)).IsSuccessStatusCode);
        await person.MailedToAsync(to, "/reset-password");
        Assert.DoesNotContain(MailRecorder.SentByAny, m => m.Recipient == person.Address && m.Message.Text.Contains("/reset-password", StringComparison.Ordinal));
        var id = Guid.Parse(person.Id);
        Assert.Equal(1, await WithDatabaseAsync(db => db.EmailTokens.CountAsync(t => t.UserId == id)));
    }

    [Fact]
    public async Task EmailChange_OfSeveralForOneAddress_OneGetsIt()
    {
        var movers = new[] { await MoverAsync(), await MoverAsync(), await MoverAsync() };
        var to = AnotherAddress();
        var codes = new List<string>();
        foreach (var mover in movers)
        {
            Assert.Equal(HttpStatusCode.OK, (await mover.ProposeAsync(to)).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await mover.StartAsync(to)).StatusCode);
            codes.Add(await mover.CodeAsync(to));
        }

        var answers = await Task.WhenAll(movers.Zip(codes, (mover, code) => mover.ConfirmAsync(code)));
        Assert.Single(answers, a => a.StatusCode == HttpStatusCode.OK);
        foreach (var refused in answers.Where(a => a.StatusCode != HttpStatusCode.OK))
        {
            await AssertRefusedAsync(refused, HttpStatusCode.Conflict, "address_taken");
        }

        // Whoever was refused keeps the address they had.
        var addresses = movers.Select(m => m.Address).ToArray();
        Assert.Equal(2, await WithDatabaseAsync(db => db.Users.CountAsync(u => addresses.Contains(u.Email!))));
    }

    [Fact]
    public async Task EmailChange_AHeldAddressGoesWithItsAccount()
    {
        var person = await MoverAsync();
        var to = AnotherAddress();
        Assert.Equal(HttpStatusCode.OK, (await person.ProposeAsync(to)).StatusCode);
        await person.MoveAsync(to);
        Assert.Equal(HttpStatusCode.OK, (await person.Admin.DeleteAsync(new Uri($"/api/v1/users/{person.Id}", UriKind.Relative))).StatusCode);
        Assert.True((await CreateAccountAsync(person.Address)).Succeeded);
    }
}
