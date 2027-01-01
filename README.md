# Authway.NET

Single-tenant OpenID Connect identity provider on ASP.NET Core — the .NET edition of Authway. It serves the
same contract as the Go edition (`packages/contract/openapi.yaml`) and is held to it by the same conformance
suite (`packages/conformance`), which is implementation-neutral: it talks to the public surfaces only.

## Building

The server builds inside the Authway repository: the messages it mails are the files of `packages/mail`, which
are built into it, and the build looks for them at `../../../../packages/mail/` from `src/Authway.Server`.
Anywhere else, say where they are: `dotnet build -p:AuthwayMailDir=<path to packages/mail/>`.

```bash
dotnet build
dotnet test       # runs against PostgreSQL and SQL Server in containers
```

## Running

The server reads its settings from configuration (environment variables use `__` for `:`).

| Setting | What it is |
|---|---|
| `ConnectionStrings:Authway` | The database. Required. |
| `Authway:Database:Provider` | `PostgreSql` (default) or `SqlServer`. |
| `Authway:Database:MigrateOnStart` | Apply migrations when the server starts (default `true`). |
| `Authway:Admin:ApiKey` | The administration key, sent as a bearer token to `/api/v1/*` administration calls. Without it nothing is administered (`503 admin_api_not_configured`). |
| `Authway:Ui:Directory` | The build of the sign-in screens, served from the same address. |
| `Authway:Ui:BaseUrl` | The address of the sign-in screens when it is not the one the server is asked at; emailed links point at it. Outside development it must be set for the verification and password-reset mails to be sent: a link never goes to the address a request names. |
| `Authway:Mail:Smtp:Host`, `Port`, `User`, `Password`, `Tls` | The mail server. With `Tls` the connection is encrypted: from the first byte at port 465, by STARTTLS at any other. The server signs in with `PLAIN` or `LOGIN`. An administrator of the company can choose another mail server, or none, on the settings page, and what they chose wins. Without a host no mail is sent, and a call that wants mail says so; an invitation is then answered with its link (`accept_url`, shown once in the console) for the administrator to hand over. |
| `Authway:Mail:From` | The sender's address. |
| `Authway:Signup:Domains` | The company's email domains, separated by commas (`example.com,example.co.kr`). A person with an address in one signs up by themselves: they ask for a link at the sign-in screen, and following it proves the address and asks for a password. Nobody has to approve it unless an administrator turns `signup_approval` to `admin`: the link then asks for a name only, and an administrator or a people manager approves or refuses each person ([how](https://github.com/iyulab/Authway/blob/main/docs/FEATURES.md#approving-who-signs-up)). To keep a person out, suspend the account rather than delete it, as they could sign up again. Everyone else is invited by an administrator, as is everyone when no domain is named or the installation sends no mail. An administrator can change this in the console (`allowed_domains`, `signup_mode`, `signup_approval`, `invite_scope` of the tenant's settings; `signup_contact` names whom to ask for an invitation where nobody signs up by themselves). There is no sign-in with outside providers. |
| `Authway:Limits:SignInPerMinute` | How often one address may answer a sign-in, and give wrong credentials of a client where an application asks with its own, in a minute (default 60). |
| `Authway:Limits:MailRequestsPer15Minutes` | How often one address may ask for a verification or password-reset message (default 20). An account is also sent at most three of a kind in 15 minutes, whoever asks. |
| `Authway:Limits:InvitationsPerHour` | How many invitations one address may send or resend in an hour from the people page (default 100). |
| `Authway:Limits:MailTriesPer15Minutes` | How often the settings page may have the server try a mail server in 15 minutes (default 10). |
| `Authway:TestAccounts:Enabled` | `true` offers [accounts for trying applications](https://github.com/iyulab/Authway/blob/main/docs/api/test-accounts.md) on the sign-in screen: anyone who reaches it can choose one, without a password. Default `false`. Only for the environments `Development` and `Staging` (`ASPNETCORE_ENVIRONMENT`); in any other the server does not start with it. |
| `Authway:Proxy:ForwardedHeaders` | `true` when a reverse proxy that ends TLS (IIS, a load balancer, an ingress) sits in front: the server then takes the address the person used from `X-Forwarded-Proto`, `-Host` and `-For`, so the issuer and the redirects name that address and the server answers over the https the person used. Default `false`. |
| `Authway:Proxy:KnownProxies`, `Authway:Proxy:KnownNetworks` | The proxies to believe, as addresses and as networks (`10.0.0.0/8`). Anyone can send those headers, so they are read only from these; with neither list, only a proxy on the same machine is believed. |
| `Authway:Proxy:HttpsPort` | The port people reach the server at over https, where a browser that came over plain http is sent. Default `443`. Outside development a page asked for over plain http is sent to https, and https answers carry HSTS; the API, the protocol endpoints and `/health` are not redirected (a backend or a probe may call them at an internal http address). |
| `Authway:Keys:Certificate:File`, `Authway:Keys:Certificate:Password` | A certificate with its RSA private key (PKCS #12, `.pfx`) that the keys in the database are protected with ([below](#the-servers-keys)). Without one, whoever can read the database can read them. |
| `Authway:Keys:Certificate:Thumbprint` | The same, for a certificate in the personal store of the server's account or of the machine, instead of a file. |
| `Authway:Keys:PreviousCertificates:0:File`, `Password` or `Thumbprint` | The certificate that was replaced, for the first start with the new one. |
| `Authway:Audit:RetentionDays` | How long audit entries are kept (default 365, at least 30); the ones past it are removed once a day. |

Records of tokens and grants that have ended are removed once a day as well, 14 days after they were made at the
earliest; nothing has to be scheduled on the database.

An installation is one tenant. What it does not offer is said by `GET /api/v1/capabilities`, and a call for
something it does not offer is refused with the code the contract names.

## Administrators

The company that runs the installation changes its name, its mail, how new people get in and who the administrators
are by itself, on the page `/settings` of the sign-in screens ([what it
decides](https://github.com/iyulab/Authway/blob/main/docs/api/account.md#the-settings-of-an-installation)). Name the
first administrator with the administration key once they have an account, and another one the same way should none of
them be able to sign in:

```bash
curl -X PUT "$AUTHWAY/api/v1/users/$ID" -H "Authorization: Bearer $ADMIN_KEY" \
  -H "Content-Type: application/json" -d '{"administrator": true}'
```

The password of a mail server entered there is stored encrypted with [the server's keys](#the-servers-keys). When those
keys are made anew it cannot be read any more: no mail is sent until an administrator enters it again.

## Hosting

In a container: the Authway repository builds an image of the server and its sign-in screens
(`deploy/dotnet/Dockerfile`, released as `ghcr.io/iyulab/authway-dotnet`); its `deploy/dotnet/README.md` says how
to run it.

`dotnet publish src/Authway.Server -c Release` writes the server and a `web.config` that runs it inside IIS
(`hostingModel="inprocess"`, ASP.NET Core Module; an IIS installation has not been exercised in this
repository's tests). Behind a proxy that ends TLS and forwards to the server — a load balancer, an ingress,
nginx — set
`Authway:Proxy:ForwardedHeaders` and name the proxies (see above).

The server runs as a Windows Service: started by the service control manager it speaks the service control
protocol, takes the directory of its files as the content root (so `appsettings.json` next to it is read) and
logs to the event log; started any other way it behaves as before. Publish it and register the published
executable, for example `sc.exe create Authway binPath= "C:\Authway\Authway.Server.exe" start= auto` — the
service name is `Authway`. Give the service its settings as machine environment variables or in
`appsettings.Production.json` next to the executable. A service installation has not been exercised in this
repository's tests.

Outside development, set `Authway:Ui:BaseUrl` to the address people open the sign-in screens at: the links mailed to
them (an invitation, a verification, a password reset, the undo of a changed address) are made from it, and without it
none is mailed. People change the address of their account only where the server sends mail (`Authway:Mail`) and knows
this address: the new mailbox is proved by a code, and the old one is told.

### The server's keys

The keys the server signs tokens with and encrypts authorization codes and refresh tokens with are made the first
time it runs and kept in its database (`server_keys`), protected by ASP.NET Core's data protection key ring, which is
kept in the same database (`data_protection_keys`). Every server on the database uses the same keys, and a restart
keeps the tokens already issued; there is nothing to configure. Whoever can read the database, or a backup of it, can
then read the keys and sign tokens as this server.

Name a certificate (`Authway:Keys:Certificate`) to separate the two: the key ring is stored encrypted for it, and the
database alone no longer gives the keys away.

- **Any RSA certificate will do**, a self-signed one included; nobody else sees it. It goes on working after its last
  day. Keep a copy of it, with its private key, apart from the database's backups: without it the keys cannot be read.
- **Naming one later** brings the keys already stored under it when the server starts, and they stay the same: nobody
  is signed out. A backup made before still holds them as they were — remove it, or make new keys (below).
- **Several servers on one database** need the same setting: stop them all, then start them with it.
- **To replace it**, name the new one as `Certificate` and the old one under `PreviousCertificates` for one start; the
  old one can be removed afterwards.
- **A server without the certificate its keys are under does not start**, and names the certificate it needs.
- **To make new keys**, when someone may have read them or the certificate is lost: stop the server, delete the rows of
  `server_keys` and `data_protection_keys`, and start it. Everyone signs in again, the tokens issued before stop
  working, mailed links go on working, and applications that keep the published keys must read them anew.

## Conformance

Start the server and an SMTP capture service (MailHog), then run the suite from `packages/conformance` with
`CONFORMANCE_ISSUER`, `CONFORMANCE_API`, `CONFORMANCE_ADMIN_KEY` and `CONFORMANCE_MAIL_API` set; its
`README.md` describes what a provider must offer to be run against. Scenarios that need more than this
installation has (several tenants, other sign-in providers) read the capabilities and are skipped. The suite signs in and accepts invitations much faster than a person does, so run the server with `Authway:Limits:SignInPerMinute` and `Authway:Limits:MailRequestsPer15Minutes` raised (a few thousand) for it.
