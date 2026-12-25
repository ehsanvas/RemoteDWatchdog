# RemoteDWatchdog for .NET

Open **RemoteDWatchdog.sln** in Visual Studio with the .NET desktop development
workload and .NET 10 SDK, or build from a terminal on Windows.

    dotnet build RemoteDWatchdog.sln

The solution has three projects:

- **RemoteDWatchdog.Core** defines settings and persisted state, correlates RDP and
  Security events, and counts invalid RDP credentials per source IP.
- **RemoteDWatchdog.Service** is a Windows Service. It reads Windows event logs,
  synchronizes Windows Firewall, and removes expired blocks.
- **RemoteDWatchdog.Dashboard** is a WinForms administrator app for settings,
  the list of active blocks, and the last ten observed RDP requests.

## Publish

On x64 Windows with the .NET 10 Desktop Runtime, open the portable
`RemoteDWatchdog.exe` and approve the administrator prompt. It updates the
existing service, or creates the service if absent. It starts the embedded
dashboard after the updated service reports healthy monitoring. An existing
RdpGuard service keeps its service ID, settings, and managed blocks.

Build the portable file from the solution root with the .NET 10 SDK:

    .\scripts\Publish-Portable.ps1

The output is `artifacts\RemoteDWatchdog.exe`.

### Publish separate executables

Publish from the solution root on a Windows development machine:

    .\scripts\Publish.ps1

Use `-Runtime win-arm64` for ARM64. The default publish writes self-contained
service and dashboard binaries to `artifacts\win-x64\Service` and
`artifacts\win-x64\Dashboard`.

## Behavior

The 11th invalid-credential attempt from the same IP in a rolling 15-minute window starts a
24-hour block by default. The threshold and window are editable. The optional
exempt IP list accepts exact IPv4 and IPv6 addresses. A block covers TCP and UDP
on the configured Windows RDP listener port. The service persists expiration
times and removes overdue rules when it starts. Unblock all clears only this
edition's rules and resets attempt counters.

Windows Security 4625 must explicitly report a wrong password (0xC000006A) or an unknown account (0xC0000064).
Remote interactive events can be identified by their source IP. For a network
logon such as NLA, the service correlates source IP and port with an RDP TCP
event. When Windows omits the source port on a failed logon, the service can
correlate it with an RDP credential failure (event 140) from the same IP within
10 milliseconds. For a wrong password or unknown account with a missing source port, a single unclaimed RDP TCP connection from the same IP within the preceding second also qualifies. Ambiguous or older connections are not used for this fallback. The dashboard shows the last ten correlated RDP sign-in
events. Connections already rejected by the firewall cannot reach the listener. Group policy must allow local
firewall rules. An IP visible to the host may be shared by multiple clients.



## IP country data

The dashboard looks up countries locally with DB-IP Country Lite (November 2026).
If the database or country is unavailable, it displays Unknown. The bundled
dataset is CC BY 4.0. To refresh it, replace the dashboard project's
dbip-country-lite.mmdb with a newer monthly snapshot and republish.

https://db-ip.com/db/lite.php

## SQL Server

The monitor discovers default and named SQL Server Database Engine services via their registered sqlservr.exe paths. With no detected instances it skips the Application log query. Discovery repeats every minute. A missing SQL log does not stop RDP event processing.

Application event 18456 has several causes. This implementation checks the registered provider, then reads the three separate event data fields for login, reason and client. It accepts the English reason “Password did not match that for the login provided.” with a valid remote client address. Other causes and unsupported message formats are skipped. See [Microsoft’s 18456 reference](https://learn.microsoft.com/en-us/sql/relational-databases/errors-events/mssqlserver-18456-database-engine-error).

Each instance has its own per-IP counters across all SQL login names. The eleventh failure inside the configured window (15 minutes by default) creates a 24-hour Windows Firewall rule for inbound TCP to the instance executable. This covers dynamic ports and other TCP endpoints of that executable. SQL and RDP counters and rules are independent. Shared exemptions and Unblock all apply to both. The dashboard combines their latest ten events and identifies the service in each row.
