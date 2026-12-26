# RemoteDWatchdog developer guide

RemoteDWatchdog runs on Windows. The service reads event logs and manages Windows Firewall rules. The dashboard reads the state saved by the service, so monitoring continues when the dashboard closes.

## Build and test

Install the .NET 10 SDK on Windows. In Visual Studio, open `RemoteDWatchdog.sln` with the **.NET desktop development** workload. You can also use PowerShell in the project folder.

```powershell
dotnet build RemoteDWatchdog.sln -c Release
dotnet run --project tests/RemoteDWatchdog.Core.Tests -c Release
```

The solution has three parts.

| Project | Role |
| --- | --- |
| RemoteDWatchdog.Core | Stores settings and state, matches events and counts failures for each service. |
| RemoteDWatchdog.Service | Reads Windows logs, finds SQL Server instances and adds or removes firewall rules. |
| RemoteDWatchdog.Dashboard | Shows active blocks and the ten most recent events. It also lets users change settings and install updates. |

## Publish

Run `.\scripts\Publish-Portable.ps1` to build `artifacts\RemoteDWatchdog.exe` for Windows x64. The script packages the service and dashboard together and checks the package. Users need the .NET 10 Desktop Runtime for Windows x64.

When a user runs the file as an administrator, the launcher installs or updates the service. It opens the dashboard after the service reports that it is running. An older RdpGuard installation keeps its service ID, settings and active blocks.

### Publish separate executables

Run `.\scripts\Publish.ps1` to build a service and a dashboard that include the .NET runtime. The default output folders are `artifacts\win-x64\Service` and `artifacts\win-x64\Dashboard`. Use `-Runtime win-arm64` for Windows on ARM64.

## Behavior

The service checks the event logs about every five seconds. Each scan includes a short part of the previous scan to catch late events. The app records event IDs and times to avoid counting the same failure twice.

By default, the eleventh failure from one IP within the last 15 minutes starts a 24-hour block. RDP and each SQL Server instance have separate counts. The app saves the time when each block ends and removes expired rules after a restart. **Unblock all** resets both services and removes only the rules that RemoteDWatchdog manages.

### RDP

Windows Security event `4625` must report a wrong password (`0xC000006A`) or an unknown account (`0xC0000064`) for a failure to count. The app also shows successful RDP sign-ins from event `4624`.

For remote interactive sign-ins, Windows can identify the source IP directly. For network sign-ins, the app checks whether the IP and source port match an RDP connection. If a failed sign-in has no source port, the app checks two other signals.

1. An RDP event `140` from the same IP within 10 milliseconds can confirm the failure.
2. For a wrong password or unknown account, the app can also use one RDP connection from the same IP in the previous second. The connection must be unused, and there must be only one match.

If the app cannot link a network sign-in to RDP, it skips the event. An RDP rule blocks incoming TCP and UDP traffic on the configured RDP port.

## SQL Server

The service checks for installed SQL Server database engines every minute. It reads the path to `sqlservr.exe` from each Windows service registration. If it finds no instances, it skips the SQL log query.

Windows Application event `18456` can mean several things. The app checks that the event came from an installed instance, then reads the login name, reason and client address as separate fields. It counts only a valid remote IP with the English reason “Password did not match that for the login provided.” It skips translated messages and other failure reasons. See [Microsoft's guide to error 18456](https://learn.microsoft.com/en-us/sql/relational-databases/errors-events/mssqlserver-18456-database-engine-error).

Each IP can make ten failed attempts per instance across all SQL login names. The next failure in the time window starts a block. The Windows Firewall rule covers all incoming TCP connections from that IP to the affected SQL Server executable. This includes dynamic ports and any other TCP endpoints that use the same executable. Named pipes are outside this rule.

## IP country data

The dashboard uses a local copy of DB-IP Country Lite from November 2026. If the file is missing or the address has no entry, the dashboard shows `Unknown`.

To update the database, download a newer monthly file from [DB-IP](https://db-ip.com/db/lite.php), replace `src/RemoteDWatchdog.Dashboard/dbip-country-lite.mmdb`, update the data notices and publish a new build. The data uses the [CC BY 4.0 license](https://creativecommons.org/licenses/by/4.0/).
