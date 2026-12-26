# RemoteDWatchdog

RemoteDWatchdog is a free Windows app that blocks repeated failed sign-ins to **Remote Desktop (RDP)** and **SQL Server**. It uses Windows Firewall to block the source IP address for 24 hours. A Windows service keeps watch even when you close the dashboard.

[**Download for Windows x64**](https://github.com/ehsanvas/RemoteDWatchdog/releases/latest) · [Installation](#installation) · [Dashboard guide](#dashboard-guide) · [Settings](#settings) · [Troubleshooting](#troubleshooting)

![Dashboard with active blocks and recent sign-ins for RDP and SQL Server](docs/images/dashboard.png)

*The screenshots show version 1.2.0 with sample accounts and IP addresses. These example addresses have no country information.*

## When does the app block an IP?

By default, the **11th failed attempt in the last 15 minutes** starts a 24-hour block. The app counts each IP separately for RDP and for each SQL Server instance. An instance is a separate installation of the SQL Server database engine on the same computer.

| Service | What counts | What Windows Firewall blocks |
| --- | --- | --- |
| RDP | Wrong passwords and unknown usernames | Incoming TCP and UDP traffic from that IP on the RDP port |
| SQL Server | Wrong passwords for SQL logins | Incoming TCP traffic from that IP to the affected SQL Server program, even when its port changes |

For example, six RDP failures and five SQL failures from one IP do not trigger a block. If the same IP then reaches eleven SQL failures on one instance within the time window, the app blocks access to that instance. RDP keeps its own count.

People who share a public IP address also share its limit for each service. Windows Firewall must allow local rules for blocking to work.

## Installation

1. On the Windows x64 computer you want to protect, install the [Microsoft .NET 10 Desktop Runtime for Windows x64](https://dotnet.microsoft.com/en-us/download/dotnet/10.0).
2. Open the [latest release](https://github.com/ehsanvas/RemoteDWatchdog/releases/latest). Under **Assets**, download `RemoteDWatchdog-vX.Y.Z-win-x64.zip`, where `X.Y.Z` is the version number. The **Source code** files are for developers.
3. Extract the ZIP, run `RemoteDWatchdog.exe` and approve the Windows administrator prompt.
4. Check the status at the top of the dashboard. It shows the RDP port and the number of SQL Server instances the app found, if any.

On the first successful launch, the app creates desktop and Start menu shortcuts. The monitoring service starts automatically with Windows. An upgrade keeps your settings and active blocks.

### SQL Server setup

The app checks for installed SQL Server services once a minute. It supports default and named instances, including SQL Server Express. You do not need to enter a database password in RemoteDWatchdog.

SQL Server must record failed logins in the Windows **Application** log. To check a failure, open **Event Viewer → Windows Logs → Application** and look for event **18456** from your SQL Server instance.

This version counts an event only when it includes a remote IP address and the supported English message for a wrong password. It skips other causes, such as an unknown login or a server that accepts only Windows accounts. Translated messages are not supported yet. The SQL block covers TCP connections. It does not cover named pipes. See [SQL Server event details](README-DotNet.md#sql-server).

## Dashboard guide

### Monitoring status

The top left shows the RDP port, the number of SQL Server instances found and any monitoring errors. The top right shows the app version and available updates.

### Blocked IP addresses

The upper table shows each blocked IP, its country, the affected **Service** and the local time when the block ends. Under **Firewall**, `Installed` means the app has added the rule. `Pending` means the app has not confirmed the rule yet.

Select **Unblock all** and confirm to remove all blocks created by RemoteDWatchdog and reset the failure counts for both services. Other firewall rules stay in place.

### Last 10 sign-in events

The lower table shows the latest ten events across both services. Each row includes the local time, source IP, country, service, account and result. The table updates every **30 seconds**. Select **Refresh** to update it now.

- RDP results can include `Wrong password`, `Unknown account`, `Logon succeeded` and `Logon failed`. Only the first two count toward a block.
- SQL Server rows show the wrong-password events the app could identify.
- A network connection alone does not count as a sign-in. Attempts that Windows Firewall already blocked may never reach the service.

Double-click an address in **IP address** or **Source IP** to copy it. A short message above the table confirms the copy. If the clipboard is busy, try again.

The app looks up countries locally with DB-IP Country Lite. If it cannot find a country, it shows `Unknown` and continues monitoring.

## Settings

Choose **Settings** in the top menu or press **Alt+S**.

![Settings window with the RDP limit, shared time window and list of exempt IP addresses](docs/images/settings.png)

| Setting | Default | What it changes |
| --- | --- | --- |
| Allowed RDP failures | 10 | How many RDP failures one IP can make before the next failure starts a block. Enter 1 to 10,000. |
| Time window (minutes) | 15 | How far back the app looks when it counts failures for either service. Enter 1 to 1,440 minutes. |
| Exempt IPs | Empty | Addresses that the app should never block. Enter individual IPv4 or IPv6 addresses, separated by commas. |

The SQL Server limit stays at **10 allowed failures** per IP and instance. Changing the RDP limit has no effect on SQL Server. Both services use the same time window, exempt addresses and fixed 24-hour block period.

Select **Save** to apply your changes or **Cancel** to keep your old settings. The app accepts individual addresses only. When you exempt an IP, the service removes its blocks and clears its counts. Its sign-ins can still appear in the table.

## System tray and background service

Close the dashboard with **X** to hide it in the system tray. Double-click the tray icon or select **Open dashboard** from its menu to bring it back. **Exit dashboard** closes the interface. The service keeps running, and you can open the dashboard again from the Start menu or desktop.

## Updating the application

The dashboard checks GitHub when it opens and once an hour after that. To check now, select **Check for updates**. When a new version appears, select **Update**. The app downloads the ZIP and checks its size and SHA-256 checksum against the values on GitHub. The launcher then upgrades the service and opens the dashboard again.

You can also follow the [installation steps](#installation) to update manually. Users on version 1.0.0 need one manual upgrade. The built-in updater is available from version 1.1.0. Each release includes `SHA256SUMS.txt` if you want to check the download yourself.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| The app asks for .NET | Install the .NET 10 **Desktop** Runtime for Windows x64 and run the extracted app again. |
| The service stays offline | Open Windows Services and check that the monitoring service is running. Look for an error at the top of the dashboard. |
| An RDP attempt is missing | Select **Refresh**. Check that Windows records failed sign-ins and that the RDP operational log is on. The app skips network sign-ins it cannot link to RDP. |
| A SQL failure is missing | Check the instance count and the [SQL Server setup](#sql-server-setup). Event 18456 can have several causes. |
| An IP is still open after ten attempts | The default block starts on attempt 11. Check the service, time window, RDP limit and exempt addresses. |
| A rule stays pending | Check that the service can access Windows Firewall and that Group Policy allows local rules. |
| The country is unknown | The local database may have no entry for the address. See [country data](README-DotNet.md#ip-country-data) for update steps. |
| The update check fails | Check access to GitHub or download the latest release manually. |

## Build from source

Install the [.NET 10 SDK](https://dotnet.microsoft.com/en-us/download/dotnet/10.0) on Windows. Run these commands from the project folder.

```powershell
dotnet build RemoteDWatchdog.sln -c Release
dotnet run --project tests/RemoteDWatchdog.Core.Tests -c Release
.\scripts\Publish-Portable.ps1
```

The build creates `artifacts\RemoteDWatchdog.exe`. The [developer guide](README-DotNet.md) explains how the app identifies sign-ins and manages firewall rules.

## License and credits

The source code uses the [MIT license](LICENSE). [DB-IP](https://db-ip.com/db/lite.php) provides the country data under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). See [country data and software notices](src/RemoteDWatchdog.Dashboard/CountryDataNotices.txt) for details.
