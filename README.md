# RemoteDWatchdog

**An open-source RDP and SQL Server sign-in monitor for Windows, with automatic IP blocking and a system tray dashboard.**

RemoteDWatchdog watches Windows sign-in events, counts invalid RDP credentials and SQL Server password failures separately per source IP, and uses Windows Firewall to block repeated attempts. A background Windows service keeps monitoring when the dashboard is closed.

[**Download the latest release**](https://github.com/ehsanvas/RemoteDWatchdog/releases/latest) · [Installation](#installation) · [Dashboard guide](#dashboard-guide) · [Settings](#settings) · [Troubleshooting](#troubleshooting)

![RemoteDWatchdog dashboard showing the Settings menu, monitoring status, update button, blocked IP addresses, and recent RDP and SQL Server events](docs/images/dashboard.png)

*These images are rendered from the actual v1.2.0 Windows Forms interface with synthetic demonstration data. The example IP addresses, accounts, and blocks are not live server records. Reserved example addresses display `Unknown` for their country.*

## Features

- **Automatic blocking:** RDP counts wrong passwords and unknown usernames. SQL Server counts explicit password mismatches per IP and instance.
- **Background monitoring:** the Windows service starts automatically; the dashboard can stay in the tray.
- **Recent activity:** inspect the last ten RDP sign-ins and SQL Server password failures, including source IP, account, country, and result.
- **Quick IP copying:** double-click an IP address in either table to copy just that address.
- **Editable settings:** choose the allowed attempts, time window, and exact IP addresses to exempt.
- **Offline country lookup:** a bundled DB-IP Country Lite database; unavailable lookups display `Unknown`.
- **GitHub updates:** check for a new release and download it from inside the dashboard.

## Installation

### 1. Install the runtime

On the **Windows x64 computer receiving RDP or SQL Server connections**, install the [Microsoft .NET 10 Desktop Runtime for Windows x64](https://dotnet.microsoft.com/en-us/download/dotnet/10.0). The desktop runtime is required for the dashboard; the SDK is only needed to build from source.

### 2. Download and extract

Open [GitHub Releases](https://github.com/ehsanvas/RemoteDWatchdog/releases/latest) and download the asset named `RemoteDWatchdog-vX.Y.Z-win-x64.zip`. Extract the ZIP before running it. The automatically generated **Source code** archives are for developers, not the ready-to-run application.

### 3. Start the application

Run `RemoteDWatchdog.exe` and approve the administrator prompt. The launcher installs or upgrades the monitoring service and opens the dashboard after the service reports healthy monitoring. Existing settings and block state are preserved during an upgrade.

On the first successful launch, the app creates desktop and Start menu shortcuts. The service is registered for automatic startup. Look for **Monitoring RDP on port …** in the dashboard to confirm the service is reporting normally.

## Dashboard guide

### Monitoring status and updates

The top-left status shows the configured RDP listener port and whether the monitoring service is reporting normally. A service or dashboard error appears here as well.

The top-right area shows the application version and update status. Select **Check for updates** to check immediately, or **Update** when a newer release is available. See [Updating the application](#updating-the-application).

### SQL Server protection

RemoteDWatchdog automatically detects installed default and named SQL Server Database Engine services, including Express. When detected, the status line shows the number of instances. Discovery runs every minute. No database credentials are required.

For each instance, the **11th wrong password from the same IP in a rolling 15-minute window** triggers a **24-hour** inbound TCP block for that instance’s SQL Server executable. The rule follows dynamic SQL ports. RDP and other programs remain accessible unless blocked separately. SQL uses a fixed limit of ten allowed failures and shares the configurable time window and exemptions with RDP.

The service reads Application event 18456 and requires the explicit English password mismatch reason and a remote client IP. SQL Server must log failed logins to the Windows Application log. Unknown users, authentication mode errors, local connections, missing IPs and unrecognized or translated messages are skipped. SQL traffic over named pipes is outside the TCP rule. See [SQL detection details](README-DotNet.md#sql-server).

### Blocked IP addresses

The upper table lists the application's active blocks:

Double-click a cell in the **IP address** column to copy its address to the clipboard. The small hint above the table briefly changes to **IP copied.** after a successful copy.

| Column | Meaning |
| --- | --- |
| IP address | The source IPv4 or IPv6 address being blocked. |
| Country | Offline country lookup, or `Unknown` if unavailable. |
| Service | RDP or the SQL Server instance affected by the rule. |
| Expires (local time) | When the 24-hour block is due to expire, shown in the server's local time. |
| Firewall | `Installed` means the service has applied the rule; `Pending` means it has not yet confirmed application. |

**Unblock all** asks for confirmation, then requests removal of this application's blocks and resets its attempt counters. It does not clear unrelated firewall rules. The service processes the request on its next monitoring cycle.

### Last 10 sign-in events

The lower table shows the ten most recent correlated RDP sign-ins and SQL Server password failures combined. Select **Refresh** to reload it immediately. While the dashboard is running, this table also refreshes automatically every **30 seconds**.

Double-click a cell in the **Source IP** column to copy the address. Column headers and other cells do not trigger this shortcut. If the clipboard is temporarily unavailable, the hint asks you to try again.

| Column | Meaning |
| --- | --- |
| Time (local) | Local timestamp associated with the correlated event or RDP connection. |
| Source IP | The remote address observed by Windows. |
| Country | Country from the local database, with an `Unknown` fallback. |
| Service | The RDP or SQL Server source of the event. |
| Account | The username reported by Windows. |
| Result | `Wrong password`, `Unknown account`, `Logon succeeded`, or another `Logon failed` result. |

RDP counts wrong passwords and unknown usernames. SQL Server counts only explicit wrong-password failures. A successful sign-in does not count as a failed attempt. A TCP connection alone is not shown as a sign-in, and traffic already rejected by the firewall cannot generate a new sign-in at the RDP listener.

## Settings

Choose **Settings** in the top menu, or press **Alt+S**, to open the settings window.

![RemoteDWatchdog Settings dialog with allowed failed attempts, time window, exempt IPs, Save, and Cancel](docs/images/settings.png)

| Setting | Default | How to use it |
| --- | --- | --- |
| Allowed RDP failures | `10` | Block after **more than** this number of invalid attempts from one IP. Accepts 1–10,000. |
| Time window (minutes) | `15` | The rolling period used to count attempts. Accepts 1–1,440 minutes. |
| Exempt IPs | Empty | Exact IPv4 or IPv6 addresses that should not accumulate failures or remain blocked. Separate addresses with commas. |

**RDP example:** with the defaults, ten invalid attempts within 15 minutes do not trigger a block; the **11th** triggers a **24-hour** block. Wrong passwords and unknown usernames are combined for that source IP. The block duration is fixed, not a setting in this dialog.

Select **Save** to validate and apply the settings, or **Cancel** to leave them unchanged. Invalid IP addresses are rejected. Exemptions apply to individual addresses, not CIDR ranges; exempt sign-in events can still appear in the recent list.

## System tray and background service

- Closing the dashboard with **X** hides it in the Windows notification area.
- Double-click the tray icon, or right-click it and select **Open dashboard**, to bring the window back.
- Choose **Exit dashboard** in the tray menu to exit the interface completely. The monitoring service continues running.
- After Windows starts, the service starts automatically. Open the desktop or Start menu shortcut when you want to view the dashboard.

## Updating the application

The dashboard checks the latest stable GitHub release when it opens and once an hour while running. You can also select **Check for updates**.

1. When a newer release appears, select **Update**.
2. The app downloads the Windows x64 ZIP and verifies its size and SHA-256 digest against the values published by GitHub.
3. The launcher upgrades the installation and reopens the dashboard. Approve the administrator prompt if requested.

You can also update manually by downloading and running the latest release. Version **1.0.0** requires one manual upgrade because the built-in updater was introduced in **1.1.0**. Releases include a `SHA256SUMS.txt` file for manual verification.

## How detection works

The service reads Windows Security events and correlates network sign-ins with RDP connection events. It counts explicit wrong-password and unknown-account failures. With a missing source port, it can use an accompanying RDP credential-failure event; if that is also absent, a single unclaimed RDP TCP connection from the same IP in the preceding second can confirm the failure.

That fallback deliberately leaves delayed or ambiguous failures unmatched. The RDP entries in the recent list cover only correlated sign-ins. See [the technical guide](README-DotNet.md#behavior) for the event-correlation details.

RDP blocks cover inbound TCP and UDP on the configured RDP listener port. Windows Firewall policy must permit the application's local rules. Blocking is by source IP, so clients sharing a public address share the same limit and block.

## Troubleshooting

| What you see | What to check |
| --- | --- |
| The executable asks for .NET or does not open | Install the **.NET 10 Desktop Runtime, Windows x64**, then run the extracted executable again. |
| `Windows service is offline or starting.` | Allow startup to finish. If it persists, check the service in Windows Services and the error shown in the dashboard. |
| An attempt is missing from the recent list | Select **Refresh**. Check that Windows logged the failed sign-in and that it can be correlated with RDP. A connection alone or an unmatched failure is not listed. |
| An IP is not blocked at ten attempts | The default blocks on attempt **11** within 15 minutes. Check the configured threshold, window, exemptions, and monitoring status. |
| A block remains `Pending` or a monitoring error appears | Check the service's access to Windows event logs and Windows Firewall, and whether Group Policy allows local firewall rules. |
| Country is `Unknown` | A country may be unavailable for the address or the database may be missing. Monitoring does not depend on a successful country lookup. |
| Update checking fails | Check access to GitHub and try again, or download the release manually. |

For missing sign-ins, verify that Windows is auditing successful and failed logons and that its RDP operational log is enabled. The country database is bundled locally and is not refreshed automatically; see [IP country data](README-DotNet.md#ip-country-data) for maintenance details.

## Build from source

Install the [.NET 10 SDK](https://dotnet.microsoft.com/en-us/download/dotnet/10.0) on Windows, then run:

```powershell
dotnet build RemoteDWatchdog.sln -c Release
dotnet run --project tests/RemoteDWatchdog.Core.Tests -c Release
.\scripts\Publish-Portable.ps1
```

The portable x64 executable is written to `artifacts\RemoteDWatchdog.exe`. See [the .NET guide](README-DotNet.md) for the project structure and publishing details.

## License and attribution

Project source code is licensed under [MIT](LICENSE). IP geolocation data is provided by [DB-IP](https://db-ip.com/db/lite.php) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The bundled data and reader notices are in [CountryDataNotices.txt](src/RemoteDWatchdog.Dashboard/CountryDataNotices.txt).
