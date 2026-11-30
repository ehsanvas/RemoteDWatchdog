# RemoteDWatchdog

RemoteDWatchdog is a Windows service and system tray dashboard for monitoring Remote Desktop (RDP) sign-ins. It blocks source IP addresses after repeated invalid credentials.

## Install on Windows x64

1. Install the [Microsoft .NET 10 Desktop Runtime for Windows x64](https://dotnet.microsoft.com/en-us/download/dotnet/10.0).
2. Download the Windows x64 ZIP from [GitHub Releases](https://github.com/ehsanvas/RemoteDWatchdog/releases/latest) and extract it.
3. Run `RemoteDWatchdog.exe` on the computer receiving RDP connections and approve the administrator prompt.

The launcher registers the monitoring service for automatic startup on a fresh install. It opens the dashboard after the service reports healthy monitoring. The first successful launch creates Start menu and desktop shortcuts. Closing the dashboard window hides it to the system tray. Choose **Exit dashboard** from the tray to close the interface while the service continues monitoring.

## How it works

- The default settings block an IP for 24 hours after its 11th invalid-credential attempt within a rolling 15-minute window. Wrong passwords and unknown usernames count toward the same per-IP limit.
- The service correlates Windows Security events with RDP events. Windows Firewall rules block inbound TCP and UDP on the configured RDP listener port. Local policy must allow these firewall rules.
- The dashboard shows active blocks and the ten most recent sign-in events, with manual refresh and a 30-second automatic refresh. Open **Settings** from the menu bar to change the threshold and time window or exempt individual IPv4 and IPv6 addresses. Use **Unblock all** on the dashboard to clear existing blocks and counters.
- IP countries are looked up offline using the bundled DB-IP Country Lite database. Unavailable results show as `Unknown`. An IP can represent a shared network, gateway, or proxy.

## Updates

The dashboard checks GitHub when it opens and hourly while running. The top
of the window shows available updates. Select **Update** to download and verify
the release package and run the upgrade. Version 1.0.0 needs one manual upgrade.

## Build from source

Install the [.NET 10 SDK](https://dotnet.microsoft.com/en-us/download/dotnet/10.0) on Windows, then run:

```powershell
dotnet build RemoteDWatchdog.sln -c Release
dotnet run --project tests/RemoteDWatchdog.Core.Tests -c Release
.\scripts\Publish-Portable.ps1
```

The portable x64 build is written to `artifacts\RemoteDWatchdog.exe`. See [the .NET guide](README-DotNet.md) for details on event correlation and database updates.

## License and data attribution

Project source code is licensed under [MIT](LICENSE). IP geolocation data is provided by [DB-IP](https://db-ip.com/db/lite.php) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The bundled data and reader notices are in [CountryDataNotices.txt](src/RemoteDWatchdog.Dashboard/CountryDataNotices.txt).
