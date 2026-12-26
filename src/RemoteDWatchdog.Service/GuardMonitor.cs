using Microsoft.Win32;
using RemoteDWatchdog.Core;

namespace RemoteDWatchdog.Service;

internal sealed class GuardMonitor(bool legacy = false)
{
    private readonly GuardStore store = new(GuardStore.GetDirectory(legacy));
    private readonly WindowsFirewall firewall = new(legacy);
    private DateTimeOffset nextFirewallScan;
    private DateTimeOffset nextSqlDiscovery;
    private Dictionary<string, string>? sql;

    public async Task RunAsync(CancellationToken stoppingToken)
    {
        var state = store.ReadState() ?? GuardState.Start(DateTimeOffset.UtcNow);
        while (!stoppingToken.IsCancellationRequested)
        {
            var now = DateTimeOffset.UtcNow;
            state.Error = null;
            try
            {
                RunCycle(state, now);
            }
            catch (Exception error)
            {
                nextFirewallScan = DateTimeOffset.MinValue;
                state.Error = error.Message;
                store.SaveState(state);
            }

            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }
    }

    private void RunCycle(GuardState state, DateTimeOffset now)
    {
        var requested = store.ReadUnblockRequest();
        var unblock = requested is not null && requested.Id != state.AcknowledgedUnblock;
        if (unblock)
        {
            state.Blocks.Clear();
            state.Failures.Clear();
            state.SqlFailures.Clear();
            state.ResetUtc = now;
        }

        state.SqlError = null;
        if (now >= nextSqlDiscovery)
        {
            try
            {
                sql = WindowsAudit.FindSqlInstances();
                state.SqlInstances = sql.Keys.ToArray();
                nextSqlDiscovery = now.AddMinutes(1);
                nextFirewallScan = DateTimeOffset.MinValue;
            }
            catch (Exception error) { state.SqlError = error.Message; }
        }
        var expired = state.Blocks.RemoveAll(block => block.UntilUtc <= now ||
            (block.SqlInstance is not null && sql is not null && !sql.ContainsKey(block.SqlInstance))) > 0;
        var port = ReadPort();
        if (unblock || expired || state.Port != port || now >= nextFirewallScan)
        {
            CommitFirewall(state, port, now);
            if (unblock)
            {
                state.AcknowledgedUnblock = requested!.Id;
                store.SaveState(state);
            }
        }

        var settings = store.ReadSettings();
        var exempt = settings.Validate();
        if (state.Blocks.RemoveAll(block => exempt.Contains(block.Ip)) > 0)
            CommitFirewall(state, port, now);

        var end = now.AddSeconds(-3);
        var previous = state.ScanUtc < end ? state.ScanUtc : end;
        var start = previous.AddSeconds(-20);
        if (start < now.AddMinutes(-10))
            start = now.AddMinutes(-10);
        try
        {
            var transport = WindowsAudit.ReadTransport(start, end).ToArray();
            var auth = WindowsAudit.ReadAuthentication(start, end).ToArray();
            var credentialFailures = WindowsAudit.ReadCredentialFailures(start, end).ToArray();
            GuardEngine.Process(state, transport, auth, settings, exempt, now, credentialFailures);
            state.ScanUtc = end;
        }
        catch (Exception error) { state.Error = error.Message; }

        if (sql is not null)
        {
            try
            {
                var sqlStart = (state.SqlScanUtc ?? previous).AddSeconds(-20);
                if (sqlStart < now.AddMinutes(-settings.WindowMinutes))
                    sqlStart = now.AddMinutes(-settings.WindowMinutes);
                var failures = WindowsAudit.ReadSqlFailures(sqlStart, end, sql).ToArray();
                SqlGuard.Process(state, failures, exempt, now, settings.WindowMinutes);
                state.SqlScanUtc = end;
            }
            catch (Exception error) { state.SqlError = error.Message; }
        }
        state.HeartbeatUtc = now;

        if (state.Blocks.Any(block => !block.Applied))
            CommitFirewall(state, port, now);
        else
            store.SaveState(state);
    }

    private void CommitFirewall(GuardState state, int port, DateTimeOffset now)
    {
        for (var index = 0; index < state.Blocks.Count; index++)
            state.Blocks[index] = state.Blocks[index] with { Applied = false };
        store.SaveState(state);
        firewall.Sync(state.Blocks, port, sql);
        for (var index = 0; index < state.Blocks.Count; index++)
            if (state.Blocks[index].SqlInstance is null || sql is not null)
                state.Blocks[index] = state.Blocks[index] with { Applied = true };
        state.Port = port;
        nextFirewallScan = now.AddMinutes(1);
        store.SaveState(state);
    }

    private static int ReadPort()
    {
        const string key = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
        if (Registry.GetValue(key, "PortNumber", null) is int port and >= 1 and <= 65535)
            return port;
        throw new InvalidOperationException("Windows did not report a valid port for the RDP-Tcp listener.");
    }
}
