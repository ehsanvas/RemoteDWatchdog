using System.Collections;
using System.Globalization;
using RemoteDWatchdog.Core;

namespace RemoteDWatchdog.Service;

internal sealed class WindowsFirewall(bool legacy = false)
{
    private readonly string group = legacy ? "RdpGuard .NET Managed Blocks" : "RemoteDWatchdog .NET Managed Blocks";
    private readonly string prefix = legacy ? "RdpGuardDotNet-" : "RemoteDWatchdogDotNet-";
    private const int BlockAction = 0;
    private const int Inbound = 1;
    private const int AllProfiles = int.MaxValue;
    private const int Tcp = 6;
    private const int Udp = 17;

    public void Sync(IEnumerable<RdpBlock> blocks, int port, IReadOnlyDictionary<string, string>? sql)
    {
        dynamic policy = Create("HNetCfg.FwPolicy2");
        dynamic rules = policy.Rules;
        var existing = new Dictionary<string, dynamic>(StringComparer.OrdinalIgnoreCase);
        var localPort = port.ToString(CultureInfo.InvariantCulture);
        foreach (dynamic rule in (IEnumerable)rules)
        {
            string name = rule.Name;
            string grouping = rule.Grouping;
            if (!string.Equals(grouping, group, StringComparison.Ordinal) || !IsManagedName(name))
                continue;
            if (sql is null && name.StartsWith(prefix + "SQL-", StringComparison.Ordinal))
                continue; // Preserve existing SQL rules if discovery is temporarily unavailable.
            existing[name] = rule;
        }

        var desired = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var block in blocks)
        {
            if (GuardAddress.Normalize(block.Ip) != block.Ip || port is < 1 or > 65535)
                throw new InvalidDataException("A saved block has an invalid IP address or RDP port.");
            string? program = null;
            if (block.SqlInstance is not null)
            {
                if (sql is null)
                    continue;
                if (!sql.TryGetValue(block.SqlInstance, out program) || string.IsNullOrWhiteSpace(program))
                    throw new InvalidDataException("Cannot resolve the SQL Server executable for a saved block.");
            }

            foreach (var protocol in program is null ? new[] { Tcp, Udp } : new[] { Tcp })
            {
                var suffix = protocol == Tcp ? "TCP" : "UDP";
                var name = $"{prefix}{(program is null ? "" : "SQL-")}{block.Id:N}-{suffix}";
                desired.Add(name);
                if (existing.TryGetValue(name, out var current))
                {
                    if ((bool)current.Enabled && (int)current.Action == BlockAction &&
                        (int)current.Direction == Inbound && (int)current.Protocol == protocol &&
                        (program is null
                            ? (string)current.LocalPorts == localPort && string.IsNullOrEmpty((string?)current.ApplicationName)
                            : string.Equals((string?)current.ApplicationName, program, StringComparison.OrdinalIgnoreCase)
                              && (string)current.LocalPorts == "*"))
                        continue;
                    rules.Remove(name);
                    existing.Remove(name);
                }

                dynamic rule = Create("HNetCfg.FWRule");
                rule.Name = name;
                rule.Description = $"Temporary {block.SqlInstance ?? "RDP"} block for {block.Ip}";
                rule.Grouping = group;
                rule.Protocol = protocol;
                if (program is null)
                    rule.LocalPorts = localPort;
                else
                    rule.ApplicationName = program; // Includes dynamic SQL listener ports, only for this executable.
                rule.RemoteAddresses = block.Ip;
                rule.Profiles = AllProfiles;
                rule.Direction = Inbound;
                rule.Action = BlockAction;
                rule.Enabled = true;
                rules.Add(rule);
            }
        }

        foreach (var name in existing.Keys)
        {
            if (!desired.Contains(name))
                rules.Remove(name);
        }
    }

    private bool IsManagedName(string name)
    {
        const int idLength = 32;
        var offset = name.StartsWith(prefix + "SQL-", StringComparison.Ordinal) ? prefix.Length + 4 : prefix.Length;
        return name.Length == offset + idLength + 4 &&
            name.StartsWith(prefix, StringComparison.Ordinal) &&
            (name.EndsWith("-TCP", StringComparison.Ordinal) || name.EndsWith("-UDP", StringComparison.Ordinal)) &&
            Guid.TryParseExact(name.AsSpan(offset, idLength), "N", out _);
    }

    private static object Create(string progId) =>
        Activator.CreateInstance(Type.GetTypeFromProgID(progId, throwOnError: true)!)
        ?? throw new InvalidOperationException($"Cannot initialize Windows Firewall ({progId}).");
}
