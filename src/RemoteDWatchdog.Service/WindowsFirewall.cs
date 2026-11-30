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

    public void Sync(IEnumerable<RdpBlock> blocks, int port)
    {
        dynamic policy = Create("HNetCfg.FwPolicy2");
        dynamic rules = policy.Rules;
        var existing = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        var localPort = port.ToString(CultureInfo.InvariantCulture);
        foreach (dynamic rule in (IEnumerable)rules)
        {
            string name = rule.Name;
            string grouping = rule.Grouping;
            if (!string.Equals(grouping, group, StringComparison.Ordinal) || !IsManagedName(name))
                continue;
            existing[name] = (string)rule.LocalPorts == localPort && (bool)rule.Enabled &&
                             (int)rule.Action == BlockAction && (int)rule.Direction == Inbound;
        }

        var desired = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var block in blocks)
        {
            if (GuardAddress.Normalize(block.Ip) != block.Ip || port is < 1 or > 65535)
                throw new InvalidDataException("A saved block has an invalid IP address or RDP port.");

            foreach (var protocol in new[] { Tcp, Udp })
            {
                var suffix = protocol == Tcp ? "TCP" : "UDP";
                var name = $"{prefix}{block.Id:N}-{suffix}";
                desired.Add(name);
                if (existing.TryGetValue(name, out var valid))
                {
                    if (valid)
                        continue;
                    rules.Remove(name);
                    existing.Remove(name);
                }

                dynamic rule = Create("HNetCfg.FWRule");
                rule.Name = name;
                rule.Description = $"Temporary RDP block for {block.Ip}";
                rule.Grouping = group;
                rule.Protocol = protocol;
                rule.LocalPorts = localPort;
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
        return name.Length == prefix.Length + idLength + 4 &&
            name.StartsWith(prefix, StringComparison.Ordinal) &&
            (name.EndsWith("-TCP", StringComparison.Ordinal) || name.EndsWith("-UDP", StringComparison.Ordinal)) &&
            Guid.TryParseExact(name.AsSpan(prefix.Length, idLength), "N", out _);
    }

    private static object Create(string progId) =>
        Activator.CreateInstance(Type.GetTypeFromProgID(progId, throwOnError: true)!)
        ?? throw new InvalidOperationException($"Cannot initialize Windows Firewall ({progId}).");
}
