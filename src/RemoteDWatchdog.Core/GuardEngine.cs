using System.Globalization;

namespace RemoteDWatchdog.Core;

public sealed record TransportEvent(long Record, DateTimeOffset Utc, string Endpoint);
public sealed record RdpCredentialFailure(long Record, DateTimeOffset Utc, string Ip);
public sealed record AuthEvent(long Record, DateTimeOffset Utc, int EventId, int LogonType, string? Ip,
    int SourcePort, string Account, bool WrongPassword, bool UnknownAccount = false);

public static class GuardEngine
{
    private static readonly TimeSpan ConnectionLifetime = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan CredentialFailureTolerance = TimeSpan.FromMilliseconds(10);
    private static readonly TimeSpan MissingPortConnectionWindow = TimeSpan.FromSeconds(1);

    public static void Process(GuardState state, IEnumerable<TransportEvent> transport, IEnumerable<AuthEvent> auth,
        GuardSettings settings, IReadOnlySet<string> exempt, DateTimeOffset now,
        IEnumerable<RdpCredentialFailure>? credentialFailures = null)
    {
        var oldestConnection = now - ConnectionLifetime;
        var oldestFailure = now.AddMinutes(-settings.WindowMinutes);
        var connections = state.Connections.Where(r => r.Utc >= oldestConnection).ToDictionary(r => r.Key);
        var recent = state.Recent.Where(r => r.Result != "TCP accepted").ToDictionary(r => r.Key);
        foreach (var item in transport)
        {
            var separator = item.Endpoint.LastIndexOf(':');
            if (item.Utc < oldestConnection || separator < 1 ||
                !int.TryParse(item.Endpoint.AsSpan(separator + 1), NumberStyles.None, CultureInfo.InvariantCulture,
                    out var port) || port is < 1 or > 65535)
                continue;
            var address = item.Endpoint[..separator];
            if (address.StartsWith('[') && address.EndsWith(']'))
                address = address[1..^1];
            var ip = GuardAddress.Normalize(address);
            if (ip is null)
                continue;

            var key = $"T/{item.Record}/{item.Utc.UtcTicks}";
            var request = new RdpRequest(key, item.Utc, ip, port, "", "TCP accepted");
            connections.TryAdd(key, request);
        }

        var byEndpoint = connections.Values.OrderByDescending(r => r.Utc).ToLookup(r => (r.Ip, r.SourcePort));
        var byIp = connections.Values.ToLookup(r => r.Ip);
        var rdpFailures = (credentialFailures ?? []).ToLookup(failure => GuardAddress.Normalize(failure.Ip));
        var blocked = state.Blocks.Where(b => b.SqlInstance is null).Select(b => b.Ip).ToHashSet(StringComparer.Ordinal);
        foreach (var ip in state.Failures.Keys.ToArray())
        {
            state.Failures[ip].RemoveAll(time => time < oldestFailure);
            if (exempt.Contains(ip) || blocked.Contains(ip) || state.Failures[ip].Count == 0)
                state.Failures.Remove(ip);
        }

        foreach (var item in auth.OrderBy(a => a.Utc).ThenBy(a => a.Record))
        {
            var key = $"A/{item.Record}/{item.Utc.UtcTicks}";
            var ip = GuardAddress.Normalize(item.Ip);
            if (ip is null || item.LogonType is not (3 or 10) || state.Seen.ContainsKey(key))
                continue;

            var connection = byEndpoint[(ip, item.SourcePort)].FirstOrDefault(r =>
                r.Utc <= item.Utc && item.Utc - r.Utc <= ConnectionLifetime);
            var matchConfirmed = connection is not null;
            if (item.LogonType == 3 && item.EventId == 4625)
            {
                // Event 140 confirms an RDP credential failure even when Security omits the source port.
                var failure = rdpFailures[ip]
                    .Where(f => (f.Utc - item.Utc).Duration() <= CredentialFailureTolerance &&
                        !state.Seen.ContainsKey(CredentialFailureKey(f)))
                    .MinBy(f => ((f.Utc - item.Utc).Duration(), f.Record));
                if (failure is not null && (connection is not null || item.SourcePort == 0))
                {
                    state.Seen[CredentialFailureKey(failure)] = failure.Utc;
                    matchConfirmed = true;
                }
            }
            if (item.LogonType == 3 && item.EventId == 4625 && item.SourcePort == 0 &&
                (item.WrongPassword || item.UnknownAccount) && connection is null)
            {
                // Some RDP clients omit both the Security source port and event 140 for invalid credentials.
                // Require a single recent, unclaimed RDP connection before attributing a network logon to RDP.
                var candidates = byIp[ip].Where(r => r.Utc <= item.Utc &&
                    item.Utc - r.Utc <= MissingPortConnectionWindow &&
                    connections[r.Key].Result == "TCP accepted").Take(2).ToArray();
                if (candidates.Length == 1)
                {
                    connection = candidates[0];
                    matchConfirmed = true;
                }
            }
            if (item.LogonType == 3 && !matchConfirmed)
                continue;

            state.Seen[key] = item.Utc;
            var result = item.EventId == 4624 ? "Logon succeeded" :
                item.WrongPassword ? "Wrong password" : item.UnknownAccount ? "Unknown account" : "Logon failed";
            var request = connection is null
                ? new RdpRequest(key, item.Utc, ip, item.SourcePort, item.Account, result)
                : connection with { Account = item.Account, Result = result };
            if (connection is not null)
                connections[request.Key] = request;
            recent[request.Key] = request;

            if (item.EventId != 4625 || !(item.WrongPassword || item.UnknownAccount) || item.Utc <= state.ResetUtc ||
                item.Utc < oldestFailure || exempt.Contains(ip) || blocked.Contains(ip))
                continue;
            if (!state.Failures.TryGetValue(ip, out var failures))
                state.Failures[ip] = failures = [];
            failures.Add(item.Utc);
        }

        foreach (var (ip, failures) in state.Failures.ToArray())
        {
            if (failures.Count <= settings.Threshold)
                continue;
            state.Blocks.Add(new RdpBlock(Guid.NewGuid(), ip, now.AddHours(24)));
            state.Failures.Remove(ip);
        }

        state.Recent = recent.Values.OrderByDescending(r => r.Utc).ThenByDescending(r => r.Key)
            .Take(10).ToList();
        state.Connections = connections.Values.ToList();
        foreach (var key in state.Seen.Where(entry => !entry.Key.StartsWith("SQL/", StringComparison.Ordinal) &&
                     entry.Value < now.AddSeconds(-45)).Select(entry => entry.Key).ToArray())
            state.Seen.Remove(key);
    }

    private static string CredentialFailureKey(RdpCredentialFailure failure) => $"R/{failure.Record}/{failure.Utc.UtcTicks}";
}
