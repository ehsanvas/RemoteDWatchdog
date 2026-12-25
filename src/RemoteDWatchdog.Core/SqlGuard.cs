namespace RemoteDWatchdog.Core;

public sealed record SqlFailure(long Record, DateTimeOffset Utc, string Instance, string Ip, string Account);

public static class SqlGuard
{
    // Application 18456 also covers unknown users, disabled logins and authentication mode errors.
    // Keep the untrusted login name separate from the server-generated reason and client fields.
    public static SqlFailure? Parse(long record, DateTimeOffset utc, string provider, IReadOnlyList<string> fields,
        IReadOnlyDictionary<string, string> instances)
    {
        if (!instances.ContainsKey(provider) || fields.Count != 3 ||
            !fields[1].Trim().Equals("Reason: Password did not match that for the login provided.",
                StringComparison.OrdinalIgnoreCase))
            return null;

        var client = fields[2].Trim();
        const string prefix = "[CLIENT:";
        if (!client.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || !client.EndsWith(']'))
            return null;
        var address = client[prefix.Length..^1].Trim();
        if (!address.Contains(':') && address.Count(c => c == '.') != 3)
            return null;
        var ip = GuardAddress.Normalize(address);
        return ip is null ? null : new SqlFailure(record, utc, provider.ToUpperInvariant(), ip, fields[0]);
    }

    public static void Process(GuardState state, IEnumerable<SqlFailure> events, IReadOnlySet<string> exempt,
        DateTimeOffset now, int windowMinutes)
    {
        var oldest = now.AddMinutes(-windowMinutes);
        var recent = state.Recent.ToDictionary(r => r.Key);
        var blocked = state.Blocks.Where(b => b.SqlInstance is not null)
            .Select(b => (b.SqlInstance!, b.Ip)).ToHashSet();
        foreach (var instance in state.SqlFailures.Keys.ToArray())
        {
            if (!state.SqlInstances.Contains(instance))
            {
                state.SqlFailures.Remove(instance);
                continue;
            }
            var counters = state.SqlFailures[instance];
            foreach (var ip in counters.Keys.ToArray())
            {
                counters[ip].RemoveAll(t => t < oldest || t <= state.ResetUtc);
                if (exempt.Contains(ip) || blocked.Contains((instance, ip)) || counters[ip].Count == 0)
                    counters.Remove(ip);
            }
        }

        foreach (var item in events.OrderBy(e => e.Utc).ThenBy(e => e.Record))
        {
            var key = $"SQL/{item.Record}/{item.Utc.UtcTicks}";
            if (!state.SqlInstances.Contains(item.Instance) || !state.Seen.TryAdd(key, item.Utc))
                continue;
            recent[key] = new RdpRequest(key, item.Utc, item.Ip, 0, item.Account, "Wrong password", item.Instance);
            if (item.Utc <= state.ResetUtc || item.Utc < oldest || exempt.Contains(item.Ip) ||
                blocked.Contains((item.Instance, item.Ip)))
                continue;
            if (!state.SqlFailures.TryGetValue(item.Instance, out var counters))
                state.SqlFailures[item.Instance] = counters = new();
            if (!counters.TryGetValue(item.Ip, out var failures))
                counters[item.Ip] = failures = [];
            failures.Add(item.Utc);
            if (failures.Count <= 10)
                continue;
            state.Blocks.Add(new RdpBlock(Guid.NewGuid(), item.Ip, now.AddHours(24), SqlInstance: item.Instance));
            blocked.Add((item.Instance, item.Ip));
            counters.Remove(item.Ip);
        }
        state.Recent = recent.Values.OrderByDescending(r => r.Utc).ThenByDescending(r => r.Key).Take(10).ToList();
        foreach (var key in state.Seen.Where(entry => entry.Key.StartsWith("SQL/", StringComparison.Ordinal) &&
                     entry.Value < now.AddSeconds(-45)).Select(entry => entry.Key).ToArray())
            state.Seen.Remove(key);
    }
}
