using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Xml.Linq;
using Microsoft.Win32;
using RemoteDWatchdog.Core;

namespace RemoteDWatchdog.Service;

internal static class WindowsAudit
{
    internal const string TransportLog = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational";
    private static readonly XNamespace EventNamespace = "http://schemas.microsoft.com/win/2004/08/events/event";

    public static Dictionary<string, string> FindSqlInstances()
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services")
            ?? throw new InvalidOperationException("Cannot read Windows service registrations.");
        foreach (var name in services.GetSubKeyNames())
        {
            if (!name.Equals("MSSQLSERVER", StringComparison.OrdinalIgnoreCase) &&
                !name.StartsWith("MSSQL$", StringComparison.OrdinalIgnoreCase))
                continue;
            using var service = services.OpenSubKey(name);
            if (service?.GetValue("ImagePath") is not string command)
                continue;
            const string binary = @"\sqlservr.exe";
            var end = command.IndexOf(binary, StringComparison.OrdinalIgnoreCase);
            if (end < 0)
                continue;
            var path = command[..(end + binary.Length)].TrimStart(' ', '"');
            if (Path.IsPathFullyQualified(path) && File.Exists(path))
                result[name.ToUpperInvariant()] = path;
        }
        return result;
    }

    public static IEnumerable<SqlFailure> ReadSqlFailures(DateTimeOffset from, DateTimeOffset to,
        IReadOnlyDictionary<string, string> instances)
    {
        if (instances.Count == 0)
            yield break;
        foreach (var entry in Read("Application", "EventID=18456", from, to))
        {
            var failure = SqlGuard.Parse(entry.Record, entry.Utc, entry.Provider, entry.Values, instances);
            if (failure is not null)
                yield return failure;
        }
    }

    public static IEnumerable<TransportEvent> ReadTransport(DateTimeOffset from, DateTimeOffset to)
    {
        foreach (var entry in Read(TransportLog, "EventID=131", from, to))
        {
            if (string.Equals(entry.Field("ConnType"), "TCP", StringComparison.OrdinalIgnoreCase))
                yield return new TransportEvent(entry.Record, entry.Utc, entry.Field("ClientIP"));
        }
    }

    public static IEnumerable<RdpCredentialFailure> ReadCredentialFailures(DateTimeOffset from, DateTimeOffset to)
    {
        foreach (var entry in Read(TransportLog, "EventID=140", from, to))
            yield return new RdpCredentialFailure(entry.Record, entry.Utc, entry.Field("IPString"));
    }

    public static IEnumerable<AuthEvent> ReadAuthentication(DateTimeOffset from, DateTimeOffset to)
    {
        foreach (var entry in Read("Security", "EventID=4624 or EventID=4625", from, to))
        {
            if (!int.TryParse(entry.Field("LogonType"), out var type) || type is not (3 or 10))
                continue;
            int.TryParse(entry.Field("IpPort"), out var port);
            var wrongPassword = string.Equals(entry.Field("SubStatus"), "0xC000006A", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(entry.Field("Status"), "0xC000006A", StringComparison.OrdinalIgnoreCase);
            var unknownAccount = string.Equals(entry.Field("SubStatus"), "0xC0000064", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(entry.Field("Status"), "0xC0000064", StringComparison.OrdinalIgnoreCase);
            yield return new AuthEvent(entry.Record, entry.Utc, entry.Id, type, entry.Field("IpAddress"), port,
                entry.Field("TargetUserName"), wrongPassword, unknownAccount);
        }
    }

    private static IEnumerable<AuditRecord> Read(string channel, string ids, DateTimeOffset from, DateTimeOffset to)
    {
        const string format = "yyyy-MM-dd'T'HH:mm:ss.fff'Z'";
        var start = from.UtcDateTime.ToString(format, CultureInfo.InvariantCulture);
        var end = to.UtcDateTime.ToString(format, CultureInfo.InvariantCulture);
        var xpath = $"*[System[({ids}) and TimeCreated[@SystemTime >= '{start}' and @SystemTime <= '{end}']]]";
        using var reader = new EventLogReader(new EventLogQuery(channel, PathType.LogName, xpath));
        while (reader.ReadEvent() is { } record)
        {
            using (record)
            {
                if (record.TimeCreated is not DateTime time || record.RecordId is not long number)
                    continue;
                var xml = XDocument.Parse(record.ToXml());
                var fields = xml.Root?.Element(EventNamespace + "EventData")?.Elements(EventNamespace + "Data");
                var data = new Dictionary<string, string>(StringComparer.Ordinal);
                if (fields is not null)
                {
                    foreach (var field in fields)
                    {
                        if (field.Attribute("Name") is { } name)
                            data[name.Value] = field.Value;
                    }
                }
                yield return new AuditRecord(number, time.ToUniversalTime(), record.Id, data,
                    record.ProviderName ?? "", record.Id == 18456 ? fields?.Select(f => f.Value).ToArray() ?? [] : []);
            }
        }
    }

    private sealed record AuditRecord(long Record, DateTimeOffset Utc, int Id, Dictionary<string, string> Data,
        string Provider, string[] Values)
    {
        public string Field(string name) => Data.GetValueOrDefault(name, "");
    }
}
