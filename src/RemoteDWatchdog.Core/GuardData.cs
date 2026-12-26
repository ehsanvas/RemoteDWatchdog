using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace RemoteDWatchdog.Core;

public sealed record GuardSettings(int Threshold = 10, int WindowMinutes = 15, string ExemptIps = "")
{
    public HashSet<string> Validate()
    {
        if (Threshold is < 1 or > 10000 || WindowMinutes is < 1 or > 1440)
            throw new ArgumentException("Use 1–10,000 attempts and a 1–1,440 minute window.");

        var ips = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in (ExemptIps ?? "").Split([',', ';', ' ', '\t', '\r', '\n'],
                     StringSplitOptions.RemoveEmptyEntries))
        {
            var ip = GuardAddress.Normalize(entry) ?? throw new ArgumentException($"Invalid exempt IP: {entry}");
            ips.Add(ip);
        }
        return ips;
    }
}

public static class GuardAddress
{
    public static string? Normalize(string? text)
    {
        if (!IPAddress.TryParse(text, out var ip))
            return null;
        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
            ip.Equals(IPAddress.Broadcast) || ip.IsIPv6Multicast)
            return null;
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            ip.ScopeId = 0;
        return ip.ToString();
    }
}

public sealed record RdpRequest(string Key, DateTimeOffset Utc, string Ip, int SourcePort, string Account, string Result,
    string? SqlInstance = null);
public sealed record RdpBlock(Guid Id, string Ip, DateTimeOffset UntilUtc, bool Applied = false, string? SqlInstance = null);
public sealed record UnblockRequest(Guid Id);

public sealed class GuardState
{
    public DateTimeOffset ScanUtc { get; set; }
    public DateTimeOffset ResetUtc { get; set; }
    public DateTimeOffset? HeartbeatUtc { get; set; }
    public string? Error { get; set; }
    public int Port { get; set; }
    public string[] SqlInstances { get; set; } = [];
    public string? SqlError { get; set; }
    public DateTimeOffset? SqlScanUtc { get; set; }
    public Dictionary<string, Dictionary<string, List<DateTimeOffset>>> SqlFailures { get; set; } = new();
    public Guid AcknowledgedUnblock { get; set; }
    public List<RdpRequest> Recent { get; set; } = [];
    public List<RdpRequest> Connections { get; set; } = [];
    public List<RdpBlock> Blocks { get; set; } = [];
    public Dictionary<string, List<DateTimeOffset>> Failures { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string, DateTimeOffset> Seen { get; set; } = new(StringComparer.Ordinal);

    public static GuardState Start(DateTimeOffset now) => new() { ScanUtc = now, ResetUtc = now };
}

public sealed class GuardStore(string directory)
{
    public static string DefaultDirectory => GetDirectory(legacy: false);

    public static string GetDirectory(bool legacy) => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        legacy ? "RdpGuard.DotNet" : "RemoteDWatchdog.DotNet", "data");

    public GuardSettings ReadSettings() => Read<GuardSettings>("settings.json") ?? new();
    public void SaveSettings(GuardSettings value) => Write("settings.json", value);
    public GuardState? ReadState() => Read<GuardState>("state.json");
    public void SaveState(GuardState value) => Write("state.json", value);
    public UnblockRequest? ReadUnblockRequest() => Read<UnblockRequest>("unblock.json");
    public void RequestUnblock() => Write("unblock.json", new UnblockRequest(Guid.NewGuid()));

    private T? Read<T>(string name)
    {
        try
        {
            using var stream = new FileStream(Path.Combine(directory, name), FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            return JsonSerializer.Deserialize<T>(stream);
        }
        catch (FileNotFoundException) { return default; }
        catch (DirectoryNotFoundException) { return default; }
    }

    private void Write<T>(string name, T value)
    {
        var target = Path.Combine(directory, name);
        var temp = $"{target}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(stream, value);
                stream.Flush(flushToDisk: true);
            }
            // Windows can briefly reject replacement while another process is reading the old snapshot.
            for (var delay = 25; ; delay *= 2)
            {
                try
                {
                    File.Move(temp, target, overwrite: true);
                    break;
                }
                catch (Exception error) when (delay <= 400 && error is IOException or UnauthorizedAccessException)
                {
                    Thread.Sleep(delay);
                }
            }
        }
        finally
        {
            File.Delete(temp);
        }
    }
}
