using System.Net;
using MaxMind.Db;
using RemoteDWatchdog.Core;

namespace RemoteDWatchdog.Dashboard;

internal sealed class CountryLookup : IDisposable
{
    private readonly Reader? reader;

    public CountryLookup(string databasePath)
    {
        try { reader = new Reader(databasePath); }
        catch (Exception error) when (IsLookupError(error))
        {
            System.Diagnostics.Trace.TraceWarning("Could not open the IP country database: {0}", error.Message);
        }
    }

    public string FindCountry(string ip)
    {
        var normalized = GuardAddress.Normalize(ip);
        if (reader is null || normalized is null)
            return "Unknown";

        try
        {
            var result = reader.Find<Dictionary<string, object>>(IPAddress.Parse(normalized));
            if (result is null || !result.TryGetValue("country", out var value) ||
                value is not IReadOnlyDictionary<string, object> country)
                return "Unknown";

            if (country.TryGetValue("names", out var namesValue) &&
                namesValue is IReadOnlyDictionary<string, object> names &&
                names.TryGetValue("en", out var name) && name is string text &&
                !string.IsNullOrWhiteSpace(text))
                return text;

            return country.TryGetValue("iso_code", out var code) && code is string { Length: 2 } iso && iso != "ZZ"
                ? iso : "Unknown";
        }
        catch (Exception error) when (IsLookupError(error))
        {
            return "Unknown";
        }
    }

    public void Dispose() => reader?.Dispose();

    private static bool IsLookupError(Exception error) =>
        error is IOException or UnauthorizedAccessException or ArgumentException or InvalidDatabaseException;
}
