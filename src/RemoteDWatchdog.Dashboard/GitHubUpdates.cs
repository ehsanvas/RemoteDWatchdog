using System.IO.Compression;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace RemoteDWatchdog.Dashboard;

internal sealed class GitHubUpdates(HttpClient client)
{
    private const string Repository = "ehsanvas/RemoteDWatchdog";
    private const string Executable = "RemoteDWatchdog.exe";
    private const long MaximumPackageBytes = 64 * 1024 * 1024;

    public static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromMinutes(2) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("RemoteDWatchdog");
        return client;
    }

    public async Task<AvailableUpdate?> CheckAsync(Version installed, CancellationToken cancellationToken)
    {
        var release = await client.GetFromJsonAsync<GitHubRelease>(
            $"https://api.github.com/repos/{Repository}/releases/latest", cancellationToken).ConfigureAwait(false);
        var tag = release?.Tag;
        if (tag is null || !tag.StartsWith('v') ||
            !Version.TryParse(tag[1..], out var version) || version <= installed ||
            tag != $"v{version.Major}.{version.Minor}.{version.Build}")
            return null;

        var name = $"RemoteDWatchdog-{tag}-win-x64.zip";
        var asset = release?.Assets?.SingleOrDefault(a => a.Name == name);
        if (asset is null || asset.Size <= 0 || asset.Size > MaximumPackageBytes ||
            asset.Digest is not { Length: 71 } digest || !digest.StartsWith("sha256:", StringComparison.Ordinal) ||
            !digest[7..].All(Uri.IsHexDigit))
            throw new InvalidDataException($"Release {tag} has no verified Windows x64 update package.");

        var download = new Uri($"https://github.com/{Repository}/releases/download/{tag}/{name}");
        return new AvailableUpdate(tag, download, asset.Size, digest[7..]);
    }

    public async Task<string> DownloadAsync(AvailableUpdate update, string appDirectory, CancellationToken cancellationToken)
    {
        if ((File.GetAttributes(appDirectory) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("The installed application directory is a file system link.");

        var directory = Directory.CreateDirectory(Path.Combine(appDirectory, "update-" + Guid.NewGuid().ToString("N"))).FullName;
        var zipPath = Path.Combine(directory, "update.zip");
        var executable = Path.Combine(directory, Executable);
        bool ready = false;
        try
        {
            using var response = await client.GetAsync(update.Download, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            using var content = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            using (var package = new FileStream(zipPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 81920, useAsync: true))
            {
                var buffer = new byte[81920];
                int read;
                while ((read = await content.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) != 0)
                {
                    if (package.Length + read > update.Bytes)
                        throw new InvalidDataException("The update package is larger than expected.");
                    await package.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                }

                package.Position = 0;
                var actual = Convert.ToHexString(await SHA256.HashDataAsync(package, cancellationToken).ConfigureAwait(false));
                if (package.Length != update.Bytes || !actual.Equals(update.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("The update package did not match the SHA-256 digest published by GitHub.");

                package.Position = 0;
                using var archive = new ZipArchive(package, ZipArchiveMode.Read);
                var entry = archive.Entries.SingleOrDefault(item => item.FullName == Executable);
                if (entry is null || entry.Length <= 0 || entry.Length > MaximumPackageBytes)
                    throw new InvalidDataException("The update package does not contain a valid launcher entry.");
                using var source = entry.Open();
                using var target = new FileStream(executable, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, useAsync: true);
                await source.CopyToAsync(target, cancellationToken).ConfigureAwait(false);
            }

            ready = true;
            return executable;
        }
        finally
        {
            File.Delete(zipPath);
            if (!ready)
            {
                File.Delete(executable);
                Directory.Delete(directory);
            }
        }
    }

    internal sealed record AvailableUpdate(string Tag, Uri Download, long Bytes, string Sha256);
    private sealed record GitHubRelease(
        [property: JsonPropertyName("tag_name")] string Tag,
        [property: JsonPropertyName("assets")] GitHubAsset[] Assets);
    private sealed record GitHubAsset(
        [property: JsonPropertyName("name")] string Name,
        [property: JsonPropertyName("size")] long Size,
        [property: JsonPropertyName("digest")] string? Digest);
}
