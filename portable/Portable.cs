using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

internal static class Portable
{
    private const string ServiceName = "RemoteDWatchdogDotNet";
    private const string LegacyServiceName = "RdpGuardDotNet";
    private const string ResourceName = "RemoteDWatchdog.Portable.zip";
    private const string Worker = @"Service\RemoteDWatchdog.Service.dll";
    private const string Dashboard = @"Dashboard\RemoteDWatchdog.Dashboard.dll";
    private static readonly string ProgramFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
    private static readonly string Dotnet = Path.Combine(ProgramFiles, @"dotnet\dotnet.exe");

    [STAThread]
    private static int Main(string[] args)
    {
        bool verify = args.Length == 1 && args[0] == "--verify-package";
        try
        {
            if (verify)
            {
                using (var archive = new ZipArchive(OpenPayload(), ZipArchiveMode.Read))
                    VerifyPackage(archive);
                return 0;
            }

            VerifyRuntime();
            using (var identity = WindowsIdentity.GetCurrent())
            {
                if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                {
                    Process.Start(new ProcessStartInfo(Application.ExecutablePath) { UseShellExecute = true, Verb = "runas" });
                    return 0;
                }
            }

            string dashboard;
            bool legacy;
            using (var mutex = new Mutex(false, @"Global\RemoteDWatchdog.Portable"))
            {
                try
                {
                    if (!mutex.WaitOne(TimeSpan.FromSeconds(30)))
                        throw new InvalidOperationException("Another RemoteDWatchdog update is in progress.");
                }
                catch (AbandonedMutexException) { }
                try
                {
                    dashboard = Update(out legacy);
                    InstallLauncherAndShortcuts();
                }
                finally { mutex.ReleaseMutex(); }
            }

            Process.Start(new ProcessStartInfo(Dotnet, Quote(dashboard) + (legacy ? " --legacy-service" : ""))
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = Path.GetDirectoryName(dashboard)
            });
            return 0;
        }
        catch (System.ComponentModel.Win32Exception error)
        {
            if (!verify && error.NativeErrorCode != 1223)
                ShowError(error);
            return 1;
        }
        catch (Exception error)
        {
            if (!verify) ShowError(error);
            return 1;
        }
    }

    private static void ShowError(Exception error)
    {
        MessageBox.Show(error.Message, "RemoteDWatchdog", MessageBoxButtons.OK, MessageBoxIcon.Error);
    }

    private static void InstallLauncherAndShortcuts()
    {
        var appRoot = Path.Combine(ProgramFiles, "RemoteDWatchdog.DotNet");
        var launcher = Path.Combine(appRoot, "RemoteDWatchdog.exe");
        var source = Application.ExecutablePath;
        if (!String.Equals(source, launcher, StringComparison.OrdinalIgnoreCase))
        {
            var temporary = Path.Combine(appRoot, Guid.NewGuid().ToString("N") + ".exe");
            try
            {
                File.Copy(source, temporary);
                GrantUsersReadAccess(temporary);
                if (File.Exists(launcher))
                    File.Replace(temporary, launcher, null);
                else
                    File.Move(temporary, launcher);
            }
            finally { File.Delete(temporary); }
        }

        var marker = Path.Combine(appRoot, "shortcuts-created");
        bool firstRun = !File.Exists(marker);
        string icon = InstallShortcutIcon(appRoot) + ",0";

        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true));
        foreach (var folder in new[]
        {
            Environment.SpecialFolder.CommonPrograms, Environment.SpecialFolder.CommonDesktopDirectory
        })
        {
            var directory = Environment.GetFolderPath(folder);
            if (String.IsNullOrEmpty(directory))
                throw new DirectoryNotFoundException("Could not locate the Windows shortcut directory.");
            var path = Path.Combine(directory, "RemoteDWatchdog.lnk");
            if (!firstRun && !File.Exists(path))
                continue;

            dynamic shortcut = shell.CreateShortcut(path);
            if (!firstRun && (!String.Equals((string)shortcut.TargetPath, launcher, StringComparison.OrdinalIgnoreCase) ||
                String.Equals((string)shortcut.IconLocation, icon, StringComparison.OrdinalIgnoreCase)))
                continue;

            shortcut.TargetPath = launcher;
            shortcut.WorkingDirectory = appRoot;
            shortcut.Description = "Open RemoteDWatchdog";
            shortcut.IconLocation = icon;
            shortcut.Save();
        }
        if (firstRun)
            using (File.Create(marker)) { }
    }

    private static string InstallShortcutIcon(string appRoot)
    {
        using (var icon = Assembly.GetExecutingAssembly().GetManifestResourceStream("RemoteDWatchdog.Shortcut.ico"))
        using (var sha256 = SHA256.Create())
        {
            if (icon == null)
                throw new InvalidDataException("The shortcut icon is missing.");
            var id = BitConverter.ToString(sha256.ComputeHash(icon)).Replace("-", "");
            var path = Path.Combine(appRoot, "RemoteDWatchdog-" + id + ".ico");
            if (File.Exists(path))
                return path;

            icon.Position = 0;
            var temporary = Path.Combine(appRoot, Guid.NewGuid().ToString("N") + ".ico");
            try
            {
                using (var file = File.Create(temporary))
                    icon.CopyTo(file);
                GrantUsersReadAccess(temporary);
                File.Move(temporary, path);
            }
            finally { File.Delete(temporary); }
            return path;
        }
    }

    private static void GrantUsersReadAccess(string path)
    {
        var security = File.GetAccessControl(path);
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.ReadAndExecute, AccessControlType.Allow));
        File.SetAccessControl(path, security);
    }

    private static void VerifyRuntime()
    {
        const string required = ".NET 10 Desktop Runtime is required. Install the x64 version from Microsoft and reopen RemoteDWatchdog.";
        if (!Environment.Is64BitProcess || !File.Exists(Dotnet))
            throw new InvalidOperationException(required);
        var runtimes = Run(Dotnet, "--list-runtimes");
        if (!Regex.IsMatch(runtimes, @"^Microsoft\.WindowsDesktop\.App 10\.0\.\d+ \[", RegexOptions.Multiline) ||
            !Regex.IsMatch(runtimes, @"^Microsoft\.NETCore\.App 10\.0\.\d+ \[", RegexOptions.Multiline))
            throw new InvalidOperationException(required);
    }

    private static string Update(out bool legacy)
    {
        var names = ServiceController.GetServices();
        var existing = names.Select(s => s.ServiceName).Where(n => n == ServiceName || n == LegacyServiceName).ToArray();
        foreach (var service in names)
            service.Dispose();
        if (existing.Length > 1)
            throw new InvalidOperationException("Both RdpGuard and RemoteDWatchdog services exist. Keep only one before running the portable update.");

        legacy = existing.Length == 1 && existing[0] == LegacyServiceName;
        string name = legacy ? LegacyServiceName : ServiceName;
        var appRoot = Path.Combine(ProgramFiles, "RemoteDWatchdog.DotNet");
        var dataRoot = legacy ? Path.Combine(ProgramFiles, "RdpGuard.DotNet") : appRoot;
        var data = Path.Combine(dataRoot, "data");
        EnsureProtectedDirectory(appRoot, allowLauncherAccess: true);
        if (legacy)
            RejectReparsePoint(dataRoot);
        EnsureProtectedDirectory(data);
        var release = StageRelease(appRoot);
        var worker = Path.Combine(release, Worker);
        var dashboard = Path.Combine(release, Dashboard);
        var command = Quote(Dotnet) + " " + Quote(worker) + (legacy ? " --legacy-service" : "");

        using (var service = new ServiceController(name))
        using (var registry = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name))
        {
            var original = registry == null ? null : (string)registry.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            var startup = registry == null ? 2 : (int)registry.GetValue("Start", 2);
            var running = original != null && service.Status == ServiceControllerStatus.Running;
            if (running && String.Equals(original, command, StringComparison.OrdinalIgnoreCase))
                return dashboard;

            bool updated = false;
            try
            {
                if (original == null)
                {
                    EnableAudit();
                    Sc("create", name, "binPath=", command, "start=", "auto", "DisplayName=", "RemoteDWatchdog");
                    updated = true;
                }
                else
                {
                    Stop(service);
                    Sc("config", name, "binPath=", command);
                    updated = true;
                    if (startup == 4)
                        Sc("config", name, "start=", "demand");
                }

                var started = DateTimeOffset.UtcNow;
                service.Refresh();
                service.Start();
                service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
                WaitForHeartbeat(service, data, started);
                return dashboard;
            }
            catch (Exception updateError)
            {
                try
                {
                    if (updated)
                    {
                        Stop(service);
                        if (original == null)
                            Sc("delete", name);
                        else
                        {
                            Sc("config", name, "binPath=", original);
                            if (startup == 4)
                                Sc("config", name, "start=", "disabled");
                        }
                    }
                    if (running)
                    {
                        service.Refresh();
                        if (service.Status == ServiceControllerStatus.Stopped)
                        {
                            service.Start();
                            service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
                        }
                    }
                }
                catch (Exception rollbackError)
                {
                    throw new InvalidOperationException(updateError.Message + Environment.NewLine +
                        "Could not restore the previous service: " + rollbackError.Message, updateError);
                }
                throw;
            }
        }
    }

    private static void Stop(ServiceController service)
    {
        service.Refresh();
        if (service.Status == ServiceControllerStatus.Stopped)
            return;
        if (service.Status != ServiceControllerStatus.StopPending)
            service.Stop();
        service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
    }

    private static void EnableAudit()
    {
        Run(Path.Combine(Environment.SystemDirectory, "auditpol.exe"), "/set",
            "/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}", "/success:enable", "/failure:enable");
        Run(Path.Combine(Environment.SystemDirectory, "wevtutil.exe"), "sl",
            "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational", "/e:true");
    }

    private static void WaitForHeartbeat(ServiceController service, string data, DateTimeOffset started)
    {
        string error = null;
        var serializer = new JavaScriptSerializer { MaxJsonLength = Int32.MaxValue };
        var deadline = DateTimeOffset.UtcNow.AddSeconds(30);
        do
        {
            var state = Path.Combine(data, "state.json");
            try
            {
                using (var file = new FileStream(state, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var reader = new StreamReader(file))
                {
                    var snapshot = serializer.Deserialize<Dictionary<string, object>>(reader.ReadToEnd());
                    object heartbeat;
                    object status;
                    snapshot.TryGetValue("Error", out status);
                    error = status as string;
                    DateTimeOffset stamp;
                    if (snapshot.TryGetValue("HeartbeatUtc", out heartbeat) &&
                        DateTimeOffset.TryParse(heartbeat as string, CultureInfo.InvariantCulture, DateTimeStyles.None, out stamp) &&
                        stamp >= started && String.IsNullOrEmpty(error))
                        return;
                }
            }
            catch (FileNotFoundException) { }
            Thread.Sleep(300);
            service.Refresh();
        } while (DateTimeOffset.UtcNow < deadline && service.Status == ServiceControllerStatus.Running);
        throw new InvalidOperationException("The new service did not report healthy monitoring. " + error);
    }

    private static string StageRelease(string appRoot)
    {
        string digest;
        using (var hash = SHA256.Create())
        using (var file = OpenPayload())
            digest = BitConverter.ToString(hash.ComputeHash(file)).Replace("-", "");
        var releases = Path.Combine(appRoot, "releases");
        EnsureProtectedDirectory(releases);
        var release = Path.Combine(releases, digest);
        if (Directory.Exists(release))
        {
            RejectReparsePoint(release);
            return release;
        }

        var staging = Path.Combine(releases, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(staging);
        try
        {
            using (var archive = new ZipArchive(OpenPayload(), ZipArchiveMode.Read))
            {
                VerifyPackage(archive);
                archive.ExtractToDirectory(staging);
            }
            Directory.Move(staging, release);
            return release;
        }
        finally
        {
            if (Directory.Exists(staging) && String.Equals(Path.GetDirectoryName(staging), releases, StringComparison.OrdinalIgnoreCase))
                Directory.Delete(staging, true);
        }
    }

    private static void VerifyPackage(ZipArchive archive)
    {
        foreach (var name in new[]
        {
            "Service/RemoteDWatchdog.Service.dll", "Service/RemoteDWatchdog.Service.deps.json",
            "Service/RemoteDWatchdog.Service.runtimeconfig.json", "Dashboard/RemoteDWatchdog.Dashboard.dll",
            "Dashboard/RemoteDWatchdog.Dashboard.deps.json", "Dashboard/RemoteDWatchdog.Dashboard.runtimeconfig.json"
        })
        {
            var entry = archive.GetEntry(name);
            if (entry == null || entry.Length == 0)
                throw new InvalidDataException("Portable package entry is missing: " + name);
        }
        foreach (var entry in archive.Entries)
        {
            if (!Regex.IsMatch(entry.FullName, @"^(Service|Dashboard)/[a-zA-Z0-9_.-]+(/[a-zA-Z0-9_.-]+)*$") ||
                entry.FullName.Split('/').Any(part => part == "." || part == ".."))
                throw new InvalidDataException("Invalid portable package entry: " + entry.FullName);
        }
    }

    private static void EnsureProtectedDirectory(string path, bool allowLauncherAccess = false)
    {
        if (Directory.Exists(path))
            RejectReparsePoint(path);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        security.SetOwner(admins);
        foreach (var sid in new[] { admins, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null) })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        if (allowLauncherAccess)
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ReadAndExecute, AccessControlType.Allow));
        var directory = Directory.CreateDirectory(path, security);
        directory.SetAccessControl(security);
    }

    private static void RejectReparsePoint(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("File system links are unsupported in the service directory: " + path);
    }

    private static Stream OpenPayload()
    {
        var payload = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName);
        if (payload == null)
            throw new InvalidDataException("Portable application payload is missing.");
        return payload;
    }

    private static void Sc(params string[] args)
    {
        Run(Path.Combine(Environment.SystemDirectory, "sc.exe"), args);
    }

    private static string Run(string executable, params string[] args)
    {
        var info = new ProcessStartInfo(executable, String.Join(" ", args.Select(Quote)))
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        using (var process = Process.Start(info))
        {
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(30000))
            {
                process.Kill();
                throw new System.TimeoutException(Path.GetFileName(executable) + " timed out.");
            }
            if (process.ExitCode != 0)
                throw new InvalidOperationException(Path.GetFileName(executable) + " failed (" +
                    process.ExitCode + "): " + (stdout.Result + Environment.NewLine + stderr.Result).Trim());
            return stdout.Result;
        }
    }

    private static string Quote(string value)
    {
        return "\"" + Regex.Replace(value, "(\\\\*)(\"|$)", match =>
            new string('\\', match.Groups[1].Length * 2 + (match.Groups[2].Length != 0 ? 1 : 0)) +
            match.Groups[2].Value) + "\"";
    }
}
