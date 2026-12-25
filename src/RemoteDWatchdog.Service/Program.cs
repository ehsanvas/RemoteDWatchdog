using System.ServiceProcess;

namespace RemoteDWatchdog.Service;

internal static class Program
{
    public static async Task Main(string[] args)
    {
        if (args is ["--clear-rules"])
        {
            new WindowsFirewall().Sync([], 0, new Dictionary<string, string>());
            return;
        }

        if (args is ["--console"])
        {
            using var stop = new CancellationTokenSource();
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
            try { await new GuardMonitor().RunAsync(stop.Token); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            return;
        }

        using var service = new GuardWindowsService(args is ["--legacy-service"]);
        ServiceBase.Run(service);
    }
}

internal sealed class GuardWindowsService : ServiceBase
{
    internal const string Name = "RemoteDWatchdogDotNet";
    private readonly bool legacy;
    private CancellationTokenSource? stopping;
    private Task? worker;

    public GuardWindowsService(bool legacy)
    {
        this.legacy = legacy;
        ServiceName = legacy ? "RdpGuardDotNet" : Name;
        CanStop = true;
        CanShutdown = true;
    }

    protected override void OnStart(string[] args)
    {
        stopping = new CancellationTokenSource();
        var token = stopping.Token;
        worker = Task.Run(async () =>
        {
            try { await new GuardMonitor(legacy).RunAsync(token); }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { }
            catch (Exception error)
            {
                try { EventLog.WriteEntry(error.ToString(), System.Diagnostics.EventLogEntryType.Error); }
                finally { Environment.Exit(1); }
            }
        });
    }

    protected override void OnStop()
    {
        stopping?.Cancel();
        worker?.Wait(TimeSpan.FromSeconds(20));
        stopping?.Dispose();
        stopping = null;
    }

    protected override void OnShutdown() => OnStop();
}
