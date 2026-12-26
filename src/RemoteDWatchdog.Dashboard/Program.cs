using RemoteDWatchdog.Core;

namespace RemoteDWatchdog.Dashboard;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        using var showRequest = new EventWaitHandle(false, EventResetMode.AutoReset,
            @"Local\RemoteDWatchdog.Dashboard.Show", out var firstInstance);
        if (!firstInstance)
        {
            showRequest.Set();
            return;
        }

        using var form = new MainForm(new GuardStore(GuardStore.GetDirectory(args is ["--legacy-service"])), showRequest);
        Application.Run(form);

        if (form.PendingUpdate is { } launcher)
        {
            showRequest.Dispose();
            try
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(launcher)
                {
                    UseShellExecute = true,
                    WorkingDirectory = Path.GetDirectoryName(launcher)
                })?.Dispose();
            }
            catch (System.ComponentModel.Win32Exception error)
            {
                MessageBox.Show(error.Message, "Could not start update", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }
}

internal sealed class MainForm : Form
{
    private readonly GuardStore store;
    private readonly CountryLookup countries = new(Path.Combine(AppContext.BaseDirectory, "dbip-country-lite.mmdb"));
    private readonly Label status = new() { AutoEllipsis = true, Dock = DockStyle.Fill };
    private readonly Button unblock = new() { Text = "Unblock all", AutoSize = true, Enabled = false };
    private readonly DataGridView blocks = CreateGrid("IP address", "Country", "Service", "Expires (local time)", "Firewall");
    private readonly DataGridView requests = CreateGrid("Time (local)", "Source IP", "Country", "Service", "Account", "Result");
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 1500 };
    private readonly System.Windows.Forms.Timer recentTimer = new() { Interval = 30_000 };
    private const string CopyIpHint = "Double-click an IP to copy";
    private readonly Label blockCopyHint = CreateCopyHint();
    private readonly Label recentCopyHint = CreateCopyHint();
    private readonly System.Windows.Forms.Timer copyFeedbackTimer = new() { Interval = 3000 };
    private List<RdpBlock> displayedBlocks = [];
    private List<RdpRequest> displayedRequests = [];

    private readonly Icon appIcon;
    private readonly ContextMenuStrip trayMenu = new();
    private readonly NotifyIcon trayIcon = new();
    private bool exitRequested;
    private readonly HttpClient updateHttpClient = GitHubUpdates.CreateClient();
    private readonly CancellationTokenSource updateLifetime = new();
    private readonly System.Windows.Forms.Timer updateTimer = new() { Interval = 60 * 60 * 1000 };
    private readonly Label updateStatus = new() { AutoSize = true, Margin = new Padding(3, 8, 6, 0) };
    private readonly Button updateButton = new() { Text = "Check for updates", AutoSize = true };
    private GitHubUpdates.AvailableUpdate? availableUpdate;
    private bool updateBusy;

    public string? PendingUpdate { get; private set; }

    public MainForm(GuardStore store, EventWaitHandle showRequest)
    {
        this.store = store;
        Text = "RemoteDWatchdog";
        using (var iconStream = typeof(MainForm).Assembly.GetManifestResourceStream("RemoteDWatchdog.ico")
            ?? throw new InvalidOperationException("The dashboard icon is missing."))
        using (var loadedIcon = new Icon(iconStream))
            appIcon = (Icon)loadedIcon.Clone();
        Icon = appIcon;

        trayMenu.Items.Add("Open dashboard", null, (_, _) => ShowDashboard());
        trayMenu.Items.Add("Exit dashboard", null, (_, _) =>
        {
            exitRequested = true;
            Close();
        });
        trayIcon.Icon = appIcon;
        trayIcon.Text = "RemoteDWatchdog";
        trayIcon.ContextMenuStrip = trayMenu;
        trayIcon.MouseDoubleClick += (_, e) =>
        {
            if (e.Button == MouseButtons.Left)
                ShowDashboard();
        };
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(820, 630);
        ClientSize = new Size(1120, 790);
        SetColumnWeights(blocks, 21, 19, 20, 24, 16);
        SetColumnWeights(requests, 21, 17, 15, 15, 15, 17);
        Font = new Font("Segoe UI", 10);
        BackColor = Color.FromArgb(244, 247, 251);

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 6, Padding = new Padding(18) };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 42));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 58));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var top = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 2, RowCount = 1 };
        top.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        top.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        status.TextAlign = ContentAlignment.MiddleLeft;
        top.Controls.Add(status, 0, 0);
        var updates = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Dock = DockStyle.Fill };
        updates.Controls.Add(updateStatus);
        updates.Controls.Add(updateButton);
        top.Controls.Add(updates, 1, 0);
        layout.Controls.Add(top, 0, 0);

        var blockHeader = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            WrapContents = true,
            Padding = new Padding(0, 0, 0, 8)
        };
        blockHeader.Controls.Add(LabelFor("Blocked IP addresses"));
        blockHeader.Controls.Add(unblock);
        blockHeader.Controls.Add(blockCopyHint);
        layout.Controls.Add(blockHeader, 0, 1);
        layout.Controls.Add(blocks, 0, 2);
        var recentHeader = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            WrapContents = true,
            Padding = new Padding(0, 0, 0, 8)
        };
        recentHeader.Controls.Add(LabelFor("Last 10 sign-in events"));
        var refresh = new Button { Text = "Refresh", AutoSize = true };
        recentHeader.Controls.Add(refresh);
        recentHeader.Controls.Add(recentCopyHint);
        layout.Controls.Add(recentHeader, 0, 3);
        layout.Controls.Add(requests, 0, 4);
        layout.Controls.Add(new Label
        {
            Text = "IP geolocation by DB-IP.com",
            AutoSize = true,
            ForeColor = SystemColors.GrayText,
            Margin = new Padding(3, 6, 3, 0)
        }, 0, 5);
        var menu = new MenuStrip();
        menu.Items.Add("&Settings", null, (_, _) =>
        {
            using var settings = new SettingsDialog(store, Font);
            settings.ShowDialog(this);
        });
        MainMenuStrip = menu;
        Controls.Add(layout);
        Controls.Add(menu);

        unblock.Click += (_, _) => RequestUnblock();
        blocks.CellDoubleClick += (_, e) => CopyIp(blocks, e, 0, blockCopyHint);
        requests.CellDoubleClick += (_, e) => CopyIp(requests, e, 1, recentCopyHint);
        copyFeedbackTimer.Tick += (_, _) =>
        {
            copyFeedbackTimer.Stop();
            blockCopyHint.Text = recentCopyHint.Text = CopyIpHint;
        };
        timer.Tick += (_, _) =>
        {
            if (showRequest.WaitOne(0))
                ShowDashboard();
            RefreshDashboard();
        };
        refresh.Click += (_, _) => RefreshDashboard(refreshRequests: true);
        recentTimer.Tick += (_, _) => RefreshDashboard(refreshRequests: true);
        updateButton.Click += async (_, _) => await CheckOrInstallUpdateAsync(install: availableUpdate is not null);
        updateTimer.Tick += async (_, _) => await CheckOrInstallUpdateAsync(install: false);
        FormClosed += (_, _) => updateLifetime.Cancel();
        Shown += async (_, _) =>
        {
            RefreshDashboard(refreshRequests: true);
            trayIcon.Visible = true;
            timer.Start();
            recentTimer.Start();
            updateTimer.Start();
            await CheckOrInstallUpdateAsync(install: false);
        };
    }

    private async Task CheckOrInstallUpdateAsync(bool install)
    {
        if (updateBusy)
            return;

        var version = typeof(MainForm).Assembly.GetName().Version!;
        var updater = new GitHubUpdates(updateHttpClient);
        updateBusy = true;
        updateButton.Enabled = false;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(updateLifetime.Token);
        timeout.CancelAfter(TimeSpan.FromMinutes(2));

        try
        {
            if (install && availableUpdate is { } update)
            {
                updateStatus.Text = $"Downloading {update.Tag}â€¦";
                var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "RemoteDWatchdog.DotNet");
                var launcher = await updater.DownloadAsync(update, root, timeout.Token);
                if (IsDisposed)
                    return;

                PendingUpdate = launcher;
                exitRequested = true;
                Close();
                return;
            }

            availableUpdate = await updater.CheckAsync(version, timeout.Token);
            if (IsDisposed)
                return;

            updateStatus.Text = availableUpdate is { } latest
                ? $"Update {latest.Tag} available"
                : $"v{version.ToString(3)} is up to date";
        }
        catch (Exception error) when (error is HttpRequestException or IOException or InvalidDataException or UnauthorizedAccessException or
                                      System.Text.Json.JsonException or InvalidOperationException or OperationCanceledException)
        {
            if (IsDisposed)
                return;

            updateStatus.Text = install ? "Update failed" : "Could not check for updates";
            if (install)
                ShowError("Update failed", error);
        }
        finally
        {
            updateBusy = false;
            if (!IsDisposed)
            {
                updateButton.Text = availableUpdate is null ? "Check for updates" : "Update";
                updateButton.Enabled = true;
            }
        }
    }

    private void ShowDashboard()
    {
        Show();
        if (WindowState == FormWindowState.Minimized)
            WindowState = FormWindowState.Normal;
        Activate();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        base.OnFormClosing(e);
        if (e.CloseReason == CloseReason.UserClosing && !exitRequested)
        {
            e.Cancel = true;
            Hide();
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !IsDisposed)
        {
            updateLifetime.Cancel();
            updateLifetime.Dispose();
            updateHttpClient.Dispose();
            updateTimer.Dispose();
            timer.Dispose();
            recentTimer.Dispose();
            copyFeedbackTimer.Dispose();
            trayIcon.Dispose();
            trayMenu.Dispose();
            countries.Dispose();
            appIcon.Dispose();
        }
        base.Dispose(disposing);
    }

    private void RequestUnblock()
    {
        if (MessageBox.Show(this, "Remove all RemoteDWatchdog blocks and reset the attempt counters?", Text,
                MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            return;
        try
        {
            store.RequestUnblock();
            RefreshDashboard();
        }
        catch (Exception error) { ShowError("Unblock IP addresses", error); }
    }

    private void RefreshDashboard(bool refreshRequests = false)
    {
        try
        {
            var state = store.ReadState();
            var request = store.ReadUnblockRequest();
            var pending = request is not null && request.Id != state?.AcknowledgedUnblock;
            var online = state?.HeartbeatUtc is { } heartbeat && DateTimeOffset.UtcNow - heartbeat < TimeSpan.FromSeconds(30);
            var sqlStatus = state?.SqlInstances.Length > 0 ? $"  ·  SQL Server ({state.SqlInstances.Length})" : "";
            status.Text = state?.Error is { } error ? $"Monitor error: {error}" :
                state?.SqlError is { } sqlError ? $"SQL Server error: {sqlError}" :
                pending && online ? "Unblock request queued…" :
                online ? $"Monitoring RDP on port {state!.Port}{sqlStatus}" : "Windows service is offline or starting.";
            status.ForeColor = online && state?.Error is null && state?.SqlError is null
                ? Color.FromArgb(17, 102, 72) : Color.FromArgb(143, 66, 30);
            unblock.Enabled = !pending && state?.Blocks.Count > 0;
            if (state is null)
            {
                displayedBlocks = [];
                displayedRequests = [];
                blocks.Rows.Clear();
                requests.Rows.Clear();
                return;
            }

            if (!displayedBlocks.SequenceEqual(state.Blocks))
            {
                displayedBlocks = state.Blocks;
                blocks.Rows.Clear();
                foreach (var block in state.Blocks.OrderBy(block => block.UntilUtc))
                    blocks.Rows.Add(block.Ip, countries.FindCountry(block.Ip), ServiceName(block.SqlInstance),
                        block.UntilUtc.ToLocalTime().ToString("g"), block.Applied ? "Installed" : "Pending");
            }
            if (refreshRequests && !displayedRequests.SequenceEqual(state.Recent))
            {
                displayedRequests = state.Recent;
                requests.Rows.Clear();
                foreach (var item in state.Recent)
                    requests.Rows.Add(item.Utc.ToLocalTime().ToString("G"), item.Ip, countries.FindCountry(item.Ip),
                        ServiceName(item.SqlInstance), item.Account, item.Result);
            }
        }
        catch (Exception error)
        {
            status.Text = $"Dashboard error: {error.Message}";
            unblock.Enabled = false;
        }
    }

    private static string ServiceName(string? instance) => instance switch
    {
        null => "RDP",
        "MSSQLSERVER" => "SQL Server",
        _ => "SQL / " + instance.Replace("MSSQL$", "", StringComparison.OrdinalIgnoreCase)
    };

    private void ShowError(string action, Exception error) =>
        MessageBox.Show(this, error.Message, action, MessageBoxButtons.OK, MessageBoxIcon.Error);

    private void CopyIp(DataGridView grid, DataGridViewCellEventArgs e, int ipColumn, Label feedback)
    {
        if (e.RowIndex < 0 || e.RowIndex >= grid.Rows.Count || e.ColumnIndex != ipColumn ||
            grid.Rows[e.RowIndex].Cells[ipColumn].Value is not string ip || string.IsNullOrWhiteSpace(ip))
            return;

        try
        {
            Clipboard.SetText(ip);
            feedback.Text = "IP copied.";
        }
        catch (System.Runtime.InteropServices.ExternalException)
        {
            feedback.Text = "Couldn't copy. Try again.";
        }

        copyFeedbackTimer.Stop();
        copyFeedbackTimer.Start();
    }

    private static Label CreateCopyHint() => new()
    {
        Text = CopyIpHint,
        AutoSize = true,
        Font = new Font("Segoe UI", 9),
        ForeColor = SystemColors.GrayText,
        Margin = new Padding(12, 10, 3, 0)
    };

    private static Label LabelFor(string text) =>
        new() { Text = text, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(4, 8, 6, 4) };

    private static void SetColumnWeights(DataGridView grid, params float[] weights)
    {
        for (var index = 0; index < weights.Length; index++)
            grid.Columns[index].FillWeight = weights[index];
    }

    private static DataGridView CreateGrid(params string[] headings)
    {
        var grid = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = Color.White
        };
        grid.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(238, 244, 250);
        foreach (var heading in headings)
            grid.Columns.Add(heading, heading);
        return grid;
    }
}
