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
    }
}

internal sealed class MainForm : Form
{
    private readonly GuardStore store;
    private readonly CountryLookup countries = new(Path.Combine(AppContext.BaseDirectory, "dbip-country-lite.mmdb"));
    private readonly Label status = new() { AutoEllipsis = true, Dock = DockStyle.Fill };
    private readonly NumericUpDown threshold = new() { Minimum = 1, Maximum = 10000, Width = 76 };
    private readonly NumericUpDown window = new() { Minimum = 1, Maximum = 1440, Width = 72 };
    private readonly TextBox exempt = new() { Dock = DockStyle.Fill, PlaceholderText = "Optional IPv4 or IPv6 addresses" };
    private readonly Button save = new() { Text = "Save settings", AutoSize = true };
    private readonly Button unblock = new() { Text = "Unblock all", AutoSize = true, Enabled = false };
    private readonly DataGridView blocks = CreateGrid("IP address", "Country", "Expires (local time)", "Firewall");
    private readonly DataGridView requests = CreateGrid("Time (local)", "Source IP", "Country", "Account", "Result");
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 1500 };
    private readonly System.Windows.Forms.Timer recentTimer = new() { Interval = 30_000 };
    private List<RdpBlock> displayedBlocks = [];
    private List<RdpRequest> displayedRequests = [];

    private readonly Icon appIcon;
    private readonly ContextMenuStrip trayMenu = new();
    private readonly NotifyIcon trayIcon = new();
    private bool exitRequested;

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
        ClientSize = new Size(1020, 740);
        SetColumnWeights(blocks, 24, 26, 30, 20);
        SetColumnWeights(requests, 24, 21, 20, 16, 19);
        Font = new Font("Segoe UI", 10);
        BackColor = Color.FromArgb(244, 247, 251);

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 7, Padding = new Padding(18) };
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 34));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 83));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 42));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 42));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 58));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.Controls.Add(status, 0, 0);

        var fields = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 5, RowCount = 2 };
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        fields.RowStyles.Add(new RowStyle(SizeType.Percent, 50));
        fields.RowStyles.Add(new RowStyle(SizeType.Percent, 50));
        fields.Controls.Add(LabelFor("Block after more than"), 0, 0);
        fields.Controls.Add(threshold, 1, 0);
        fields.Controls.Add(LabelFor("failed attempts within"), 2, 0);
        fields.Controls.Add(window, 3, 0);
        fields.Controls.Add(LabelFor("minutes"), 4, 0);
        fields.Controls.Add(LabelFor("Exempt IPs"), 0, 1);
        fields.Controls.Add(exempt, 1, 1);
        fields.SetColumnSpan(exempt, 3);
        fields.Controls.Add(save, 4, 1);

        var blockHeader = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false };
        blockHeader.Controls.Add(LabelFor("Blocked IP addresses"));
        blockHeader.Controls.Add(unblock);
        layout.Controls.Add(fields, 0, 1);
        layout.Controls.Add(blockHeader, 0, 2);
        layout.Controls.Add(blocks, 0, 3);
        var recentHeader = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            WrapContents = false,
            Padding = new Padding(0, 0, 0, 8)
        };
        recentHeader.Controls.Add(LabelFor("Last 10 RDP sign-in events"));
        var refresh = new Button { Text = "Refresh", AutoSize = true };
        recentHeader.Controls.Add(refresh);
        layout.Controls.Add(recentHeader, 0, 4);
        layout.Controls.Add(requests, 0, 5);
        layout.Controls.Add(new Label
        {
            Text = "IP geolocation by DB-IP.com",
            AutoSize = true,
            ForeColor = SystemColors.GrayText,
            Margin = new Padding(3, 6, 3, 0)
        }, 0, 6);
        Controls.Add(layout);

        save.Click += (_, _) => SaveSettings();
        unblock.Click += (_, _) => RequestUnblock();
        timer.Tick += (_, _) =>
        {
            if (showRequest.WaitOne(0))
                ShowDashboard();
            RefreshDashboard();
        };
        refresh.Click += (_, _) => RefreshDashboard(refreshRequests: true);
        recentTimer.Tick += (_, _) => RefreshDashboard(refreshRequests: true);
        Shown += (_, _) =>
        {
            LoadSettings();
            RefreshDashboard(refreshRequests: true);
            trayIcon.Visible = true;
            timer.Start();
            recentTimer.Start();
        };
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
        if (disposing)
        {
            timer.Dispose();
            recentTimer.Dispose();
            trayIcon.Dispose();
            trayMenu.Dispose();
            countries.Dispose();
            appIcon.Dispose();
        }
        base.Dispose(disposing);
    }

    private void LoadSettings()
    {
        try
        {
            var settings = store.ReadSettings();
            settings.Validate();
            threshold.Value = settings.Threshold;
            window.Value = settings.WindowMinutes;
            exempt.Text = settings.ExemptIps;
        }
        catch (Exception error)
        {
            threshold.Value = 10;
            window.Value = 15;
            ShowError("Read settings", error);
        }
    }

    private void SaveSettings()
    {
        try
        {
            var settings = new GuardSettings((int)threshold.Value, (int)window.Value, exempt.Text);
            settings = settings with { ExemptIps = string.Join(", ", settings.Validate()) };
            store.SaveSettings(settings);
            exempt.Text = settings.ExemptIps;
            MessageBox.Show(this, "The monitor will read the saved settings on its next check.", Text,
                MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception error) { ShowError("Save settings", error); }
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
            status.Text = state?.Error is { } error ? $"Monitor error: {error}" :
                pending && online ? "Unblock request queued…" :
                online ? $"Monitoring RDP on port {state!.Port}" : "Windows service is offline or starting.";
            status.ForeColor = online && state?.Error is null ? Color.FromArgb(17, 102, 72) : Color.FromArgb(143, 66, 30);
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
                    blocks.Rows.Add(block.Ip, countries.FindCountry(block.Ip), block.UntilUtc.ToLocalTime().ToString("g"), block.Applied ? "Installed" : "Pending");
            }
            if (refreshRequests && !displayedRequests.SequenceEqual(state.Recent))
            {
                displayedRequests = state.Recent;
                requests.Rows.Clear();
                foreach (var item in state.Recent)
                    requests.Rows.Add(item.Utc.ToLocalTime().ToString("G"), item.Ip, countries.FindCountry(item.Ip), item.Account, item.Result);
            }
        }
        catch (Exception error)
        {
            status.Text = $"Dashboard error: {error.Message}";
            unblock.Enabled = false;
        }
    }

    private void ShowError(string action, Exception error) =>
        MessageBox.Show(this, error.Message, action, MessageBoxButtons.OK, MessageBoxIcon.Error);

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
