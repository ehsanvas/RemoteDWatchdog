using RemoteDWatchdog.Core;

namespace RemoteDWatchdog.Dashboard;

internal sealed class SettingsDialog : Form
{
    private readonly GuardStore store;
    private readonly NumericUpDown threshold = new() { Minimum = 1, Maximum = 10000, Width = 105 };
    private readonly NumericUpDown window = new() { Minimum = 1, Maximum = 1440, Width = 105 };
    private readonly TextBox exempt = new() { Dock = DockStyle.Fill, PlaceholderText = "Optional IPv4 or IPv6 addresses" };

    public SettingsDialog(GuardStore store, Font font)
    {
        this.store = store;
        Text = "RemoteDWatchdog Settings";
        Font = font;
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MinimizeBox = false;
        MaximizeBox = false;
        ShowInTaskbar = false;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;

        var fields = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ColumnCount = 2,
            RowCount = 5,
            Padding = new Padding(16),
            MinimumSize = new Size(480, 0)
        };
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        fields.Controls.Add(FieldLabel("Allowed RDP failures", threshold), 0, 0);
        fields.Controls.Add(threshold, 1, 0);
        fields.Controls.Add(FieldLabel("Time window (minutes)", window), 0, 1);
        fields.Controls.Add(window, 1, 1);
        fields.Controls.Add(FieldLabel("Exempt IPs", exempt), 0, 2);
        fields.Controls.Add(exempt, 1, 2);

        var hint = new Label
        {
            Text = "Separate exempt IP addresses with commas.\nSQL Server allows 10 failures per instance.\nBoth services use this window and exempt list.",
            AutoSize = true,
            ForeColor = SystemColors.GrayText
        };
        fields.Controls.Add(hint, 1, 3);

        var buttons = new FlowLayoutPanel
        {
            AutoSize = true,
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = false,
            Margin = new Padding(0, 12, 0, 0)
        };
        var save = new Button { Text = "Save", AutoSize = true };
        var cancel = new Button { Text = "Cancel", AutoSize = true, DialogResult = DialogResult.Cancel };
        buttons.Controls.Add(cancel);
        buttons.Controls.Add(save);
        fields.Controls.Add(buttons, 0, 4);
        fields.SetColumnSpan(buttons, 2);
        Controls.Add(fields);
        AcceptButton = save;
        CancelButton = cancel;

        Shown += (_, _) => LoadSettings();
        save.Click += (_, _) => SaveSettings();
    }

    private void LoadSettings()
    {
        var settings = new GuardSettings();
        try
        {
            var saved = store.ReadSettings();
            saved.Validate();
            settings = saved;
        }
        catch (Exception error)
        {
            MessageBox.Show(this, error.Message, "Read settings", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }

        threshold.Value = settings.Threshold;
        window.Value = settings.WindowMinutes;
        exempt.Text = settings.ExemptIps;
    }

    private void SaveSettings()
    {
        try
        {
            var settings = new GuardSettings((int)threshold.Value, (int)window.Value, exempt.Text);
            store.SaveSettings(settings with { ExemptIps = string.Join(", ", settings.Validate()) });
            DialogResult = DialogResult.OK;
        }
        catch (Exception error)
        {
            MessageBox.Show(this, error.Message, "Save settings", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private static Label FieldLabel(string text, Control input)
    {
        input.AccessibleName = text;
        return new Label { Text = text, AutoSize = true, Anchor = AnchorStyles.Left };
    }
}
