using System.Drawing;
using System.Windows;
using AegisAV.Shared;
using WinForms = System.Windows.Forms;

namespace AegisAV.App.Services;

/// <summary>Notification-area icon. On Windows 10/11 its balloon tips appear as native notifications.</summary>
public sealed class TrayIcon : IDisposable
{
    private readonly WinForms.NotifyIcon _icon;
    private readonly WinForms.ToolStripMenuItem _shieldItem;

    public event Action? OpenRequested;
    public event Action? QuickScanRequested;
    public event Action? UpdateRequested;
    public event Action<bool>? ShieldToggled;
    public event Action? ExitRequested;

    public TrayIcon()
    {
        _icon = new WinForms.NotifyIcon
        {
            Text = "AegisAV",
            Icon = LoadIcon(),
            Visible = true
        };

        var menu = new WinForms.ContextMenuStrip();
        var open = new WinForms.ToolStripMenuItem("Open AegisAV") { Font = new Font(WinForms.Control.DefaultFont, System.Drawing.FontStyle.Bold) };
        open.Click += (_, _) => OpenRequested?.Invoke();
        var scan = new WinForms.ToolStripMenuItem("Quick scan");
        scan.Click += (_, _) => QuickScanRequested?.Invoke();
        var update = new WinForms.ToolStripMenuItem("Update virus definitions");
        update.Click += (_, _) => UpdateRequested?.Invoke();
        _shieldItem = new WinForms.ToolStripMenuItem("Real-time protection") { CheckOnClick = true };
        _shieldItem.Click += (_, _) => ShieldToggled?.Invoke(_shieldItem.Checked);
        var exit = new WinForms.ToolStripMenuItem("Exit AegisAV");
        exit.Click += (_, _) => ExitRequested?.Invoke();

        menu.Items.Add(open);
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add(scan);
        menu.Items.Add(update);
        menu.Items.Add(_shieldItem);
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add(exit);
        _icon.ContextMenuStrip = menu;
        _icon.MouseClick += (_, e) => { if (e.Button == WinForms.MouseButtons.Left) OpenRequested?.Invoke(); };
        _icon.BalloonTipClicked += (_, _) => OpenRequested?.Invoke();
    }

    private static Icon LoadIcon()
    {
        try
        {
            var info = System.Windows.Application.GetResourceStream(new Uri("pack://application:,,,/Assets/aegis.ico"));
            if (info != null) return new Icon(info.Stream, WinForms.SystemInformation.SmallIconSize);
        }
        catch (Exception ex)
        {
            DebugLog.Write("UI", "tray icon load failed: " + ex.Message);
        }
        return SystemIcons.Shield;
    }

    public void Update(string tooltip, bool shieldOn)
    {
        // NotifyIcon text is limited to 127 characters
        _icon.Text = tooltip.Length > 120 ? tooltip[..120] : tooltip;
        _shieldItem.Checked = shieldOn;
    }

    public void Notify(string title, string message, bool warning)
    {
        try
        {
            _icon.ShowBalloonTip(8000, title, message, warning ? WinForms.ToolTipIcon.Warning : WinForms.ToolTipIcon.Info);
        }
        catch
        {
            // notifications are best effort
        }
    }

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.Dispose();
    }
}
