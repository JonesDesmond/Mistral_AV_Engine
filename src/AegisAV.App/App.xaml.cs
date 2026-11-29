using System.IO;
using System.Windows;
using AegisAV.Shared;
using ContextMenuStrip = System.Windows.Forms.ContextMenuStrip;
using NotifyIcon = System.Windows.Forms.NotifyIcon;
using ToolStripMenuItem = System.Windows.Forms.ToolStripMenuItem;
using ToolTipIcon = System.Windows.Forms.ToolTipIcon;

namespace AegisAV.App;

public partial class App : System.Windows.Application
{
    private NotifyIcon? _tray;

    protected override void OnStartup(StartupEventArgs e)
    {
        DispatcherUnhandledException += (s, args) =>
        {
            try
            {
                File.AppendAllText(
                    Path.Combine(Path.GetTempPath(), "AegisAV-crash.log"),
                    $"[{DateTime.Now:o}] {args.Exception}\n\n");
            }
            catch { }
            System.Windows.MessageBox.Show(args.Exception.ToString(),
                "AegisAV error", MessageBoxButton.OK, MessageBoxImage.Error);
            args.Handled = true;
        };

        base.OnStartup(e);

        DebugLog.Write("App", $"startup args=[{string.Join(' ', e.Args)}] exe={Environment.ProcessPath}");

        _tray = new NotifyIcon
        {
            Text = "AegisAV Endpoint Protection",
            Visible = true,
            Icon = System.Drawing.SystemIcons.Shield
        };

        var menu = new ContextMenuStrip();
        var openItem = new ToolStripMenuItem("Open Dashboard");
        openItem.Click += (_, _) => ShowMainWindow();
        var toggleItem = new ToolStripMenuItem("Toggle Real-Time Shield");
        toggleItem.Click += (_, _) => ToggleShield();
        var exitItem = new ToolStripMenuItem("Exit");
        exitItem.Click += (_, _) => ExitApp();
        menu.Items.Add(openItem);
        menu.Items.Add(toggleItem);
        menu.Items.Add(exitItem);
        _tray.ContextMenuStrip = menu;
        _tray.DoubleClick += (_, _) => ShowMainWindow();

        var scanPath = ParseScanArg(e.Args);
        if (scanPath != null && MainWindow is MainWindow window)
            _ = window.ViewModel.ScanPathsAsync(new[] { scanPath });
    }

    private static string? ParseScanArg(string[] args)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i].Equals("--scan", StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }
        return null;
    }

    public void ShowMainWindow()
    {
        if (MainWindow == null) return;
        MainWindow.Show();
        MainWindow.WindowState = WindowState.Normal;
        MainWindow.Activate();
    }

    public void NotifyThreat(string title, string message)
    {
        try
        {
            _tray?.ShowBalloonTip(5000, title, message, ToolTipIcon.Warning);
        }
        catch
        {
            // tray notifications are best-effort
        }
    }

    private void ToggleShield()
    {
        if (MainWindow is MainWindow window)
            window.ViewModel.ToggleShieldCommand.Execute(null);
    }

    private void ExitApp()
    {
        if (MainWindow is MainWindow window)
            window.ForceExit();
        Shutdown();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        if (_tray != null)
        {
            _tray.Visible = false;
            _tray.Dispose();
        }
        base.OnExit(e);
    }
}
