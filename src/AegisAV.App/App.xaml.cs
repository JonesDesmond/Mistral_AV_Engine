using System.IO;
using System.Windows;
using System.Windows.Threading;
using AegisAV.App.Services;
using AegisAV.App.ViewModels;
using AegisAV.Shared;
using AegisAV.Shared.Models;

namespace AegisAV.App;

public partial class App : Application
{
    private SingleInstance? _single;
    private AppHost? _host;
    private TrayIcon? _tray;
    private MainWindow? _window;
    private MainViewModel? _vm;
    private bool _crashDialogOpen;

    protected override void OnStartup(StartupEventArgs e)
    {
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
            DebugLog.Write("Crash", "unhandled: " + args.ExceptionObject);
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            DebugLog.Write("Crash", "unobserved task: " + args.Exception);
            args.SetObserved();
        };

        base.OnStartup(e);
        DebugLog.Write("App", $"startup args=[{string.Join(' ', e.Args)}] exe={Environment.ProcessPath}");

        // called by the uninstaller for each user: remove per-user integration and quit
        if (e.Args.Any(a => a.Equals("--cleanup", StringComparison.OrdinalIgnoreCase)))
        {
            StartupRegistration.Apply(false, Shell.ExePath);
            ShellIntegration.Uninstall();
            Shutdown();
            return;
        }

        // one window per user: forward "Scan with AegisAV" requests to the running copy
        _single = new SingleInstance();
        if (!_single.IsFirst)
        {
            if (SingleInstance.Forward(e.Args))
            {
                Shutdown();
                return;
            }
            DebugLog.Write("App", "another instance holds the lock but did not answer; continuing");
        }
        _single.ArgumentsReceived += args => Dispatcher.BeginInvoke(() => HandleArguments(args, fromOtherInstance: true));
        _single.Listen();

        try
        {
            _host = new AppHost();
        }
        catch (Exception ex)
        {
            DebugLog.Error("App", "startup failed", ex);
            MessageBox.Show("AegisAV could not start: " + FriendlyErrors.Describe(ex) +
                            "\n\nDetails were saved to " + DebugLog.LogPath, "AegisAV", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
            return;
        }

        _vm = new MainViewModel(_host);
        _window = new MainWindow(_vm);
        MainWindow = _window;
        ThemeService.Apply(_host.Settings.Theme);

        _tray = new TrayIcon();
        _tray.OpenRequested += () => Dispatcher.BeginInvoke(ShowWindow);
        _tray.QuickScanRequested += () => Dispatcher.BeginInvoke(async () =>
        {
            ShowWindow();
            await _vm.Scan.StartAsync(ScanMode.Quick);
        });
        _tray.UpdateRequested += () => Dispatcher.BeginInvoke(async () => await _vm.Home.UpdateNowAsync());
        _tray.ShieldToggled += on => Dispatcher.BeginInvoke(async () => await _host.SetShieldAsync(on));
        _tray.ExitRequested += () => Dispatcher.BeginInvoke(ExitApp);
        _vm.NotificationRequested += (title, msg, warn) => Dispatcher.BeginInvoke(() =>
        {
            // don't pop notifications over the window the user is looking at
            if (_window is { IsVisible: true, IsActive: true } && !warn) return;
            _tray?.Notify(title, msg, warn);
        });
        _vm.StatusRefreshed += () => _tray?.Update(_vm.TrayText, _host.ShieldEnabled);
        _tray.Update(_vm.TrayText, _host.ShieldEnabled);
        _window.HiddenToTray += OnHiddenToTray;

        StartupRegistration.Apply(_host.Settings.StartWithWindows, Shell.ExePath);

        bool minimized = e.Args.Any(a => a.Equals("--minimized", StringComparison.OrdinalIgnoreCase));
        if (!minimized) ShowWindow();

        _host.Start();
        HandleArguments(e.Args, fromOtherInstance: false);
        _ = CheckForAppUpdateAsync();
    }

    private void HandleArguments(string[] args, bool fromOtherInstance)
    {
        if (_vm == null) return;
        var paths = new List<string>();
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i].Equals("--scan", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                var p = args[++i].Trim().Trim('"');
                if (File.Exists(p) || Directory.Exists(p)) paths.Add(p);
            }
        }

        if (paths.Count > 0)
        {
            ShowWindow();
            _ = _vm.Scan.StartAsync(ScanMode.Custom, paths);
        }
        else if (fromOtherInstance && !args.Any(a => a.Equals("--minimized", StringComparison.OrdinalIgnoreCase)))
        {
            ShowWindow();
        }
    }

    private void ShowWindow()
    {
        if (_window == null) return;
        if (!_window.IsVisible) _window.Show();
        if (_window.WindowState == WindowState.Minimized) _window.WindowState = WindowState.Normal;
        _window.Activate();
        _window.Topmost = true;  // bring to front even when another app has focus
        _window.Topmost = false;
        _window.Focus();
    }

    private void OnHiddenToTray()
    {
        if (_host == null || _host.Settings.HasShownTrayHint) return;
        _host.Settings.HasShownTrayHint = true;
        _ = _host.SaveSettingsAsync();
        _tray?.Notify("AegisAV is still running",
            "Protection continues in the background. Click the shield icon near the clock to open AegisAV, or right-click it to exit.", false);
    }

    private async Task CheckForAppUpdateAsync()
    {
        if (_host == null || _vm == null) return;
        await Task.Delay(TimeSpan.FromSeconds(30));
        var release = await AppUpdateChecker.CheckAsync(_host.Settings, force: false, CancellationToken.None);
        if (release != null)
        {
            _vm.Home.AppRelease = release;
            _tray?.Notify("AegisAV update available", $"Version {release.Version} is ready to download.", false);
        }
    }

    private bool _exiting;

    /// <summary>
    /// Exit without freezing: the window and tray icon disappear at once, then the engine,
    /// real-time guard and scheduler are stopped in the background with a time limit.
    /// </summary>
    private async void ExitApp()
    {
        if (_exiting) return;
        _exiting = true;
        DebugLog.Write("App", "exit requested");
        _window?.Hide();
        _tray?.Dispose();
        _tray = null;

        var host = _host;
        _host = null;
        if (host != null)
        {
            try
            {
                await Task.Run(host.Dispose).WaitAsync(TimeSpan.FromSeconds(8));
            }
            catch (TimeoutException)
            {
                DebugLog.Write("App", "cleanup took too long; exiting anyway (clamd is ended by its job object)");
            }
            catch (Exception ex)
            {
                DebugLog.Error("App", "cleanup", ex);
            }
        }
        _window?.CloseForReal();
        Shutdown();
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs args)
    {
        DebugLog.Error("Crash", "UI exception", args.Exception);
        args.Handled = true;
        if (_crashDialogOpen) return;
        _crashDialogOpen = true;
        try
        {
            MessageBox.Show(
                "Something went wrong, but AegisAV is still running and protecting you.\n\n" +
                FriendlyErrors.Describe(args.Exception) +
                "\n\nIf this keeps happening, please send the debug log (Settings → Open debug log).",
                "AegisAV", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            _crashDialogOpen = false;
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        DebugLog.Write("App", "exit");
        _tray?.Dispose();
        _host?.Dispose();
        _single?.Dispose();
        base.OnExit(e);
    }
}
