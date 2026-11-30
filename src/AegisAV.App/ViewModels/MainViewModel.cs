using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Input;
using AegisAV.App.Services;
using AegisAV.Shared;
using Brush = System.Windows.Media.Brush;
using Color = System.Windows.Media.Color;
using SolidColorBrush = System.Windows.Media.SolidColorBrush;
using WpfApplication = System.Windows.Application;
using AegisAV.Engine.Scanning;
using AegisAV.Shared.Models;
using AegisAV.Updater;

namespace AegisAV.App.ViewModels;

public sealed class RelayCommand : ICommand
{
    private readonly Action<object?> _execute;
    private readonly Predicate<object?>? _canExecute;

    public RelayCommand(Action<object?> execute, Predicate<object?>? canExecute = null)
    {
        _execute = execute;
        _canExecute = canExecute;
    }

    public bool CanExecute(object? parameter) => _canExecute?.Invoke(parameter) ?? true;
    public void Execute(object? parameter) => _execute(parameter);
    public event EventHandler? CanExecuteChanged;
    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

public sealed class MainViewModel : INotifyPropertyChanged
{
    private static readonly Brush GoodBrush = new SolidColorBrush(Color.FromRgb(0x3F, 0xD6, 0x8F));
    private static readonly Brush BadBrush = new SolidColorBrush(Color.FromRgb(0xFF, 0x5C, 0x6C));
    private static readonly Brush AccentBrush = new SolidColorBrush(Color.FromRgb(0x4C, 0xC2, 0xFF));

    private readonly AppController _controller;
    private bool _busy;

    public ObservableCollection<ThreatInfo> History { get; } = new();
    public ObservableCollection<QuarantineRecord> QuarantineItems { get; } = new();

    public ICommand UpdateDatabaseCommand { get; }
    public ICommand QuickScanCommand { get; }
    public ICommand FullScanCommand { get; }
    public ICommand CustomScanCommand { get; }
    public ICommand ToggleShieldCommand { get; }
    public ICommand RefreshQuarantineCommand { get; }
    public ICommand RestoreQuarantineCommand { get; }
    public ICommand DeleteQuarantineCommand { get; }
    public ICommand SaveSettingsCommand { get; }
    public ICommand OpenLogCommand { get; }
    public ICommand OpenDataFolderCommand { get; }
    public ICommand InstallContextMenuCommand { get; }
    public ICommand RemoveContextMenuCommand { get; }
    public ICommand OpenPathInExplorerCommand { get; }
    public ICommand CopyPathCommand { get; }

    public event Action<ThreatInfo>? ThreatDetected;
    public event PropertyChangedEventHandler? PropertyChanged;

    private string _statusText = "At Risk";
    public string StatusText { get => _statusText; private set => SetField(ref _statusText, value); }

    private Brush _statusBrush = BadBrush;
    public Brush StatusBrush { get => _statusBrush; private set => SetField(ref _statusBrush, value); }

    private bool _shieldEnabled;
    public bool ShieldEnabled { get => _shieldEnabled; private set { if (SetField(ref _shieldEnabled, value)) UpdateStatus(); } }

    private string _shieldLabel = "Real-Time Shield: OFF";
    public string ShieldLabel { get => _shieldLabel; private set => SetField(ref _shieldLabel, value); }

    private double _updateProgress;
    public double UpdateProgressValue { get => _updateProgress; private set => SetField(ref _updateProgress, value); }

    private string _updateText = "Idle";
    public string UpdateText { get => _updateText; private set => SetField(ref _updateText, value); }

    private string _lastUpdated = "Never";
    public string LastUpdated { get => _lastUpdated; private set => SetField(ref _lastUpdated, value); }

    private string _signatureCount = "0";
    public string SignatureCountText { get => _signatureCount; private set => SetField(ref _signatureCount, value); }

    private string _dbVersions = "";
    public string DbVersions { get => _dbVersions; private set => SetField(ref _dbVersions, value); }

    private string _mirror = CvdUpdater.DefaultMirror;
    public string Mirror { get => _mirror; set => SetField(ref _mirror, value); }

    private double _scanProgress;
    public double ScanProgressValue { get => _scanProgress; private set => SetField(ref _scanProgress, value); }

    private string _scanText = "No scan running";
    public string ScanText { get => _scanText; private set => SetField(ref _scanText, value); }

    private string _scanStats = "";
    public string ScanStats { get => _scanStats; private set => SetField(ref _scanStats, value); }

    private string _logText = "";
    public string LogText { get => _logText; private set => SetField(ref _logText, value); }

    private int _maxFileSizeMB;
    public int MaxFileSizeMB { get => _maxFileSizeMB; set => SetField(ref _maxFileSizeMB, value); }

    private int _throttleDelayMs;
    public int ThrottleDelayMs { get => _throttleDelayMs; set => SetField(ref _throttleDelayMs, value); }

    private int _maxDegreeOfParallelism;
    public int MaxDegreeOfParallelism { get => _maxDegreeOfParallelism; set => SetField(ref _maxDegreeOfParallelism, value); }

    private int _heuristicRiskThreshold;
    public int HeuristicRiskThreshold { get => _heuristicRiskThreshold; set => SetField(ref _heuristicRiskThreshold, value); }

    private bool _autoQuarantine;
    public bool AutoQuarantine { get => _autoQuarantine; set => SetField(ref _autoQuarantine, value); }

    private bool _enableHeuristics = true;
    public bool EnableHeuristics { get => _enableHeuristics; set => SetField(ref _enableHeuristics, value); }

    private bool _enableYara = true;
    public bool EnableYara { get => _enableYara; set => SetField(ref _enableYara, value); }

    private string _exclusionsText = "";
    public string ExclusionsText { get => _exclusionsText; set => SetField(ref _exclusionsText, value); }

    private string _settingsStatus = "";
    public string SettingsStatus { get => _settingsStatus; private set => SetField(ref _settingsStatus, value); }

    private string _contextMenuStatus = "";
    public string ContextMenuStatus { get => _contextMenuStatus; private set => SetField(ref _contextMenuStatus, value); }

    private QuarantineRecord? _selectedQuarantine;
    public QuarantineRecord? SelectedQuarantine
    {
        get => _selectedQuarantine;
        set
        {
            SetField(ref _selectedQuarantine, value);
            (RestoreQuarantineCommand as RelayCommand)?.RaiseCanExecuteChanged();
            (DeleteQuarantineCommand as RelayCommand)?.RaiseCanExecuteChanged();
        }
    }

    public MainViewModel() : this(new AppController()) { }

    public MainViewModel(AppController controller)
    {
        _controller = controller;
        _controller.ThreatDetected += OnThreat;

        UpdateDatabaseCommand = new RelayCommand(async _ => await UpdateDatabaseAsync(), _ => !_busy);
        QuickScanCommand = new RelayCommand(async _ => await RunScanAsync(ScanMode.Quick), _ => !_busy);
        FullScanCommand = new RelayCommand(async _ => await RunScanAsync(ScanMode.Full), _ => !_busy);
        CustomScanCommand = new RelayCommand(async _ => await RunCustomScanAsync(), _ => !_busy);
        ToggleShieldCommand = new RelayCommand(async _ => await ToggleShieldAsync());
        RefreshQuarantineCommand = new RelayCommand(_ => RefreshQuarantine());
        RestoreQuarantineCommand = new RelayCommand(async _ => await RestoreSelectedAsync(), _ => !_busy && SelectedQuarantine != null);
        DeleteQuarantineCommand = new RelayCommand(async _ => await DeleteSelectedAsync(), _ => !_busy && SelectedQuarantine != null);
        SaveSettingsCommand = new RelayCommand(_ => SaveSettings());
        OpenLogCommand = new RelayCommand(_ => OpenExplorerSelect(DebugLog.LogPath));
        OpenDataFolderCommand = new RelayCommand(_ => OpenExplorerSelect(_controller.DataDir));
        InstallContextMenuCommand = new RelayCommand(_ => ContextMenuStatus = ShellIntegration.Install(ResolveExePath()) + " If it does not appear immediately, restart Explorer (Task Manager -> Windows Explorer -> Restart).");
        RemoveContextMenuCommand = new RelayCommand(_ => ContextMenuStatus = ShellIntegration.Uninstall());
        OpenPathInExplorerCommand = new RelayCommand(p => OpenThreatPathInExplorer(p));
        CopyPathCommand = new RelayCommand(p =>
        {
            var path = ExtractPath(p);
            if (path != null)
            {
                try { WpfApplication.Current?.Clipboard.SetText(path); Log("Copied: " + path); }
                catch (Exception ex) { DebugLog.Write("UI", "clipboard failed: " + ex.Message); }
            }
        });

        var s = _controller.Settings;
        Mirror = string.IsNullOrWhiteSpace(s.Mirror) ? CvdUpdater.DefaultMirror : s.Mirror;
        MaxFileSizeMB = (int)Math.Max(1, s.MaxFileSizeMB);
        ThrottleDelayMs = s.ThrottleDelayMs;
        MaxDegreeOfParallelism = s.MaxDegreeOfParallelism;
        HeuristicRiskThreshold = s.HeuristicRiskThreshold;
        AutoQuarantine = s.AutoQuarantine;
        EnableHeuristics = s.EnableHeuristics;
        EnableYara = s.EnableYara;
        ExclusionsText = string.Join(Environment.NewLine, s.Exclusions);
        if (ShellIntegration.IsInstalled(ResolveExePath()))
            ContextMenuStatus = "Explorer context menu is installed for this exe.";
        DebugLog.Write("UI", $"view model initialized, exe={ResolveExePath()}");

        foreach (var t in _controller.Log.Recent(200))
            History.Add(t);
        RefreshDatabaseInfo();
        UpdateStatus();
        _ = InitializeAsync();
    }

    private async Task InitializeAsync()
    {
        var connected = await _controller.TryConnectToServiceAsync();
        Log(connected ? "Connected to AegisAV background service." : "Background service not running; real-time protection is off until you enable it.");
    }

    private void OnThreat(ThreatInfo t)
    {
        DebugLog.Write("Threat", $"{t.ThreatName} | {t.FilePath} | {t.DetectionKind} | quarantined={t.Quarantined} | {t.Details}");
        WpfApplication.Current?.Dispatcher.Invoke(() =>
        {
            History.Insert(0, t);
            Log($"THREAT: {t.ThreatName} -> {t.FilePath} ({t.DetectionKind}){(t.Quarantined ? " [quarantined]" : "")}");
        });
        ThreatDetected?.Invoke(t);
    }

    private async Task UpdateDatabaseAsync()
    {
        if (_busy) return;
        _busy = true;
        RaiseBusy();
        try
        {
            UpdateText = "Updating signatures...";
            UpdateProgressValue = 0;
            var progress = new Progress<UpdateProgress>(p =>
            {
                UpdateProgressValue = p.Percent;
                var size = p.TotalBytes is > 0 ? $"{p.Percent:F1}%" : FormatBytes(p.BytesReceived);
                UpdateText = $"{p.Phase}: {p.FileName} ({size})";
            });
            var result = await _controller.UpdateDatabaseAsync(
                string.IsNullOrWhiteSpace(Mirror) ? null : Mirror, progress, CancellationToken.None);
            UpdateText = result.Success ? "Update complete." : "Update failed: " + result.Message;
            Log(result.Message);
            RefreshDatabaseInfo();
        }
        catch (Exception ex)
        {
            UpdateText = "Update failed: " + ex.Message;
            Log(ex.Message);
        }
        finally
        {
            _busy = false;
            RaiseBusy();
        }
    }

    public Task ScanPathsAsync(IList<string> paths) => RunScanAsync(ScanMode.Custom, paths);

    private async Task RunScanAsync(ScanMode mode, IList<string>? customPaths = null)
    {
        if (_busy) return;
        _busy = true;
        RaiseBusy();
        try
        {
            ScanText = $"Running {mode} scan...";
            ScanProgressValue = 0;
            var request = new ScanRequest { Mode = mode, Options = _controller.BuildScannerOptions() };
            DebugLog.Write("Scan", $"start mode={mode} paths=[{string.Join(";", customPaths ?? new List<string>())}]");
            if (customPaths != null)
                foreach (var p in customPaths) request.CustomPaths.Add(p);

            var progress = new Progress<ScanProgress>(p =>
            {
                ScanProgressValue = p.Percent;
                ScanText = p.CurrentFile;
                ScanStats = $"Files: {p.FilesScanned}   Threats: {p.ThreatsFound}   Skipped: {p.FilesSkipped}   Data: {FormatBytes(p.BytesScanned)}";
            });

            var summary = await _controller.RunScanAsync(request, progress, CancellationToken.None);
            DebugLog.Write("Scan", $"done mode={summary.Mode} files={summary.FilesScanned} threats={summary.Threats.Count} skipped={summary.FilesSkipped}");
            foreach (var t in summary.Threats) DebugLog.Write("Scan", $"THREAT {t.ThreatName} {t.FilePath} ({t.DetectionKind})");
            ScanText = $"Scan finished: {summary.FilesScanned} files scanned, {summary.Threats.Count} threat(s), {summary.FilesSkipped} skipped.";
            ScanStats = $"Data scanned: {FormatBytes(summary.BytesScanned)}";
            Log($"Scan ({summary.Mode}) done: {summary.FilesScanned} files, {summary.Threats.Count} threats.");
        }
        catch (Exception ex)
        {
            ScanText = "Scan error: " + ex.Message;
        }
        finally
        {
            _busy = false;
            RaiseBusy();
        }
    }

    private async Task RunCustomScanAsync()
    {
        var fileDialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select file(s) to scan (Cancel to pick a folder instead)",
            Multiselect = true,
            Filter = "All files (*.*)|*.*"
        };
        if (fileDialog.ShowDialog() == true && fileDialog.FileNames.Length > 0)
        {
            await RunScanAsync(ScanMode.Custom, fileDialog.FileNames);
            return;
        }

        using var folderDialog = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = "Select a folder to scan"
        };
        if (folderDialog.ShowDialog() == System.Windows.Forms.DialogResult.OK &&
            !string.IsNullOrEmpty(folderDialog.SelectedPath))
        {
            await RunScanAsync(ScanMode.Custom, new List<string> { folderDialog.SelectedPath });
        }
    }

    private async Task ToggleShieldAsync()
    {
        var target = !ShieldEnabled;
        await _controller.SetShieldAsync(target);
        ShieldEnabled = target;
        ShieldLabel = ShieldEnabled ? "Real-Time Shield: ON" : "Real-Time Shield: OFF";
        Log(ShieldEnabled ? "Real-time shield enabled." : "Real-time shield DISABLED - system at risk.");
    }

    private void SaveSettings()
    {
        var s = _controller.Settings;
        s.Mirror = Mirror;
        s.MaxFileSizeMB = Math.Max(1, MaxFileSizeMB);
        s.ThrottleDelayMs = Math.Max(0, ThrottleDelayMs);
        s.MaxDegreeOfParallelism = Math.Max(1, MaxDegreeOfParallelism);
        s.HeuristicRiskThreshold = Math.Clamp(HeuristicRiskThreshold, 1, 20);
        s.AutoQuarantine = AutoQuarantine;
        s.EnableHeuristics = EnableHeuristics;
        s.EnableYara = EnableYara;
        s.Exclusions = ExclusionsText
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();
        _controller.SaveSettings();
        SettingsStatus = $"Saved at {DateTime.Now:HH:mm:ss}";
        DebugLog.Write("Settings", $"saved mirror={s.Mirror} maxMB={s.MaxFileSizeMB} throttle={s.ThrottleDelayMs} threads={s.MaxDegreeOfParallelism} heur={s.HeuristicRiskThreshold} quarantine={s.AutoQuarantine} yara={s.EnableYara} heurOn={s.EnableHeuristics} exclusions={s.Exclusions.Count}");
    }

    private static string? ExtractPath(object? item) => item switch
    {
        ThreatInfo t => t.FilePath,
        QuarantineRecord q => q.OriginalPath,
        _ => null
    };

    private void OpenThreatPathInExplorer(object? item)
    {
        var path = ExtractPath(item);
        if (path == null) return;
        if (File.Exists(path) || Directory.Exists(path))
        {
            OpenExplorerSelect(path);
        }
        else
        {
            var dir = Path.GetDirectoryName(path);
            if (dir != null && Directory.Exists(dir))
                OpenExplorerSelect(dir);
            else
                Log("Path no longer exists: " + path);
        }
        DebugLog.Write("UI", "open in explorer: " + path);
    }

    private static string ResolveExePath()
    {
        // When launched via "dotnet run", Environment.ProcessPath is dotnet.exe;
        // prefer the real apphost next to the app dll.
        var apphost = Path.Combine(AppContext.BaseDirectory, "AegisAV.exe");
        return File.Exists(apphost) ? apphost : (Environment.ProcessPath ?? "AegisAV.exe");
    }

    private static void OpenExplorerSelect(string path)
    {
        try
        {
            if (path.EndsWith(".log", StringComparison.OrdinalIgnoreCase) && !File.Exists(path))
                File.WriteAllText(path, "");
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            DebugLog.Write("UI", "open in explorer failed: " + ex.Message);
        }
    }

    private void RefreshQuarantine()
    {
        QuarantineItems.Clear();
        foreach (var item in _controller.Quarantine.List())
            QuarantineItems.Add(item);
    }

    private async Task RestoreSelectedAsync()
    {
        if (SelectedQuarantine == null || _busy) return;
        _busy = true;
        RaiseBusy();
        try
        {
            using var folderDialog = new System.Windows.Forms.FolderBrowserDialog
            {
                Description = "Restore to folder"
            };
            if (folderDialog.ShowDialog() == System.Windows.Forms.DialogResult.OK &&
                !string.IsNullOrEmpty(folderDialog.SelectedPath))
            {
                var dest = await _controller.Quarantine.RestoreAsync(SelectedQuarantine.Id, folderDialog.SelectedPath);
                Log($"Restored {SelectedQuarantine.ThreatName} to {dest}");
                RefreshQuarantine();
            }
        }
        catch (Exception ex)
        {
            Log("Restore failed: " + ex.Message);
        }
        finally
        {
            _busy = false;
            RaiseBusy();
        }
    }

    private async Task DeleteSelectedAsync()
    {
        if (SelectedQuarantine == null || _busy) return;
        _busy = true;
        RaiseBusy();
        try
        {
            await _controller.Quarantine.DeletePermanentlyAsync(SelectedQuarantine.Id);
            Log($"Permanently deleted {SelectedQuarantine.ThreatName} ({SelectedQuarantine.OriginalPath})");
            RefreshQuarantine();
        }
        catch (Exception ex)
        {
            Log("Delete failed: " + ex.Message);
        }
        finally
        {
            _busy = false;
            RaiseBusy();
        }
    }

    private void RefreshDatabaseInfo()
    {
        var status = _controller.GetDatabaseStatus();
        SignatureCountText = status.SignatureCount.ToString("N0");
        LastUpdated = status.LastUpdatedUtc?.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") ?? "Never";
        DbVersions = $"main {status.MainVersion}  daily {status.DailyVersion}".Trim();
    }

    private void UpdateStatus()
    {
        if (ShieldEnabled)
        {
            StatusText = "Protected";
            StatusBrush = GoodBrush;
        }
        else
        {
            StatusText = "At Risk";
            StatusBrush = BadBrush;
        }
    }

    private void RaiseBusy()
    {
        (UpdateDatabaseCommand as RelayCommand)?.RaiseCanExecuteChanged();
        (QuickScanCommand as RelayCommand)?.RaiseCanExecuteChanged();
        (FullScanCommand as RelayCommand)?.RaiseCanExecuteChanged();
        (CustomScanCommand as RelayCommand)?.RaiseCanExecuteChanged();
        (RestoreQuarantineCommand as RelayCommand)?.RaiseCanExecuteChanged();
        (DeleteQuarantineCommand as RelayCommand)?.RaiseCanExecuteChanged();
    }

    private void Log(string message)
    {
        LogText = $"[{DateTime.Now:HH:mm:ss}] {message}";
    }

    private static string FormatBytes(long bytes) => bytes switch
    {
        >= 1L << 30 => $"{bytes / (1.0 * (1 << 30)):F1} GB",
        >= 1L << 20 => $"{bytes / (1.0 * (1 << 20)):F1} MB",
        >= 1L << 10 => $"{bytes / (1.0 * (1 << 10)):F1} KB",
        _ => $"{bytes} B"
    };

    private bool SetField<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        return true;
    }
}
