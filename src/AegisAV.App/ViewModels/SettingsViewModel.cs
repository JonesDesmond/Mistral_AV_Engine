using System.Collections.ObjectModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Windows.Threading;
using AegisAV.App.Services;
using AegisAV.Shared;
using AegisAV.Shared.Models;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AegisAV.App.ViewModels;

/// <summary>
/// Settings are saved automatically a moment after each change (no "Save" button to forget).
/// Everyday options come first; technical ones live under "Advanced".
/// </summary>
public sealed class SettingsViewModel : ObservableObject, IPageViewModel
{
    private readonly MainViewModel _main;
    private readonly DispatcherTimer _saveTimer;
    private string _savedText = string.Empty;
    private string _newExclusion = string.Empty;
    private string _engineText = string.Empty;
    private string _serviceText = string.Empty;
    private string _contextMenuText = string.Empty;
    private string _appUpdateText = string.Empty;
    private string _mirrorError = string.Empty;

    public SettingsViewModel(MainViewModel main)
    {
        _main = main;
        _saveTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(700) };
        _saveTimer.Tick += async (_, _) =>
        {
            _saveTimer.Stop();
            await SaveNowAsync();
        };

        foreach (var e in S.Exclusions) Exclusions.Add(e);

        AddFolderExclusionCommand = new RelayCommand(AddFolderExclusion);
        AddExclusionCommand = new RelayCommand(AddTypedExclusion, () => !string.IsNullOrWhiteSpace(NewExclusion));
        RemoveExclusionCommand = new RelayCommand<string>(RemoveExclusion);
        RemoveAllowedCommand = new AsyncRelayCommand<AllowListEntry>(RemoveAllowedAsync);
        InstallContextMenuCommand = new RelayCommand(() =>
        {
            ContextMenuText = ShellIntegration.Install(Shell.ExePath);
            OnPropertyChanged(nameof(ContextMenuInstalled));
        });
        RemoveContextMenuCommand = new RelayCommand(() =>
        {
            ContextMenuText = ShellIntegration.Uninstall();
            OnPropertyChanged(nameof(ContextMenuInstalled));
        });
        OpenLogCommand = new RelayCommand(() => Shell.OpenLocation(DebugLog.LogPath));
        OpenDataFolderCommand = new RelayCommand(() => Shell.OpenLocation(DataPaths.DataDir));
        OpenRulesFolderCommand = new RelayCommand(() => Shell.OpenLocation(DataPaths.RulesDir));
        CheckAppUpdateCommand = new AsyncRelayCommand(CheckAppUpdateAsync);
        OpenProjectCommand = new RelayCommand(() => Shell.OpenUrl("https://github.com/JonesDesmond/Mistral_AV_Engine"));
        OpenClamAvCommand = new RelayCommand(() => Shell.OpenUrl("https://www.clamav.net/"));
        ResetAdvancedCommand = new AsyncRelayCommand(ResetAdvancedAsync);

        ReloadAllowed();
        main.Host.Allow.Changed += () => Friendly.OnUi(ReloadAllowed);
    }

    private AppSettings S => _main.Host.Settings;

    public void OnNavigatedTo()
    {
        ReloadAllowed();
        OnPropertyChanged(nameof(ContextMenuInstalled));
    }

    // ------------------------------------------------------------------ everyday

    public IReadOnlyList<string> ThemeOptions { get; } = new[] { "Match Windows", "Light", "Dark" };

    public int ThemeIndex
    {
        get => (int)S.Theme;
        set
        {
            if ((int)S.Theme == value || value < 0) return;
            S.Theme = (ThemePreference)value;
            ThemeService.Apply(S.Theme);
            Changed();
        }
    }

    public bool RealTimeProtection
    {
        get => S.RealTimeProtection;
        set
        {
            if (S.RealTimeProtection == value) return;
            _ = _main.Host.SetShieldAsync(value);
            OnPropertyChanged();
        }
    }

    public IReadOnlyList<string> ThreatActionOptions { get; } = new[]
    {
        "Ask me what to do (recommended)",
        "Quarantine automatically"
    };

    public int ThreatActionIndex
    {
        get => S.AutoQuarantine ? 1 : 0;
        set => Set(S.AutoQuarantine, value == 1, v => S.AutoQuarantine = v);
    }

    public bool AutoUpdate { get => S.AutoUpdate; set => Set(S.AutoUpdate, value, v => S.AutoUpdate = v); }

    public bool ScheduledScanEnabled { get => S.ScheduledScanEnabled; set => Set(S.ScheduledScanEnabled, value, v => S.ScheduledScanEnabled = v); }

    public IReadOnlyList<string> DayOptions { get; } =
        Enumerable.Range(0, 7).Select(i => CultureInfo.CurrentCulture.DateTimeFormat.GetDayName((DayOfWeek)i)).ToList();

    public int ScheduledScanDayIndex
    {
        get => (int)S.ScheduledScanDay;
        set => Set((int)S.ScheduledScanDay, value, v => S.ScheduledScanDay = (DayOfWeek)Math.Clamp(v, 0, 6));
    }

    public IReadOnlyList<string> HourOptions { get; } =
        Enumerable.Range(0, 24).Select(h => DateTime.Today.AddHours(h).ToString("t", CultureInfo.CurrentCulture)).ToList();

    public int ScheduledScanHour
    {
        get => S.ScheduledScanHour;
        set => Set(S.ScheduledScanHour, value, v => S.ScheduledScanHour = Math.Clamp(v, 0, 23));
    }

    public bool StartWithWindows
    {
        get => S.StartWithWindows;
        set => Set(S.StartWithWindows, value, v =>
        {
            S.StartWithWindows = v;
            StartupRegistration.Apply(v, Shell.ExePath);
        });
    }

    public bool DetectPua { get => S.DetectPua; set => Set(S.DetectPua, value, v => S.DetectPua = v); }

    public bool CheckForAppUpdates { get => S.CheckForAppUpdates; set => Set(S.CheckForAppUpdates, value, v => S.CheckForAppUpdates = v); }

    // ------------------------------------------------------------------ exclusions & allowed files

    public ObservableCollection<string> Exclusions { get; } = new();
    public ObservableCollection<AllowListEntry> Allowed { get; } = new();
    public bool HasAllowed => Allowed.Count > 0;
    public bool HasExclusions => Exclusions.Count > 0;

    public string NewExclusion
    {
        get => _newExclusion;
        set
        {
            if (SetProperty(ref _newExclusion, value)) AddExclusionCommand.NotifyCanExecuteChanged();
        }
    }

    public IRelayCommand AddFolderExclusionCommand { get; }
    public IRelayCommand AddExclusionCommand { get; }
    public IRelayCommand<string> RemoveExclusionCommand { get; }
    public IAsyncRelayCommand<AllowListEntry> RemoveAllowedCommand { get; }

    private void AddFolderExclusion()
    {
        var dlg = new Microsoft.Win32.OpenFolderDialog { Title = "Choose a folder AegisAV should skip", Multiselect = true };
        if (dlg.ShowDialog() != true) return;
        foreach (var f in dlg.FolderNames) AddExclusion(f);
    }

    private void AddTypedExclusion()
    {
        AddExclusion(NewExclusion);
        NewExclusion = string.Empty;
    }

    private void AddExclusion(string value)
    {
        value = value.Trim().Trim('"');
        if (value.Length == 0 || Exclusions.Contains(value, StringComparer.OrdinalIgnoreCase)) return;
        Exclusions.Add(value);
        S.Exclusions = Exclusions.ToList();
        OnPropertyChanged(nameof(HasExclusions));
        Changed();
    }

    private void RemoveExclusion(string? value)
    {
        if (value == null) return;
        Exclusions.Remove(value);
        S.Exclusions = Exclusions.ToList();
        OnPropertyChanged(nameof(HasExclusions));
        Changed();
    }

    private void ReloadAllowed() => _ = ReloadAllowedAsync();

    private async Task ReloadAllowedAsync()
    {
        try
        {
            var allow = _main.Host.Allow;
            var list = await Task.Run(allow.List);
            Allowed.Clear();
            foreach (var a in list) Allowed.Add(a);
        }
        catch (Exception ex)
        {
            DebugLog.Error("UI", "allow list", ex);
        }
        OnPropertyChanged(nameof(HasAllowed));
    }

    private async Task RemoveAllowedAsync(AllowListEntry? entry)
    {
        if (entry == null) return;
        bool ok = await Dialogs.ConfirmAsync("Stop allowing this file?",
            $"AegisAV will warn you about \"{entry.DisplayName}\" again if it is detected.", "Remove");
        if (!ok) return;
        _main.Host.Allow.Remove(entry.Id);
    }

    // ------------------------------------------------------------------ advanced

    public bool EnableHeuristics { get => S.EnableHeuristics; set => Set(S.EnableHeuristics, value, v => S.EnableHeuristics = v); }
    public bool EnableYara { get => S.EnableYara; set => Set(S.EnableYara, value, v => S.EnableYara = v); }

    public double? HeuristicRiskThreshold
    {
        get => S.HeuristicRiskThreshold;
        set => Set(S.HeuristicRiskThreshold, (int)Math.Clamp(value ?? 10, 1, 30), v => S.HeuristicRiskThreshold = v);
    }

    public double? MaxFileSizeMB
    {
        get => S.MaxFileSizeMB;
        set => Set(S.MaxFileSizeMB, (long)Math.Clamp(value ?? 100, 1, 2000), v => S.MaxFileSizeMB = v);
    }

    public double? MaxDegreeOfParallelism
    {
        get => S.MaxDegreeOfParallelism;
        set => Set(S.MaxDegreeOfParallelism, (int)Math.Clamp(value ?? 2, 1, 16), v => S.MaxDegreeOfParallelism = v);
    }

    public double? ThrottleDelayMs
    {
        get => S.ThrottleDelayMs;
        set => Set(S.ThrottleDelayMs, (int)Math.Clamp(value ?? 0, 0, 1000), v => S.ThrottleDelayMs = v);
    }

    public string Mirror
    {
        get => S.Mirror;
        set
        {
            var v = (value ?? string.Empty).Trim();
            if (v.Length > 0 && !(Uri.TryCreate(v, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)))
            {
                MirrorError = "Enter a full address like https://mirror.example.com, or leave empty for the official ClamAV servers.";
                return;
            }
            MirrorError = v.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
                ? "Warning: plain http is not encrypted. ClamAV still verifies the signatures, but https is recommended."
                : string.Empty;
            Set(S.Mirror, v, x => S.Mirror = x);
        }
    }

    public string MirrorError
    {
        get => _mirrorError;
        private set
        {
            if (SetProperty(ref _mirrorError, value)) OnPropertyChanged(nameof(HasMirrorError));
        }
    }

    public bool HasMirrorError => MirrorError.Length > 0;

    public IAsyncRelayCommand ResetAdvancedCommand { get; }

    private async Task ResetAdvancedAsync()
    {
        if (!await Dialogs.ConfirmAsync("Reset advanced settings?", "Heuristics, YARA, size limits, speed and the mirror go back to their defaults.", "Reset"))
            return;
        var d = new AppSettings();
        S.EnableHeuristics = d.EnableHeuristics;
        S.EnableYara = d.EnableYara;
        S.HeuristicRiskThreshold = d.HeuristicRiskThreshold;
        S.MaxFileSizeMB = d.MaxFileSizeMB;
        S.MaxDegreeOfParallelism = d.MaxDegreeOfParallelism;
        S.ThrottleDelayMs = d.ThrottleDelayMs;
        S.Mirror = d.Mirror;
        MirrorError = string.Empty;
        OnPropertyChanged(string.Empty);
        Changed();
    }

    // ------------------------------------------------------------------ integrations & about

    public IRelayCommand InstallContextMenuCommand { get; }
    public IRelayCommand RemoveContextMenuCommand { get; }
    public IRelayCommand OpenLogCommand { get; }
    public IRelayCommand OpenDataFolderCommand { get; }
    public IRelayCommand OpenRulesFolderCommand { get; }
    public IAsyncRelayCommand CheckAppUpdateCommand { get; }
    public IRelayCommand OpenProjectCommand { get; }
    public IRelayCommand OpenClamAvCommand { get; }

    public bool ContextMenuInstalled => ShellIntegration.IsInstalled(Shell.ExePath);

    public string ContextMenuText { get => _contextMenuText; private set => SetProperty(ref _contextMenuText, value); }
    public string EngineText { get => _engineText; private set => SetProperty(ref _engineText, value); }
    public string ServiceText { get => _serviceText; private set => SetProperty(ref _serviceText, value); }
    public string AppUpdateText { get => _appUpdateText; private set => SetProperty(ref _appUpdateText, value); }
    public string VersionText => $"AegisAV {AppHost.Version}";
    public string DataFolderText => DataPaths.DataDir;

    /// <summary>Called with data gathered off the UI thread by <see cref="MainViewModel.RefreshStatus"/>.</summary>
    public void RefreshEngineInfo(string? installDirectory)
    {
        var host = _main.Host;
        EngineText = installDirectory == null
            ? "ClamAV engine not found."
            : $"{host.Engine.EngineVersion ?? "ClamAV"} · {host.EngineState} · {installDirectory}";
        ServiceText = host.ServiceConnected
            ? "The AegisAV service is running: protection continues even when this window is closed."
            : "The AegisAV service is not installed or not running: protection only runs while AegisAV is open. Reinstalling AegisAV installs the service.";
    }

    private async Task CheckAppUpdateAsync()
    {
        AppUpdateText = "Checking...";
        var release = await AppUpdateChecker.CheckAsync(S, force: true, CancellationToken.None);
        if (release != null)
        {
            _main.Home.AppRelease = release;
            AppUpdateText = $"Version {release.Version} is available.";
            Shell.OpenUrl(release.Url);
        }
        else
        {
            AppUpdateText = "You have the latest version (or the update server could not be reached).";
        }
    }

    // ------------------------------------------------------------------ saving

    public string SavedText { get => _savedText; private set => SetProperty(ref _savedText, value); }

    private void Set<T>(T current, T value, Action<T> apply, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(current, value)) return;
        apply(value);
        OnPropertyChanged(name);
        Changed();
    }

    private void Changed()
    {
        SavedText = "Saving...";
        _saveTimer.Stop();
        _saveTimer.Start();
    }

    private async Task SaveNowAsync()
    {
        try
        {
            await _main.Host.SaveSettingsAsync();
            SavedText = "All changes saved";
        }
        catch (Exception ex)
        {
            DebugLog.Error("Settings", "save", ex);
            SavedText = "Couldn't save: " + FriendlyErrors.Describe(ex);
        }
        _main.RefreshStatus();
    }
}
