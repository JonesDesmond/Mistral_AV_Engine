using AegisAV.App.Services;
using AegisAV.Shared;
using AegisAV.Shared.Models;
using AegisAV.Shared.State;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AegisAV.App.ViewModels;

public sealed class HomeViewModel : ObservableObject, IPageViewModel
{
    private readonly MainViewModel _main;
    private string _lastScanText = string.Empty;
    private string _definitionsText = string.Empty;
    private string _definitionsDetail = string.Empty;
    private string _realTimeDetail = string.Empty;
    private bool _realTimeEnabled;
    private bool _isUpdating;
    private string _updateText = string.Empty;
    private double _updatePercent;
    private bool _updateIndeterminate = true;
    private AppRelease? _appRelease;

    public HomeViewModel(MainViewModel main)
    {
        _main = main;
        QuickScanCommand = new AsyncRelayCommand(() => _main.Scan.StartAsync(ScanMode.Quick));
        FullScanCommand = new AsyncRelayCommand(() => _main.Scan.StartAsync(ScanMode.Full));
        CustomScanCommand = new RelayCommand(() => _main.Navigate(_main.Scan));
        UpdateCommand = new AsyncRelayCommand(UpdateNowAsync, () => !IsUpdating);
        DownloadAppUpdateCommand = new RelayCommand(() => { if (_appRelease != null) Shell.OpenUrl(_appRelease.Url); });
        DismissAppUpdateCommand = new RelayCommand(() => AppRelease = null);

        main.Host.UpdateProgressChanged += p => Friendly.OnUi(() => ShowUpdateProgress(p));
    }

    public MainViewModel Main => _main;

    public IAsyncRelayCommand QuickScanCommand { get; }
    public IAsyncRelayCommand FullScanCommand { get; }
    public IRelayCommand CustomScanCommand { get; }
    public IAsyncRelayCommand UpdateCommand { get; }
    public IRelayCommand DownloadAppUpdateCommand { get; }
    public IRelayCommand DismissAppUpdateCommand { get; }

    public string LastScanText { get => _lastScanText; private set => SetProperty(ref _lastScanText, value); }
    public string DefinitionsText { get => _definitionsText; private set => SetProperty(ref _definitionsText, value); }
    public string DefinitionsDetail { get => _definitionsDetail; private set => SetProperty(ref _definitionsDetail, value); }
    public string RealTimeDetail { get => _realTimeDetail; private set => SetProperty(ref _realTimeDetail, value); }

    public bool IsUpdating
    {
        get => _isUpdating;
        private set
        {
            if (SetProperty(ref _isUpdating, value)) UpdateCommand.NotifyCanExecuteChanged();
        }
    }

    public string UpdateText { get => _updateText; private set => SetProperty(ref _updateText, value); }
    public double UpdatePercent { get => _updatePercent; private set => SetProperty(ref _updatePercent, value); }
    public bool UpdateIndeterminate { get => _updateIndeterminate; private set => SetProperty(ref _updateIndeterminate, value); }

    /// <summary>Bound to the real-time toggle on the home page.</summary>
    public bool RealTimeEnabled
    {
        get => _realTimeEnabled;
        set
        {
            if (!SetProperty(ref _realTimeEnabled, value)) return;
            if (value != _main.Host.ShieldEnabled) _ = ToggleShieldAsync(value);
        }
    }

    private async Task ToggleShieldAsync(bool on)
    {
        if (!on)
        {
            bool ok = await Dialogs.ConfirmAsync("Turn off real-time protection?",
                "New downloads and programs will no longer be checked automatically until you turn it back on.",
                "Turn off", dangerous: true);
            if (!ok)
            {
                _realTimeEnabled = true;
                OnPropertyChanged(nameof(RealTimeEnabled));
                return;
            }
        }
        await _main.Host.SetShieldAsync(on);
    }

    public AppRelease? AppRelease
    {
        get => _appRelease;
        set
        {
            if (SetProperty(ref _appRelease, value))
            {
                OnPropertyChanged(nameof(HasAppUpdate));
                OnPropertyChanged(nameof(AppUpdateText));
            }
        }
    }

    public bool HasAppUpdate => AppRelease != null;
    public string AppUpdateText => AppRelease == null ? string.Empty : $"AegisAV {AppRelease.Version} is available. You have {AppHost.Version}.";

    public void OnNavigatedTo() => _main.RefreshStatus();

    public void Refresh(StatusSnapshot snapshot)
    {
        var host = _main.Host;
        var state = snapshot.State;
        var defs = snapshot.Definitions;

        LastScanText = state.LastScanUtc is { } t
            ? $"{Friendly.Ago(t)} ({state.LastScanMode?.ToString() ?? "Quick"} scan, " +
              (state.LastScanCancelled ? "stopped early)" : state.LastScanThreats == 0 ? "nothing found)" : $"{Friendly.Plural(state.LastScanThreats, "threat")} found)")
            : "Never";

        DefinitionsText = defs.Present ? $"Updated {Friendly.Ago(defs.NewestBuildUtc)}" : "Not downloaded yet";
        DefinitionsDetail = defs.Present
            ? $"Version {defs.DailyVersion} · {defs.SignatureCount:N0} signatures" +
              (state.LastUpdateMessage.Length > 0 && state.LastUpdateSuccessUtc < state.LastUpdateAttemptUtc ? " · last check: " + state.LastUpdateMessage : string.Empty)
            : state.LastUpdateMessage;

        _realTimeEnabled = host.ShieldEnabled;
        OnPropertyChanged(nameof(RealTimeEnabled));
        RealTimeDetail = !host.ShieldEnabled ? "Off: new files are not checked automatically"
            : host.ShieldActive ? (host.ServiceConnected ? "On: watching downloads, desktop and new programs" : "On while AegisAV is open (service not installed)")
            : host.ShieldProblem ?? "Starting...";

        IsUpdating = host.IsUpdating;
        if (!IsUpdating) UpdateText = string.Empty;
    }

    private void ShowUpdateProgress(UpdateProgress p)
    {
        IsUpdating = true;
        UpdateIndeterminate = p.Percent == null;
        UpdatePercent = p.Percent ?? 0;
        UpdateText = string.IsNullOrEmpty(p.FileName) ? p.Phase : $"{p.Phase}: {p.FileName}";
    }

    public async Task UpdateNowAsync()
    {
        if (_main.Host.IsUpdating) return;
        IsUpdating = true;
        UpdateText = "Checking for new virus definitions...";
        UpdateIndeterminate = true;
        try
        {
            var result = await Task.Run(() => _main.Host.UpdateDefinitionsAsync(CancellationToken.None));
            UpdateText = string.Empty;
            IsUpdating = false;
            _main.RequestNotification(result.Success ? "Virus definitions" : "Update didn't complete", result.Message, !result.Success);
            if (!result.Success) await Dialogs.InfoAsync("Update didn't complete", result.Message);
        }
        catch (Exception ex)
        {
            DebugLog.Error("UI", "update", ex);
            await Dialogs.InfoAsync("Update didn't complete", FriendlyErrors.Describe(ex));
        }
        finally
        {
            IsUpdating = false;
            _main.RefreshStatus();
        }
    }
}
