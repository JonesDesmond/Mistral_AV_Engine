using System.Collections.ObjectModel;
using AegisAV.App.Services;
using AegisAV.Engine.Scanning;
using AegisAV.Shared;
using AegisAV.Shared.Models;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AegisAV.App.ViewModels;

public enum ScanPageState
{
    Choose,
    Running,
    Finished
}

public sealed class ScanViewModel : ObservableObject, IPageViewModel
{
    private readonly MainViewModel _main;
    private CancellationTokenSource? _cts;
    private PauseController? _pause;
    private ScanPageState _state = ScanPageState.Choose;
    private ScanMode _mode;
    private string _title = string.Empty;
    private double _percent;
    private bool _indeterminate = true;
    private string _currentFile = string.Empty;
    private string _countsText = string.Empty;
    private string _timeText = string.Empty;
    private bool _isPaused;
    private string _resultTitle = string.Empty;
    private string _resultDetail = string.Empty;
    private string _skippedText = string.Empty;
    private bool _resultHasThreats;
    private string _errorText = string.Empty;

    public ScanViewModel(MainViewModel main)
    {
        _main = main;
        QuickScanCommand = new AsyncRelayCommand(() => StartAsync(ScanMode.Quick));
        FullScanCommand = new AsyncRelayCommand(() => StartAsync(ScanMode.Full));
        ScanFilesCommand = new AsyncRelayCommand(PickFilesAsync);
        ScanFolderCommand = new AsyncRelayCommand(PickFolderAsync);
        PauseCommand = new RelayCommand(TogglePause);
        CancelCommand = new AsyncRelayCommand(CancelAsync);
        DoneCommand = new RelayCommand(() => State = ScanPageState.Choose);
        QuarantineAllCommand = new AsyncRelayCommand(QuarantineAllAsync, () => Results.Any(r => r.CanAct && !r.IsProtected && !r.IsLowConfidence));
        Results.CollectionChanged += (_, _) => QuarantineAllCommand.NotifyCanExecuteChanged();
    }

    public IAsyncRelayCommand QuickScanCommand { get; }
    public IAsyncRelayCommand FullScanCommand { get; }
    public IAsyncRelayCommand ScanFilesCommand { get; }
    public IAsyncRelayCommand ScanFolderCommand { get; }
    public IRelayCommand PauseCommand { get; }
    public IAsyncRelayCommand CancelCommand { get; }
    public IRelayCommand DoneCommand { get; }
    public IAsyncRelayCommand QuarantineAllCommand { get; }

    public ObservableCollection<ThreatItemViewModel> Results { get; } = new();

    public ScanPageState State
    {
        get => _state;
        private set
        {
            if (!SetProperty(ref _state, value)) return;
            OnPropertyChanged(nameof(IsChoosing));
            OnPropertyChanged(nameof(IsRunning));
            OnPropertyChanged(nameof(IsFinished));
        }
    }

    public bool IsChoosing => State == ScanPageState.Choose;
    public bool IsRunning => State == ScanPageState.Running;
    public bool IsFinished => State == ScanPageState.Finished;

    public string Title { get => _title; private set => SetProperty(ref _title, value); }
    public double Percent { get => _percent; private set => SetProperty(ref _percent, value); }
    public bool Indeterminate { get => _indeterminate; private set => SetProperty(ref _indeterminate, value); }
    public string CurrentFile { get => _currentFile; private set => SetProperty(ref _currentFile, value); }
    public string CountsText { get => _countsText; private set => SetProperty(ref _countsText, value); }
    public string TimeText { get => _timeText; private set => SetProperty(ref _timeText, value); }

    public bool IsPaused
    {
        get => _isPaused;
        private set
        {
            if (SetProperty(ref _isPaused, value)) OnPropertyChanged(nameof(PauseText));
        }
    }

    public string PauseText => IsPaused ? "Resume" : "Pause";
    public string ResultTitle { get => _resultTitle; private set => SetProperty(ref _resultTitle, value); }
    public string ResultDetail { get => _resultDetail; private set => SetProperty(ref _resultDetail, value); }
    public string SkippedText { get => _skippedText; private set => SetProperty(ref _skippedText, value); }
    public bool HasSkipped => SkippedText.Length > 0;
    public bool ResultHasThreats
    {
        get => _resultHasThreats;
        private set
        {
            if (SetProperty(ref _resultHasThreats, value)) OnPropertyChanged(nameof(ResultTone));
        }
    }

    /// <summary>"Good", "Danger" or "Warning": which result icon to show.</summary>
    public string ResultTone => HasError ? "Warning" : ResultHasThreats ? "Danger" : "Good";

    public string ErrorText
    {
        get => _errorText;
        private set
        {
            if (SetProperty(ref _errorText, value))
            {
                OnPropertyChanged(nameof(HasError));
                OnPropertyChanged(nameof(ResultTone));
            }
        }
    }

    public bool HasError => ErrorText.Length > 0;

    public void OnNavigatedTo()
    {
        if (State == ScanPageState.Finished)
            foreach (var r in Results) r.RefreshAll();
    }

    private async Task PickFilesAsync()
    {
        var dlg = new Microsoft.Win32.OpenFileDialog { Title = "Choose files to scan", Multiselect = true, Filter = "All files (*.*)|*.*" };
        if (dlg.ShowDialog() == true && dlg.FileNames.Length > 0)
            await StartAsync(ScanMode.Custom, dlg.FileNames);
    }

    private async Task PickFolderAsync()
    {
        var dlg = new Microsoft.Win32.OpenFolderDialog { Title = "Choose a folder to scan", Multiselect = true };
        if (dlg.ShowDialog() == true && dlg.FolderNames.Length > 0)
            await StartAsync(ScanMode.Custom, dlg.FolderNames);
    }

    public async Task StartAsync(ScanMode mode, IEnumerable<string>? paths = null)
    {
        _main.Navigate(this);
        if (IsRunning)
        {
            await Dialogs.InfoAsync("A scan is already running", "Please wait for the current scan to finish, or cancel it first.");
            return;
        }

        var host = _main.Host;
        var request = new ScanRequest
        {
            Mode = mode,
            Options = ScannerOptions.FromSettings(host.Settings),
            Source = mode switch { ScanMode.Quick => "Quick scan", ScanMode.Full => "Full scan", _ => "Custom scan" }
        };
        if (paths != null) request.CustomPaths.AddRange(paths);

        _mode = mode;
        _cts = new CancellationTokenSource();
        _pause = new PauseController();
        Results.Clear();
        ErrorText = string.Empty;
        IsPaused = false;
        Percent = 0;
        Indeterminate = true;
        CurrentFile = "Preparing...";
        CountsText = string.Empty;
        TimeText = string.Empty;
        Title = mode switch
        {
            ScanMode.Quick => "Quick scan in progress",
            ScanMode.Full => "Full scan in progress",
            _ => request.CustomPaths.Count == 1 ? $"Scanning {System.IO.Path.GetFileName(request.CustomPaths[0].TrimEnd('\\'))}" : "Scanning your selection"
        };
        State = ScanPageState.Running;
        _main.ScanNav.Badge = 0;

        var progress = new Progress<ScanProgress>(OnProgress);
        try
        {
            var token = _cts.Token;
            var pause = _pause;
            var summary = await Task.Run(() => host.RunScanAsync(request, progress, pause, token));
            ShowSummary(summary);
        }
        catch (Exception ex)
        {
            DebugLog.Error("Scan", "scan failed", ex);
            ShowError(FriendlyErrors.Describe(ex));
        }
        finally
        {
            _cts?.Dispose();
            _cts = null;
            _pause = null;
            IsPaused = false;
            _main.RefreshStatus();
        }
    }

    private void OnProgress(ScanProgress p)
    {
        if (!IsRunning) return;
        Indeterminate = !p.EnumerationComplete;
        Percent = p.Percent;
        CurrentFile = p.IsPaused ? "Paused" : p.CurrentFile;
        CountsText = $"{Friendly.Plural(p.FilesScanned, "file")} checked" +
                     (p.EnumerationComplete ? $" of {p.FilesDiscovered:N0}" : $" · {p.FilesDiscovered:N0} found so far") +
                     (p.ThreatsFound > 0 ? $" · {Friendly.Plural(p.ThreatsFound, "threat")} found" : string.Empty);
        TimeText = $"Running for {Friendly.Duration(p.Elapsed)}" +
                   (p.Remaining is { } r && !p.IsPaused ? $" · about {Friendly.Duration(r)} left" : string.Empty);
    }

    private void ShowSummary(ScanSummary summary)
    {
        foreach (var t in summary.Threats.OrderByDescending(t => t.NeedsAttention))
            Results.Add(_main.GetItem(t));

        int found = summary.Threats.Count;
        ResultHasThreats = found > 0;
        if (summary.Cancelled)
            ResultTitle = found == 0 ? "Scan stopped. Nothing found so far." : $"Scan stopped. {Friendly.Plural(found, "threat")} found so far.";
        else
            ResultTitle = found == 0 ? "No threats found" : $"{Friendly.Plural(found, "threat")} found";

        var duration = summary.FinishedUtc - summary.StartedUtc;
        ResultDetail = $"{Friendly.Plural(summary.FilesScanned, "file")} ({Friendly.Bytes(summary.BytesScanned)}) checked in {Friendly.Duration(duration)}.";
        if (found > 0 && summary.Threats.Any(t => t.NeedsAttention))
            ResultDetail += " Choose what to do with each item below.";

        SkippedText = summary.FilesSkipped == 0 ? string.Empty :
            $"{Friendly.Plural(summary.FilesSkipped, "file")} could not be checked: " +
            string.Join(", ", summary.SkipReasons.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key.ToLowerInvariant()} ({kv.Value:N0})")) + ".";
        OnPropertyChanged(nameof(HasSkipped));

        State = ScanPageState.Finished;
        if (found > 0) _main.ScanNav.Badge = summary.Threats.Count(t => t.NeedsAttention);
        _main.RequestNotification("Scan finished", ResultTitle, found > 0);
    }

    private void ShowError(string message)
    {
        ResultTitle = "The scan couldn't finish";
        ResultDetail = string.Empty;
        ErrorText = message;
        SkippedText = string.Empty;
        OnPropertyChanged(nameof(HasSkipped));
        ResultHasThreats = Results.Count > 0;
        State = ScanPageState.Finished;
    }

    private void TogglePause()
    {
        if (_pause == null) return;
        if (_pause.IsPaused) _pause.Resume(); else _pause.Pause();
        IsPaused = _pause.IsPaused;
        if (IsPaused) CurrentFile = "Paused";
    }

    private async Task CancelAsync()
    {
        if (_cts == null) return;
        if (_mode == ScanMode.Full && !await Dialogs.ConfirmAsync("Stop the scan?", "The results found so far will be kept.", "Stop scan"))
            return;
        _pause?.Resume();
        _cts?.Cancel();
        CurrentFile = "Stopping...";
    }

    private async Task QuarantineAllAsync()
    {
        foreach (var item in Results.Where(r => r.CanAct && !r.IsProtected && !r.IsLowConfidence).ToList())
            await item.QuarantineAsync(confirmProtected: false);
        QuarantineAllCommand.NotifyCanExecuteChanged();
        _main.ScanNav.Badge = Results.Count(r => r.Threat.NeedsAttention);
    }
}
