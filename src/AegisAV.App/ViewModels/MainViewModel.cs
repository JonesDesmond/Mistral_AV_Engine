using System.Collections.ObjectModel;
using System.Windows.Threading;
using AegisAV.App.Services;
using AegisAV.Shared.Models;
using AegisAV.Shared.State;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Wpf.Ui.Controls;

namespace AegisAV.App.ViewModels;

public enum StatusLevel
{
    Good,
    Busy,
    Warning,
    Danger
}

public sealed class NavItem : ObservableObject
{
    private int _badge;

    public NavItem(string title, SymbolRegular symbol, object page)
    {
        Title = title;
        Symbol = symbol;
        Page = page;
    }

    public string Title { get; }
    public SymbolRegular Symbol { get; }
    public object Page { get; }

    public int Badge
    {
        get => _badge;
        set
        {
            if (SetProperty(ref _badge, value)) OnPropertyChanged(nameof(HasBadge));
        }
    }

    public bool HasBadge => Badge > 0;
}

/// <summary>
/// Shell of the window: navigation, the overall protection status ("You're protected" /
/// what needs fixing) and the shared list of detections waiting for a decision.
/// </summary>
public sealed class MainViewModel : ObservableObject
{
    private readonly Dictionary<string, ThreatItemViewModel> _items = new();
    private readonly DispatcherTimer _refreshTimer;
    private NavItem _selectedNav;
    private StatusLevel _level = StatusLevel.Busy;
    private string _statusTitle = "Starting AegisAV...";
    private string _statusDetail = string.Empty;
    private string _fixText = string.Empty;
    private Func<Task>? _fixAction;

    public AppHost Host { get; }
    public HomeViewModel Home { get; }
    public ScanViewModel Scan { get; }
    public QuarantineViewModel Quarantine { get; }
    public HistoryViewModel History { get; }
    public SettingsViewModel Settings { get; }

    public ObservableCollection<NavItem> NavItems { get; }
    public NavItem HomeNav { get; }
    public NavItem ScanNav { get; }
    public NavItem QuarantineNav { get; }
    public NavItem HistoryNav { get; }
    public NavItem SettingsNav { get; }

    /// <summary>Detections that still need the user's decision (home page list).</summary>
    public ObservableCollection<ThreatItemViewModel> Attention { get; } = new();

    public IAsyncRelayCommand FixCommand { get; }

    /// <summary>Shown as a Windows notification by the app (title, message, isWarning).</summary>
    public event Action<string, string, bool>? NotificationRequested;

    public MainViewModel(AppHost host)
    {
        Host = host;
        Home = new HomeViewModel(this);
        Scan = new ScanViewModel(this);
        Quarantine = new QuarantineViewModel(this);
        History = new HistoryViewModel(this);
        Settings = new SettingsViewModel(this);

        HomeNav = new NavItem("Home", SymbolRegular.Home24, Home);
        ScanNav = new NavItem("Scan", SymbolRegular.ShieldTask24, Scan);
        QuarantineNav = new NavItem("Quarantine", SymbolRegular.BoxMultiple24, Quarantine);
        HistoryNav = new NavItem("History", SymbolRegular.History24, History);
        SettingsNav = new NavItem("Settings", SymbolRegular.Settings24, Settings);
        NavItems = new ObservableCollection<NavItem> { HomeNav, ScanNav, QuarantineNav, HistoryNav, SettingsNav };
        _selectedNav = HomeNav;

        FixCommand = new AsyncRelayCommand(async () => { if (_fixAction != null) await _fixAction(); });

        foreach (var t in host.Log.NeedingAttention())
            AddAttention(GetItem(t));

        host.StatusChanged += () => Friendly.OnUi(RefreshStatus);
        host.ThreatDetected += t => Friendly.OnUi(() => OnThreatDetected(t));
        host.ThreatUpdated += t => Friendly.OnUi(() =>
        {
            if (_items.TryGetValue(t.Id, out var vm)) vm.RefreshAll();
            if (!t.NeedsAttention) RemoveAttention(t.Id);
            RefreshStatus();
        });

        _refreshTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        _refreshTimer.Tick += (_, _) => RefreshStatus();
        _refreshTimer.Start();
        RefreshStatus();
    }

    // ------------------------------------------------------------------ navigation

    public NavItem SelectedNav
    {
        get => _selectedNav;
        set
        {
            if (value == null || !SetProperty(ref _selectedNav, value)) return;
            OnPropertyChanged(nameof(CurrentPage));
            (value.Page as IPageViewModel)?.OnNavigatedTo();
        }
    }

    public object CurrentPage => _selectedNav.Page;

    public void Navigate(object page)
    {
        var nav = NavItems.FirstOrDefault(n => ReferenceEquals(n.Page, page));
        if (nav != null) SelectedNav = nav;
    }

    // ------------------------------------------------------------------ threats

    /// <summary>One view model per detection, shared by every list that shows it.</summary>
    public ThreatItemViewModel GetItem(ThreatInfo threat)
    {
        if (_items.TryGetValue(threat.Id, out var existing))
        {
            if (!ReferenceEquals(existing.Threat, threat))
            {
                existing.Threat.Status = threat.Status;
                existing.Threat.StatusMessage = threat.StatusMessage;
                existing.RefreshAll();
            }
            return existing;
        }
        var vm = new ThreatItemViewModel(Host, threat);
        vm.Resolved += item =>
        {
            RemoveAttention(item.Threat.Id);
            RefreshStatus();
        };
        _items[threat.Id] = vm;
        return vm;
    }

    private void AddAttention(ThreatItemViewModel item)
    {
        if (!item.Threat.NeedsAttention || Attention.Contains(item)) return;
        Attention.Insert(0, item);
        HomeNav.Badge = Attention.Count;
    }

    private void RemoveAttention(string id)
    {
        var item = Attention.FirstOrDefault(i => i.Threat.Id == id);
        if (item != null) Attention.Remove(item);
        HomeNav.Badge = Attention.Count;
    }

    private void OnThreatDetected(ThreatInfo t)
    {
        var item = GetItem(t);
        AddAttention(item);
        History.OnThreat(item);
        Quarantine.Refresh();
        RefreshStatus();

        var file = System.IO.Path.GetFileName(t.FilePath);
        if (t.Status == ThreatStatus.Quarantined)
            NotificationRequested?.Invoke("Threat quarantined", $"{t.ThreatName} was found in {file} and safely moved to quarantine.", true);
        else if (!Scan.IsRunning || t.Source == Engine.Watch.RealTimeProtector.SourceName)
            NotificationRequested?.Invoke("Threat found", $"{t.ThreatName} was found in {file}. Open AegisAV to decide what to do.", true);
    }

    // ------------------------------------------------------------------ status

    public StatusLevel Level { get => _level; private set => SetProperty(ref _level, value); }
    public string StatusTitle { get => _statusTitle; private set => SetProperty(ref _statusTitle, value); }
    public string StatusDetail { get => _statusDetail; private set => SetProperty(ref _statusDetail, value); }
    public string FixText
    {
        get => _fixText;
        private set
        {
            if (SetProperty(ref _fixText, value)) OnPropertyChanged(nameof(HasFix));
        }
    }
    public bool HasFix => !string.IsNullOrEmpty(FixText);

    /// <summary>Short text for the tray icon tooltip.</summary>
    public string TrayText => $"AegisAV - {StatusTitle}";

    private int _refreshQueued;

    /// <summary>
    /// Recomputes the overall status. Safe to call often: calls are coalesced, and the file
    /// reads (definitions headers, state.json, engine location) happen off the UI thread.
    /// </summary>
    public void RefreshStatus()
    {
        if (Interlocked.Exchange(ref _refreshQueued, 1) == 1) return;
        _ = RefreshStatusAsync();
    }

    private async Task RefreshStatusAsync()
    {
        try
        {
            await Task.Delay(150); // let bursts of events settle
            Interlocked.Exchange(ref _refreshQueued, 0);
            var host = Host;
            var snapshot = await Task.Run(() => new StatusSnapshot(host.Definitions, StateStore.Read(), host.Engine.Install?.Directory));
            ApplyStatus(snapshot);
        }
        catch (Exception ex)
        {
            Interlocked.Exchange(ref _refreshQueued, 0);
            AegisAV.Shared.DebugLog.Error("UI", "status refresh", ex);
        }
    }

    private void ApplyStatus(StatusSnapshot snapshot)
    {
        var defs = snapshot.Definitions;
        var state = snapshot.State;
        var engine = Host.EngineState;
        int pending = Attention.Count;
        bool defsOld = !defs.Present || (defs.NewestBuildUtc is { } built && DateTime.UtcNow - built > TimeSpan.FromDays(3));

        Func<Task>? fix = null;
        string fixText = string.Empty;

        if (pending > 0)
        {
            Level = StatusLevel.Danger;
            StatusTitle = pending == 1 ? "1 threat needs your attention" : $"{pending} threats need your attention";
            StatusDetail = "Review the items below and choose what to do with them.";
        }
        else if (engine is EngineState.NotInstalled or EngineState.Failed)
        {
            Level = StatusLevel.Danger;
            StatusTitle = "Protection isn't working";
            StatusDetail = Host.EngineMessage;
            fixText = "Try again";
            fix = async () => await Task.Run(() => Host.Engine.EnsureRunningAsync());
        }
        else if (!defs.Present)
        {
            Level = Host.IsUpdating ? StatusLevel.Busy : StatusLevel.Danger;
            StatusTitle = Host.IsUpdating ? "Downloading virus definitions..." : "Virus definitions are missing";
            StatusDetail = Host.IsUpdating
                ? "This first download is about 200 MB and only happens once. You can keep using your PC."
                : state.LastUpdateMessage.Length > 0 ? state.LastUpdateMessage : "AegisAV needs to download virus definitions before it can protect you.";
            if (!Host.IsUpdating)
            {
                fixText = "Download now";
                fix = Home.UpdateNowAsync;
            }
        }
        else if (engine == EngineState.Starting || engine == EngineState.Unknown)
        {
            Level = StatusLevel.Busy;
            StatusTitle = "Starting protection...";
            StatusDetail = "The scan engine is loading millions of virus signatures. This takes up to a minute.";
        }
        else if (!Host.ShieldEnabled)
        {
            Level = StatusLevel.Warning;
            StatusTitle = "Real-time protection is off";
            StatusDetail = "New downloads and programs are not being checked automatically.";
            fixText = "Turn on";
            fix = () => Host.SetShieldAsync(true);
        }
        else if (!Host.ShieldActive)
        {
            Level = StatusLevel.Busy;
            StatusTitle = "Starting real-time protection...";
            StatusDetail = Host.ShieldProblem ?? string.Empty;
        }
        else if (defsOld)
        {
            Level = StatusLevel.Warning;
            StatusTitle = "Virus definitions are out of date";
            StatusDetail = $"Last updated {Friendly.Ago(defs.NewestBuildUtc)}. New threats may be missed.";
            fixText = Host.IsUpdating ? string.Empty : "Update now";
            fix = Host.IsUpdating ? null : Home.UpdateNowAsync;
        }
        else if (state.LastScanUtc == null)
        {
            Level = StatusLevel.Good;
            StatusTitle = "You're protected";
            StatusDetail = "Tip: run a Quick scan to check your PC for anything that arrived before AegisAV was installed.";
            fixText = "Run a Quick scan";
            fix = () => Scan.StartAsync(ScanMode.Quick);
        }
        else
        {
            Level = StatusLevel.Good;
            StatusTitle = "You're protected";
            StatusDetail = "Real-time protection is on and your virus definitions are up to date.";
        }

        _fixAction = fix;
        FixText = fixText;
        OnPropertyChanged(nameof(TrayText));
        Home.Refresh(snapshot);
        Settings.RefreshEngineInfo(snapshot.ClamAvDirectory);
        StatusRefreshed?.Invoke();
    }

    public event Action? StatusRefreshed;

    public void RequestNotification(string title, string message, bool warning) =>
        NotificationRequested?.Invoke(title, message, warning);
}

/// <summary>Everything the status display needs, gathered in one background read.</summary>
public sealed record StatusSnapshot(DefinitionsInfo Definitions, AppState State, string? ClamAvDirectory);

/// <summary>Pages that want to refresh when shown.</summary>
public interface IPageViewModel
{
    void OnNavigatedTo();
}
