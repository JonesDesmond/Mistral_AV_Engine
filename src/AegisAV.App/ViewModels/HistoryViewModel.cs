using System.Collections.ObjectModel;
using AegisAV.App.Services;
using AegisAV.Shared;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AegisAV.App.ViewModels;

public sealed class HistoryViewModel : ObservableObject, IPageViewModel
{
    private readonly MainViewModel _main;
    private readonly List<ThreatItemViewModel> _all = new();
    private string _filter = string.Empty;
    private bool _isLoading;
    private int _loadVersion;

    public HistoryViewModel(MainViewModel main)
    {
        _main = main;
        ClearCommand = new AsyncRelayCommand(ClearAsync);
    }

    private ObservableCollection<ThreatItemViewModel> _items = new();

    public ObservableCollection<ThreatItemViewModel> Items
    {
        get => _items;
        private set
        {
            if (SetProperty(ref _items, value)) OnPropertyChanged(nameof(IsEmpty));
        }
    }

    public bool IsEmpty => Items.Count == 0;
    public IAsyncRelayCommand ClearCommand { get; }

    public string Filter
    {
        get => _filter;
        set
        {
            if (SetProperty(ref _filter, value)) ApplyFilter();
        }
    }

    public bool IsLoading
    {
        get => _isLoading;
        private set => SetProperty(ref _isLoading, value);
    }

    public void OnNavigatedTo() => Reload();

    /// <summary>Reads the most recent detections in the background (never blocks the window).</summary>
    public void Reload() => _ = ReloadAsync();

    private async Task ReloadAsync()
    {
        int version = Interlocked.Increment(ref _loadVersion);
        if (_all.Count == 0) IsLoading = true;
        try
        {
            var log = _main.Host.Log;
            var rows = await Task.Run(() => log.Recent(300));
            if (version != _loadVersion) return;
            _all.Clear();
            foreach (var t in rows) _all.Add(_main.GetItem(t));
            ApplyFilter();
        }
        catch (Exception ex)
        {
            DebugLog.Error("UI", "history load", ex);
        }
        finally
        {
            if (version == _loadVersion) IsLoading = false;
        }
    }

    public void OnThreat(ThreatItemViewModel item)
    {
        if (_all.Contains(item)) return;
        _all.Insert(0, item);
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        var f = Filter.Trim();
        var matches = _all.Where(i => f.Length == 0 ||
                                      i.FullPath.Contains(f, StringComparison.OrdinalIgnoreCase) ||
                                      i.ThreatName.Contains(f, StringComparison.OrdinalIgnoreCase));
        Items = new ObservableCollection<ThreatItemViewModel>(matches);
    }

    private async Task ClearAsync()
    {
        bool ok = await Dialogs.ConfirmAsync("Clear history?",
            "The list of past detections will be cleared. Quarantined files and items that still need your decision are kept.", "Clear history");
        if (!ok) return;
        var log = _main.Host.Log;
        await Task.Run(log.Clear);
        Reload();
    }
}
