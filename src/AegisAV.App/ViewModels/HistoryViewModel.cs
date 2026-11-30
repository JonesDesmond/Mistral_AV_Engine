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

    public HistoryViewModel(MainViewModel main)
    {
        _main = main;
        ClearCommand = new AsyncRelayCommand(ClearAsync);
        Items.CollectionChanged += (_, _) => OnPropertyChanged(nameof(IsEmpty));
    }

    public ObservableCollection<ThreatItemViewModel> Items { get; } = new();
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

    public void OnNavigatedTo() => Reload();

    public void Reload()
    {
        try
        {
            _all.Clear();
            foreach (var t in _main.Host.Log.Recent(500))
                _all.Add(_main.GetItem(t));
            ApplyFilter();
        }
        catch (Exception ex)
        {
            DebugLog.Error("UI", "history load", ex);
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
        Items.Clear();
        foreach (var i in _all)
        {
            if (f.Length == 0 ||
                i.FullPath.Contains(f, StringComparison.OrdinalIgnoreCase) ||
                i.ThreatName.Contains(f, StringComparison.OrdinalIgnoreCase))
                Items.Add(i);
        }
    }

    private async Task ClearAsync()
    {
        bool ok = await Dialogs.ConfirmAsync("Clear history?",
            "The list of past detections will be cleared. Quarantined files and items that still need your decision are kept.", "Clear history");
        if (!ok) return;
        _main.Host.Log.Clear();
        Reload();
    }
}
