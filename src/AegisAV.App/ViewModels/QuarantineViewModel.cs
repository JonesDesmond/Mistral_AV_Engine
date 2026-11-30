using System.Collections.ObjectModel;
using System.IO;
using AegisAV.App.Services;
using AegisAV.Shared;
using AegisAV.Shared.Models;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AegisAV.App.ViewModels;

public sealed class QuarantineItemViewModel : ObservableObject
{
    public QuarantineItemViewModel(QuarantineRecord record) => Record = record;

    public QuarantineRecord Record { get; }
    public string FileName => Path.GetFileName(Record.OriginalPath);
    public string Folder => Path.GetDirectoryName(Record.OriginalPath) ?? string.Empty;
    public string ThreatName => Record.ThreatName;
    public string When => Friendly.When(Record.DetectedAtUtc);
    public string Size => Friendly.Bytes(Record.SizeBytes);
}

public sealed class QuarantineViewModel : ObservableObject, IPageViewModel
{
    private readonly MainViewModel _main;
    private bool _busy;

    public QuarantineViewModel(MainViewModel main)
    {
        _main = main;
        RestoreCommand = new AsyncRelayCommand<QuarantineItemViewModel>(i => RestoreAsync(i, pickFolder: false), _ => !_busy);
        RestoreToCommand = new AsyncRelayCommand<QuarantineItemViewModel>(i => RestoreAsync(i, pickFolder: true), _ => !_busy);
        DeleteCommand = new AsyncRelayCommand<QuarantineItemViewModel>(DeleteAsync, _ => !_busy);
        DeleteAllCommand = new AsyncRelayCommand(DeleteAllAsync, () => !_busy && Items.Count > 0);
        Items.CollectionChanged += (_, _) =>
        {
            OnPropertyChanged(nameof(IsEmpty));
            OnPropertyChanged(nameof(Summary));
            DeleteAllCommand.NotifyCanExecuteChanged();
        };
        main.Host.Quarantine.Changed += () => Friendly.OnUi(Refresh);
        Refresh();
    }

    public ObservableCollection<QuarantineItemViewModel> Items { get; } = new();
    public bool IsEmpty => Items.Count == 0;
    public string Summary => Items.Count == 0
        ? "Nothing in quarantine."
        : $"{Friendly.Plural(Items.Count, "item")} · {Friendly.Bytes(Items.Sum(i => i.Record.SizeBytes))}. Quarantined files are encrypted and cannot run.";

    public IAsyncRelayCommand<QuarantineItemViewModel> RestoreCommand { get; }
    public IAsyncRelayCommand<QuarantineItemViewModel> RestoreToCommand { get; }
    public IAsyncRelayCommand<QuarantineItemViewModel> DeleteCommand { get; }
    public IAsyncRelayCommand DeleteAllCommand { get; }

    public void OnNavigatedTo() => Refresh();

    public void Refresh()
    {
        try
        {
            var records = _main.Host.Quarantine.List();
            Items.Clear();
            foreach (var r in records) Items.Add(new QuarantineItemViewModel(r));
            // the nav items are created after the pages, so this can run before they exist
            if (_main.QuarantineNav is { } nav) nav.Badge = 0;
        }
        catch (Exception ex)
        {
            DebugLog.Error("UI", "quarantine list", ex);
        }
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        RestoreCommand.NotifyCanExecuteChanged();
        RestoreToCommand.NotifyCanExecuteChanged();
        DeleteCommand.NotifyCanExecuteChanged();
        DeleteAllCommand.NotifyCanExecuteChanged();
    }

    private async Task RestoreAsync(QuarantineItemViewModel? item, bool pickFolder)
    {
        if (item == null) return;
        string? folder = null;
        if (pickFolder)
        {
            var dlg = new Microsoft.Win32.OpenFolderDialog { Title = "Restore to which folder?" };
            if (dlg.ShowDialog() != true) return;
            folder = dlg.FolderName;
        }
        bool ok = await Dialogs.ConfirmAsync("Restore this file?",
            $"\"{item.FileName}\" was detected as {item.ThreatName}.\n\n" +
            "Only restore it if you are sure it is safe (for example, a file you created yourself). " +
            "It will be added to your allowed files so AegisAV doesn't quarantine it again.",
            "Restore");
        if (!ok) return;

        SetBusy(true);
        try
        {
            var host = _main.Host;
            var dest = await Task.Run(() => host.Quarantine.RestoreAsync(item.Record.Id, folder));
            if (!string.IsNullOrEmpty(item.Record.Sha256))
                host.Allow.AddHash(item.Record.Sha256, $"{item.FileName} ({item.ThreatName})");
            _main.RequestNotification("File restored", $"{item.FileName} was restored to {Path.GetDirectoryName(dest)}.", false);
            Shell.OpenLocation(dest);
        }
        catch (Exception ex)
        {
            DebugLog.Error("Quarantine", "restore", ex);
            await Dialogs.InfoAsync("Couldn't restore the file", FriendlyErrors.Describe(ex));
        }
        finally
        {
            SetBusy(false);
            Refresh();
        }
    }

    private async Task DeleteAsync(QuarantineItemViewModel? item)
    {
        if (item == null) return;
        bool ok = await Dialogs.ConfirmAsync("Delete permanently?",
            $"\"{item.FileName}\" will be deleted for good. This cannot be undone.", "Delete", dangerous: true);
        if (!ok) return;
        SetBusy(true);
        try
        {
            await _main.Host.Quarantine.DeletePermanentlyAsync(item.Record.Id);
        }
        catch (Exception ex)
        {
            await Dialogs.InfoAsync("Couldn't delete the file", FriendlyErrors.Describe(ex));
        }
        finally
        {
            SetBusy(false);
            Refresh();
        }
    }

    private async Task DeleteAllAsync()
    {
        bool ok = await Dialogs.ConfirmAsync("Empty the quarantine?",
            $"All {Friendly.Plural(Items.Count, "quarantined file")} will be deleted for good. This cannot be undone.", "Delete all", dangerous: true);
        if (!ok) return;
        SetBusy(true);
        try
        {
            foreach (var item in Items.ToList())
                await _main.Host.Quarantine.DeletePermanentlyAsync(item.Record.Id);
        }
        catch (Exception ex)
        {
            await Dialogs.InfoAsync("Couldn't delete everything", FriendlyErrors.Describe(ex));
        }
        finally
        {
            SetBusy(false);
            Refresh();
        }
    }
}
