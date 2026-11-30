using System.IO;
using AegisAV.App.Services;
using AegisAV.Shared;
using AegisAV.Shared.Models;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace AegisAV.App.ViewModels;

/// <summary>One detection, presented for humans, with the actions the user can take.</summary>
public sealed class ThreatItemViewModel : ObservableObject
{
    private readonly AppHost _host;
    private bool _busy;

    public ThreatInfo Threat { get; }

    public ThreatItemViewModel(AppHost host, ThreatInfo threat)
    {
        _host = host;
        Threat = threat;
        QuarantineCommand = new AsyncRelayCommand(() => QuarantineAsync(confirmProtected: true), () => CanAct);
        AllowCommand = new AsyncRelayCommand(AllowAsync, () => CanAct);
        IgnoreCommand = new RelayCommand(Ignore, () => CanAct);
        OpenLocationCommand = new RelayCommand(() => Shell.OpenLocation(Threat.FilePath));
        CopyPathCommand = new RelayCommand(() => Shell.CopyText(Threat.FilePath));
    }

    public string FileName => Path.GetFileName(Threat.FilePath);
    public string Folder => Path.GetDirectoryName(Threat.FilePath) ?? string.Empty;
    public string ThreatName => Threat.ThreatName;
    public string When => Friendly.When(Threat.DetectedAtUtc);
    public string Source => string.IsNullOrEmpty(Threat.Source) ? "Scan" : Threat.Source;
    public string Details => Threat.Details;
    public string FullPath => Threat.FilePath;
    public bool IsLowConfidence => Threat.Confidence == ThreatConfidence.Low;
    public bool IsProtected => Threat.IsProtectedFile;
    public string StatusMessage => Threat.StatusMessage;
    public bool HasStatusMessage => !string.IsNullOrWhiteSpace(Threat.StatusMessage);

    public string KindText => Threat.DetectionKind switch
    {
        "ClamAV" => "Known malware (ClamAV)",
        "YARA" => "Matched your YARA rule",
        "Heuristic" => "Looks suspicious (low confidence)",
        _ => Threat.DetectionKind
    };

    public string StatusText => Threat.Status switch
    {
        ThreatStatus.Pending => "Waiting for your decision",
        ThreatStatus.Quarantined => "Quarantined",
        ThreatStatus.Allowed => "Allowed (marked safe)",
        ThreatStatus.Ignored => "Dismissed",
        ThreatStatus.QuarantineFailed => "Could not be quarantined",
        ThreatStatus.Restored => "Restored",
        _ => Threat.Status.ToString()
    };

    /// <summary>"Danger", "Warning", "Success" or "Neutral"; the views pick colors from it.</summary>
    public string Tone => Threat.Status switch
    {
        ThreatStatus.Pending or ThreatStatus.QuarantineFailed => IsLowConfidence ? "Warning" : "Danger",
        ThreatStatus.Quarantined => "Success",
        _ => "Neutral"
    };

    public bool CanAct => !_busy && Threat.Status is ThreatStatus.Pending or ThreatStatus.QuarantineFailed;

    public bool IsBusy
    {
        get => _busy;
        private set
        {
            if (SetProperty(ref _busy, value)) RefreshAll();
        }
    }

    public IAsyncRelayCommand QuarantineCommand { get; }
    public IAsyncRelayCommand AllowCommand { get; }
    public IRelayCommand IgnoreCommand { get; }
    public IRelayCommand OpenLocationCommand { get; }
    public IRelayCommand CopyPathCommand { get; }

    /// <summary>Raised after the user resolved this item (so lists can remove it).</summary>
    public event Action<ThreatItemViewModel>? Resolved;

    public async Task<bool> QuarantineAsync(bool confirmProtected)
    {
        if (!CanAct) return false;
        if (confirmProtected && IsProtected)
        {
            bool ok = await Dialogs.ConfirmAsync("Quarantine a protected file?",
                $"\"{FileName}\" is a Windows file, part of an installed program, or digitally signed.\n\n" +
                "Quarantining it could stop Windows or that program from working. Only continue if you are sure it is malicious. " +
                "You can restore it later from the Quarantine page.",
                "Quarantine anyway", dangerous: true);
            if (!ok) return false;
        }
        IsBusy = true;
        try
        {
            return await Task.Run(() => _host.Handler.QuarantineAsync(Threat));
        }
        finally
        {
            IsBusy = false;
            AfterAction();
        }
    }

    private async Task AllowAsync()
    {
        bool ok = await Dialogs.ConfirmAsync("Mark this file as safe?",
            $"AegisAV will stop warning you about \"{FileName}\".\n\nOnly do this if you trust where the file came from. " +
            "You can undo this in Settings → Allowed files.",
            "Yes, it's safe");
        if (!ok) return;
        IsBusy = true;
        try { await Task.Run(() => _host.Handler.AllowAlways(Threat)); }
        catch (Exception ex) { await Dialogs.InfoAsync("Couldn't allow the file", FriendlyErrors.Describe(ex)); }
        finally
        {
            IsBusy = false;
            AfterAction();
        }
    }

    private void Ignore()
    {
        _host.Handler.Ignore(Threat);
        AfterAction();
    }

    private void AfterAction()
    {
        RefreshAll();
        if (!Threat.NeedsAttention) Resolved?.Invoke(this);
    }

    public void RefreshAll()
    {
        OnPropertyChanged(string.Empty);
        QuarantineCommand.NotifyCanExecuteChanged();
        AllowCommand.NotifyCanExecuteChanged();
        IgnoreCommand.NotifyCanExecuteChanged();
    }
}
