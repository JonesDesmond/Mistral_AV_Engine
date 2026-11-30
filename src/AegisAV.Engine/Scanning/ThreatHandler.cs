using AegisAV.Engine.Audit;
using AegisAV.Engine.Crypto;
using AegisAV.Engine.Quarantine;
using AegisAV.Engine.Trust;
using AegisAV.Shared;
using AegisAV.Shared.Models;

namespace AegisAV.Engine.Scanning;

/// <summary>
/// The single place where detections are turned into actions. Safety rules:
///  - allow-listed files are never reported;
///  - only high-confidence detections are ever quarantined automatically, and only when
///    the user enabled auto-quarantine;
///  - files under Windows / Program Files or with a valid signature are never quarantined
///    automatically: they wait for the user's explicit confirmation;
///  - "Quarantined" is only reported once the original file is really gone.
/// </summary>
public sealed class ThreatHandler
{
    private readonly QuarantineManager _quarantine;
    private readonly DetectionLog _log;
    private readonly AllowList _allow;

    public event Action<ThreatInfo>? ThreatFound;
    public event Action<ThreatInfo>? ThreatUpdated;

    public QuarantineManager Quarantine => _quarantine;
    public DetectionLog Log => _log;
    public AllowList Allow => _allow;

    public ThreatHandler(QuarantineManager quarantine, DetectionLog log, AllowList allow)
    {
        _quarantine = quarantine;
        _log = log;
        _allow = allow;
    }

    /// <returns>The recorded threat, or null when the file is on the allow list.</returns>
    public async Task<ThreatInfo?> HandleAsync(ThreatInfo threat, bool autoQuarantine, CancellationToken ct)
    {
        threat.DetectedAtUtc = DateTime.UtcNow;
        if (string.IsNullOrEmpty(threat.Sha256))
        {
            try { threat.Sha256 = await FileHasher.Sha256Async(threat.FilePath, ct).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException) { threat.Sha256 = string.Empty; }
        }

        if (_allow.IsAllowed(threat.FilePath, threat.Sha256))
        {
            DebugLog.Write("Threat", $"allowed by user, not reported: {threat.ThreatName} {threat.FilePath}");
            return null;
        }

        threat.IsProtectedFile = ProtectedFilePolicy.IsProtected(threat.FilePath);
        threat.Status = ThreatStatus.Pending;

        if (autoQuarantine && threat.Confidence == ThreatConfidence.High && !threat.IsProtectedFile)
            await TryQuarantineAsync(threat, ct).ConfigureAwait(false);
        else if (threat.IsProtectedFile)
            threat.StatusMessage = "This is a Windows, installed-program or signed file. Removing it could break something, so AegisAV is waiting for your decision.";
        else if (threat.Confidence == ThreatConfidence.Low)
            threat.StatusMessage = "Low-confidence warning from AegisAV's own heuristics. It may be a false alarm.";

        DebugLog.Write("Threat", $"{threat.ThreatName} | {threat.FilePath} | {threat.DetectionKind} | {threat.Confidence} | {threat.Status} | protected={threat.IsProtectedFile} | {threat.Details}");
        try { _log.Add(threat); } catch (Exception ex) { DebugLog.Error("Threat", "history write failed", ex); }
        ThreatFound?.Invoke(threat);
        return threat;
    }

    /// <summary>User-confirmed quarantine (also used for protected files after confirmation).</summary>
    public async Task<bool> QuarantineAsync(ThreatInfo threat, CancellationToken ct = default)
    {
        bool ok = await TryQuarantineAsync(threat, ct).ConfigureAwait(false);
        Save(threat);
        return ok;
    }

    private async Task<bool> TryQuarantineAsync(ThreatInfo threat, CancellationToken ct)
    {
        if (!File.Exists(threat.FilePath))
        {
            threat.Status = ThreatStatus.Ignored;
            threat.StatusMessage = "The file no longer exists.";
            return false;
        }
        try
        {
            await _quarantine.QuarantineAsync(threat, ct).ConfigureAwait(false);
            threat.Status = ThreatStatus.Quarantined;
            threat.StatusMessage = "Moved to quarantine. You can restore it from the Quarantine page.";
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            DebugLog.Error("Quarantine", threat.FilePath, ex);
            threat.Status = ThreatStatus.QuarantineFailed;
            threat.StatusMessage = FriendlyErrors.Describe(ex);
            return false;
        }
    }

    /// <summary>"This file is safe": allow-list it so it is never reported again.</summary>
    public void AllowAlways(ThreatInfo threat)
    {
        if (!string.IsNullOrEmpty(threat.Sha256))
            _allow.AddHash(threat.Sha256, $"{Path.GetFileName(threat.FilePath)} ({threat.ThreatName})");
        else
            _allow.AddPath(threat.FilePath);
        threat.Status = ThreatStatus.Allowed;
        threat.StatusMessage = "Marked as safe. AegisAV will not warn about this file again.";
        Save(threat);
    }

    /// <summary>Dismiss this time only.</summary>
    public void Ignore(ThreatInfo threat)
    {
        threat.Status = ThreatStatus.Ignored;
        threat.StatusMessage = "Dismissed.";
        Save(threat);
    }

    private void Save(ThreatInfo threat)
    {
        try { _log.UpdateStatus(threat.Id, threat.Status, threat.StatusMessage); }
        catch (Exception ex) { DebugLog.Error("Threat", "history update failed", ex); }
        ThreatUpdated?.Invoke(threat);
    }
}
