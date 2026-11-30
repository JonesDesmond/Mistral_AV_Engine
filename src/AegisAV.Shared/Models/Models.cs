using System.Text.Json.Serialization;

namespace AegisAV.Shared.Models;

public enum ScanMode
{
    Quick,
    Full,
    Custom
}

/// <summary>How sure we are that a detection is really malware.</summary>
public enum ThreatConfidence
{
    /// <summary>ClamAV signature or user YARA rule match.</summary>
    High,
    /// <summary>Built-in heuristic guess: never acted on automatically.</summary>
    Low
}

public enum ThreatStatus
{
    /// <summary>Found, waiting for the user to decide.</summary>
    Pending,
    Quarantined,
    /// <summary>User said the file is safe; it is on the allow list.</summary>
    Allowed,
    /// <summary>User dismissed this detection once (not allow-listed).</summary>
    Ignored,
    /// <summary>Quarantine was attempted but the original file could not be removed.</summary>
    QuarantineFailed,
    Restored
}

public sealed class ThreatInfo
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string ThreatName { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;
    /// <summary>"ClamAV", "YARA" or "Heuristic".</summary>
    public string DetectionKind { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
    public DateTime DetectedAtUtc { get; set; } = DateTime.UtcNow;
    public ThreatConfidence Confidence { get; set; } = ThreatConfidence.High;
    public ThreatStatus Status { get; set; } = ThreatStatus.Pending;
    /// <summary>Windows/Program Files location or validly signed file: needs explicit confirmation before quarantine.</summary>
    public bool IsProtectedFile { get; set; }
    /// <summary>Where the detection came from: "Quick scan", "Real-time protection", ...</summary>
    public string Source { get; set; } = string.Empty;
    /// <summary>Friendly explanation of the last action result (e.g. why quarantine failed).</summary>
    public string StatusMessage { get; set; } = string.Empty;

    [JsonIgnore]
    public bool Quarantined => Status == ThreatStatus.Quarantined;

    [JsonIgnore]
    public bool NeedsAttention => Status is ThreatStatus.Pending or ThreatStatus.QuarantineFailed;
}

public sealed class ScanProgress
{
    public string Phase { get; set; } = string.Empty;
    public string CurrentFile { get; set; } = string.Empty;
    public long FilesScanned { get; set; }
    /// <summary>Files found so far by the directory walk.</summary>
    public long FilesDiscovered { get; set; }
    /// <summary>True once the directory walk is finished, so <see cref="Percent"/> is meaningful.</summary>
    public bool EnumerationComplete { get; set; }
    public long BytesScanned { get; set; }
    public long ThreatsFound { get; set; }
    public long FilesSkipped { get; set; }
    public double Percent { get; set; }
    public TimeSpan? Remaining { get; set; }
    public TimeSpan Elapsed { get; set; }
    public bool IsPaused { get; set; }
}

public sealed class ScanSummary
{
    public ScanMode Mode { get; set; }
    public string Source { get; set; } = string.Empty;
    public DateTime StartedUtc { get; set; }
    public DateTime FinishedUtc { get; set; }
    public long FilesScanned { get; set; }
    public long BytesScanned { get; set; }
    public long FilesSkipped { get; set; }
    public bool Cancelled { get; set; }
    /// <summary>Why files were skipped, e.g. "In use by another program" -> 12.</summary>
    public Dictionary<string, long> SkipReasons { get; set; } = new();
    public List<ThreatInfo> Threats { get; set; } = new();
}

public sealed class QuarantineRecord
{
    public string Id { get; set; } = string.Empty;
    public string OriginalPath { get; set; } = string.Empty;
    public string ThreatName { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public DateTime DetectedAtUtc { get; set; }
    public string QuarantineFileName { get; set; } = string.Empty;
    public bool Restored { get; set; }
}

public sealed class DefinitionsInfo
{
    public uint MainVersion { get; set; }
    public uint DailyVersion { get; set; }
    public uint BytecodeVersion { get; set; }
    public long SignatureCount { get; set; }
    /// <summary>Build time of the newest database file.</summary>
    public DateTime? NewestBuildUtc { get; set; }
    public bool Present => MainVersion > 0 && DailyVersion > 0;
}

public sealed class UpdateProgress
{
    public string Phase { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    /// <summary>0-100, or null when unknown (indeterminate progress).</summary>
    public double? Percent { get; set; }
}

public sealed class UpdateResult
{
    public bool Success { get; set; }
    public bool AlreadyUpToDate { get; set; }
    /// <summary>Short, friendly message for the UI.</summary>
    public string Message { get; set; } = string.Empty;
    /// <summary>Raw tool output for the debug log.</summary>
    public string Details { get; set; } = string.Empty;
    public DateTime CompletedUtc { get; set; } = DateTime.UtcNow;
}

public enum EngineState
{
    Unknown,
    /// <summary>ClamAV files (clamd.exe / freshclam.exe) were not found.</summary>
    NotInstalled,
    /// <summary>ClamAV is there but no virus definitions have been downloaded yet.</summary>
    NoDefinitions,
    Starting,
    Ready,
    Failed
}

/// <summary>Real state of the background service, sent over the pipe.</summary>
public sealed class ServiceStatus
{
    public bool ShieldEnabled { get; set; }
    public bool ShieldActive { get; set; }
    public int WatchedFolders { get; set; }
    public string? ShieldProblem { get; set; }
    public EngineState EngineState { get; set; }
    public string EngineMessage { get; set; } = string.Empty;
}

public enum AllowKind
{
    /// <summary>Exact file content (SHA-256): stays allowed if the file is moved, not if it changes.</summary>
    Hash,
    /// <summary>A file or folder path: everything under it is skipped.</summary>
    Path
}

public sealed class AllowListEntry
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public AllowKind Kind { get; set; }
    public string Value { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public DateTime AddedUtc { get; set; } = DateTime.UtcNow;
}

public sealed class PersistenceEntry
{
    public string Location { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Command { get; set; } = string.Empty;
    public string Note { get; set; } = string.Empty;
}
