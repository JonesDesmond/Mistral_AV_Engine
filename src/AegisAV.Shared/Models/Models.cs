namespace AegisAV.Shared.Models;

public enum ScanMode
{
    Quick,
    Full,
    Custom
}

public sealed class ThreatInfo
{
    public string ThreatName { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;
    public string DetectionKind { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
    public DateTime DetectedAtUtc { get; set; } = DateTime.UtcNow;
    public bool Quarantined { get; set; }
}

public sealed class ScanProgress
{
    public string Phase { get; set; } = string.Empty;
    public string CurrentFile { get; set; } = string.Empty;
    public long FilesScanned { get; set; }
    public long BytesScanned { get; set; }
    public long ThreatsFound { get; set; }
    public long FilesSkipped { get; set; }
    public double Percent { get; set; }
}

public sealed class ScanSummary
{
    public ScanMode Mode { get; set; }
    public DateTime StartedUtc { get; set; }
    public DateTime FinishedUtc { get; set; }
    public long FilesScanned { get; set; }
    public long BytesScanned { get; set; }
    public long FilesSkipped { get; set; }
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

public sealed class DatabaseStatus
{
    public string DatabaseDirectory { get; set; } = string.Empty;
    public DateTime? LastUpdatedUtc { get; set; }
    public long SignatureCount { get; set; }
    public string MainVersion { get; set; } = string.Empty;
    public string DailyVersion { get; set; } = string.Empty;
    public IReadOnlyList<string> Files { get; set; } = Array.Empty<string>();
}

public sealed class UpdateProgress
{
    public string FileName { get; set; } = string.Empty;
    public long BytesReceived { get; set; }
    public long? TotalBytes { get; set; }
    public double Percent { get; set; }
    public string Phase { get; set; } = string.Empty;
}

public sealed class UpdateResult
{
    public bool Success { get; set; }
    public List<string> DownloadedFiles { get; set; } = new();
    public List<string> ExtractedFiles { get; set; } = new();
    public string Message { get; set; } = string.Empty;
    public DateTime? CompletedUtc { get; set; }
}

public sealed class PersistenceEntry
{
    public string Location { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Command { get; set; } = string.Empty;
    public string Note { get; set; } = string.Empty;
}
