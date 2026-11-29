using AegisAV.Shared.Models;

namespace AegisAV.Shared.Ipc;

public sealed class PipeMessage
{
    public string Type { get; set; } = string.Empty;
    public bool Enabled { get; set; }
    public string? Mode { get; set; }
    public string? Text { get; set; }
    public ThreatInfo? Threat { get; set; }
    public ScanProgress? Progress { get; set; }
}
