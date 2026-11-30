using AegisAV.Shared.Models;

namespace AegisAV.Shared.Ipc;

/// <summary>
/// JSON-lines message exchanged between the app and the background service.
/// App -> service: ping, subscribe, setShield, reloadSettings, reloadEngine.
/// Service -> app: pong, status, threat.
/// </summary>
public sealed class PipeMessage
{
    public string Type { get; set; } = string.Empty;
    public bool Enabled { get; set; }
    public string? Text { get; set; }
    public ThreatInfo? Threat { get; set; }
    public ServiceStatus? Status { get; set; }
}
