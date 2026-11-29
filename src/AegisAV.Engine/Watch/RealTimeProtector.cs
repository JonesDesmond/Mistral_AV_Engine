using AegisAV.Engine.Audit;
using AegisAV.Engine.Quarantine;
using AegisAV.Engine.Scanning;
using AegisAV.Engine.Signatures;
using AegisAV.Engine.Yara;
using AegisAV.Shared.Models;

namespace AegisAV.Engine.Watch;

/// <summary>
/// Orchestrates the user-mode real-time guards: file-system watcher plus
/// WMI process monitor, both feeding the shared scanning engine.
/// </summary>
public sealed class RealTimeProtector : IDisposable
{
    private readonly Scanner _scanner;
    private readonly FileSystemGuard _fileGuard;
    private readonly ProcessMonitor _processMonitor;

    public event Action<ThreatInfo>? ThreatDetected;

    public bool FileSystemGuardActive => _fileGuard.IsActive;
    public bool ProcessMonitorActive => _processMonitor.IsRunning;
    public string? ProcessMonitorError => _processMonitor.LastError;

    public RealTimeProtector(SignatureDatabase db, QuarantineManager? quarantine = null, DetectionLog? log = null,
        IYaraEngine? yara = null, bool blockProcesses = true, ScannerOptions? guardOptions = null)
    {
        _scanner = new Scanner(db, yara, quarantine, log);
        _fileGuard = new FileSystemGuard(_scanner, guardOptions);
        _processMonitor = new ProcessMonitor(db, blockProcesses);

        _scanner.ThreatFound += t => ThreatDetected?.Invoke(t);
        _fileGuard.ThreatDetected += t => ThreatDetected?.Invoke(t);
        _processMonitor.ThreatDetected += t => ThreatDetected?.Invoke(t);
    }

    public void Start(bool includeProcessMonitor = true)
    {
        _fileGuard.Start();
        if (includeProcessMonitor)
            _processMonitor.Start(Environment.ProcessId);
    }

    public void Stop()
    {
        _fileGuard.Stop();
        _processMonitor.Stop();
    }

    public void Dispose()
    {
        Stop();
        _fileGuard.Dispose();
        _processMonitor.Dispose();
    }
}
