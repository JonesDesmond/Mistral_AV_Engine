using AegisAV.Engine.Scanning;
using AegisAV.Shared.Models;

namespace AegisAV.Engine.Watch;

/// <summary>
/// Real-time protection: folder watcher + new-process monitor, both using the shared
/// scanner. Restartable; reports what is actually running.
/// </summary>
public sealed class RealTimeProtector : IDisposable
{
    private readonly FileSystemGuard _fileGuard;
    private readonly ProcessMonitor _processMonitor;

    public const string SourceName = "Real-time protection";

    public bool Enabled { get; private set; }
    public bool FileGuardActive => _fileGuard.IsActive;
    public int WatchedFolderCount => _fileGuard.WatchedDirectories.Count;
    public bool ProcessMonitorActive => _processMonitor.IsRunning;
    public string? ProcessMonitorError => _processMonitor.LastError;

    public RealTimeProtector(Func<Scanner> scanner, Func<ScannerOptions> options, Func<ScanPolicy> policy)
    {
        Task<ThreatInfo?> Scan(string path, CancellationToken ct) =>
            scanner().ScanSingleFileAsync(path, options(), SourceName, ct);

        _fileGuard = new FileSystemGuard((p, ct) => Scan(p, ct), policy);
        _processMonitor = new ProcessMonitor(Scan);
    }

    public void Start(bool includeProcessMonitor = true)
    {
        _fileGuard.Start(UserLocations.HighRiskFolders());
        if (includeProcessMonitor) _processMonitor.Start();
        Enabled = true;
    }

    public void Stop()
    {
        _fileGuard.Stop();
        _processMonitor.Stop();
        Enabled = false;
    }

    /// <summary>Plain-language problem description, or null when everything that should run is running.</summary>
    public string? Problem
    {
        get
        {
            if (!Enabled) return null;
            if (!FileGuardActive) return "Real-time protection could not watch any folders.";
            return null;
        }
    }

    public ServiceStatus FillStatus(ServiceStatus status)
    {
        status.ShieldEnabled = Enabled;
        status.ShieldActive = Enabled && FileGuardActive;
        status.WatchedFolders = WatchedFolderCount;
        status.ShieldProblem = Problem;
        return status;
    }

    public void Dispose()
    {
        Stop();
        _fileGuard.Dispose();
        _processMonitor.Dispose();
    }
}
