using System.Diagnostics;
using System.Management;
using AegisAV.Shared;
using AegisAV.Shared.Models;

namespace AegisAV.Engine.Watch;

/// <summary>
/// Watches process creation (WMI Win32_ProcessStartTrace, needs administrator rights),
/// scans each new program with the same engine as everything else and stops it when it is
/// a confirmed (high-confidence) threat that isn't a protected/signed system file.
/// </summary>
public sealed class ProcessMonitor : IDisposable
{
    private readonly Func<string, CancellationToken, Task<ThreatInfo?>> _scanFile;
    private ManagementEventWatcher? _watcher;
    private CancellationTokenSource? _cts;

    public bool IsRunning { get; private set; }
    public string? LastError { get; private set; }

    public ProcessMonitor(Func<string, CancellationToken, Task<ThreatInfo?>> scanFile)
    {
        _scanFile = scanFile;
    }

    public void Start()
    {
        Stop();
        try
        {
            _cts = new CancellationTokenSource();
            _watcher = new ManagementEventWatcher(new WqlEventQuery("SELECT ProcessID FROM Win32_ProcessStartTrace"));
            _watcher.EventArrived += (_, e) =>
            {
                var token = _cts?.Token ?? CancellationToken.None;
                _ = Task.Run(() => HandleStartAsync(e, token));
            };
            _watcher.Start();
            IsRunning = true;
            LastError = null;
        }
        catch (Exception ex)
        {
            LastError = ex is UnauthorizedAccessException or ManagementException
                ? "Watching new programs needs administrator rights (install the AegisAV service)."
                : ex.Message;
            IsRunning = false;
            DebugLog.Write("RealTime", "process monitor unavailable: " + ex.Message);
        }
    }

    private async Task HandleStartAsync(EventArrivedEventArgs e, CancellationToken ct)
    {
        try
        {
            var pid = Convert.ToInt32(e.NewEvent["ProcessID"]);
            if (pid == Environment.ProcessId || pid <= 4) return;

            string? path;
            try
            {
                using var proc = Process.GetProcessById(pid);
                path = proc.MainModule?.FileName;
            }
            catch
            {
                return; // already exited or not accessible
            }
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;

            var threat = await _scanFile(path, ct).ConfigureAwait(false);
            if (threat is { Confidence: ThreatConfidence.High, IsProtectedFile: false })
            {
                try
                {
                    using var proc = Process.GetProcessById(pid);
                    // the PID may have been recycled or the image replaced since the scan:
                    // only kill when the process still runs the exact file that was scanned
                    string? currentPath = null;
                    try { currentPath = proc.MainModule?.FileName; } catch { }
                    if (!string.Equals(currentPath, path, StringComparison.OrdinalIgnoreCase))
                    {
                        DebugLog.Write("RealTime", $"not stopping pid {pid}: it no longer runs {path} (now {currentPath ?? "unknown"})");
                        return;
                    }
                    proc.Kill(entireProcessTree: true);
                    DebugLog.Write("RealTime", $"stopped malicious process {pid} {path} ({threat.ThreatName})");
                }
                catch (Exception ex)
                {
                    DebugLog.Write("RealTime", $"could not stop process {pid}: {ex.Message}");
                }
            }
        }
        catch (Exception ex)
        {
            DebugLog.Write("RealTime", "process check failed: " + ex.Message);
        }
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _watcher?.Stop(); } catch { }
        try { _watcher?.Dispose(); } catch { }
        _watcher = null;
        _cts?.Dispose();
        _cts = null;
        IsRunning = false;
    }

    public void Dispose() => Stop();
}
