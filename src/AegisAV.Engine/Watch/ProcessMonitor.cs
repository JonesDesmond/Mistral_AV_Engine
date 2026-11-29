using System.Diagnostics;
using System.Management;
using AegisAV.Engine.Crypto;
using AegisAV.Engine.Signatures;
using AegisAV.Shared.Models;

namespace AegisAV.Engine.Watch;

/// <summary>
/// Watches process creation via WMI Win32_ProcessStartTrace, hashes each new
/// process executable and terminates it when it matches a known-bad hash.
/// Requires an elevated (admin) session.
/// </summary>
public sealed class ProcessMonitor : IDisposable
{
    private static readonly string[] HashAlgorithms = { "SHA256", "SHA1", "MD5" };

    private readonly SignatureDatabase _db;
    private readonly bool _blockMode;
    private ManagementEventWatcher? _watcher;

    public event Action<ThreatInfo>? ThreatDetected;
    public bool IsRunning { get; private set; }
    public string? LastError { get; private set; }

    public ProcessMonitor(SignatureDatabase db, bool blockMode = true)
    {
        _db = db;
        _blockMode = blockMode;
    }

    public void Start(int selfProcessId)
    {
        try
        {
            var query = new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace");
            _watcher = new ManagementEventWatcher(query);
            _watcher.EventArrived += (s, e) => HandleStart(e, selfProcessId);
            _watcher.Start();
            IsRunning = true;
            LastError = null;
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            IsRunning = false;
        }
    }

    private void HandleStart(EventArrivedEventArgs e, int selfProcessId)
    {
        try
        {
            var pid = Convert.ToInt32(e.NewEvent["ProcessID"]);
            if (pid == selfProcessId || pid <= 4) return;

            using var searcher = new ManagementObjectSearcher(
                $"SELECT ExecutablePath, CommandLine FROM Win32_Process WHERE ProcessId = {pid}");
            foreach (ManagementObject mo in searcher.Get())
            {
                var path = mo["ExecutablePath"]?.ToString();
                var cmd = mo["CommandLine"]?.ToString() ?? string.Empty;
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) continue;

                var hashes = FileHasher.ComputeAsync(path).GetAwaiter().GetResult();
                foreach (var algo in HashAlgorithms)
                {
                    var hex = hashes.Lookup(algo);
                    if (hex != null && _db.MatchHash(algo, hex) is { } name)
                    {
                        var threat = new ThreatInfo
                        {
                            ThreatName = name,
                            FilePath = path,
                            Sha256 = hashes.Sha256,
                            DetectionKind = "Signature",
                            Details = $"Malicious process launch: {cmd}",
                            DetectedAtUtc = DateTime.UtcNow
                        };
                        if (_blockMode)
                        {
                            try
                            {
                                Process.GetProcessById(pid).Kill(entireProcessTree: true);
                                threat.Details += " [process terminated]";
                            }
                            catch
                            {
                                threat.Details += " [termination failed]";
                            }
                        }
                        ThreatDetected?.Invoke(threat);
                        return;
                    }
                }
            }
        }
        catch
        {
            // process may have exited already: ignore
        }
    }

    public void Stop()
    {
        try { _watcher?.Stop(); } catch { }
        IsRunning = false;
    }

    public void Dispose()
    {
        Stop();
        try { _watcher?.Dispose(); } catch { }
    }
}
