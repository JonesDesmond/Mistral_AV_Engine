using System.Threading.Channels;
using AegisAV.Engine.Scanning;
using AegisAV.Shared;

namespace AegisAV.Engine.Watch;

/// <summary>
/// Watches high-risk folders and scans new or changed files after they settle.
/// Can be stopped and started any number of times (each start gets a fresh queue and token).
/// </summary>
public sealed class FileSystemGuard : IDisposable
{
    private static readonly TimeSpan Debounce = TimeSpan.FromMilliseconds(1500);

    private readonly Func<string, CancellationToken, Task> _scanFile;
    private readonly Func<ScanPolicy> _policy;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly object _gate = new();
    private Channel<string>? _queue;
    /// <summary>Paths that arrived while the bounded queue was full; never dropped, so a flood of file events cannot evict a malicious file's event.</summary>
    private HashSet<string>? _overflow;
    private CancellationTokenSource? _cts;
    private Task? _consumer;

    public bool IsActive
    {
        get
        {
            lock (_gate) return _watchers.Count > 0 && _cts is { IsCancellationRequested: false } && _consumer is { IsCompleted: false };
        }
    }

    public IReadOnlyList<string> WatchedDirectories
    {
        get
        {
            lock (_gate) return _watchers.Select(w => w.Path).ToList();
        }
    }

    public FileSystemGuard(Func<string, CancellationToken, Task> scanFile, Func<ScanPolicy> policy)
    {
        _scanFile = scanFile;
        _policy = policy;
    }

    public void Start(IEnumerable<string> directories)
    {
        Stop();
        lock (_gate)
        {
            _cts = new CancellationTokenSource();
            _queue = Channel.CreateBounded<string>(new BoundedChannelOptions(50_000) { FullMode = BoundedChannelFullMode.Wait });
            _overflow = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var dir in directories)
            {
                var watcher = CreateWatcher(dir);
                if (watcher != null) _watchers.Add(watcher);
            }
            var token = _cts.Token;
            var queue = _queue;
            _consumer = Task.Run(() => ConsumeAsync(queue, token));
            DebugLog.Write("RealTime", $"watching {_watchers.Count} folder(s): {string.Join("; ", _watchers.Select(w => w.Path))}");
        }
    }

    private FileSystemWatcher? CreateWatcher(string dir)
    {
        try
        {
            var watcher = new FileSystemWatcher(dir)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime,
                InternalBufferSize = 64 * 1024
            };
            watcher.Created += OnFsEvent;
            watcher.Changed += OnFsEvent;
            watcher.Renamed += (_, e) => Enqueue(e.FullPath);
            watcher.Error += (_, e) => OnWatcherError(watcher, e.GetException());
            watcher.EnableRaisingEvents = true;
            return watcher;
        }
        catch (Exception ex)
        {
            DebugLog.Write("RealTime", $"cannot watch {dir}: {ex.Message}");
            return null;
        }
    }

    /// <summary>Buffer overflow or the folder was removed: recreate the watcher instead of silently going blind.</summary>
    private void OnWatcherError(FileSystemWatcher watcher, Exception ex)
    {
        DebugLog.Write("RealTime", $"watcher error on {watcher.Path}: {ex.Message}; restarting it");
        lock (_gate)
        {
            if (_cts is null or { IsCancellationRequested: true }) return;
            var idx = _watchers.IndexOf(watcher);
            if (idx < 0) return;
            try { watcher.EnableRaisingEvents = false; watcher.Dispose(); } catch { }
            var replacement = Directory.Exists(watcher.Path) ? CreateWatcher(watcher.Path) : null;
            if (replacement != null) _watchers[idx] = replacement;
            else _watchers.RemoveAt(idx);
        }
    }

    public void Stop()
    {
        Task? consumer;
        lock (_gate)
        {
            foreach (var w in _watchers)
            {
                try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
            }
            _watchers.Clear();
            try { _cts?.Cancel(); } catch { }
            _queue?.Writer.TryComplete();
            _overflow?.Clear();
            consumer = _consumer;
            _consumer = null;
        }
        try { consumer?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        lock (_gate)
        {
            _cts?.Dispose();
            _cts = null;
            _queue = null;
        }
    }

    private void OnFsEvent(object sender, FileSystemEventArgs e) => Enqueue(e.FullPath);

    private void Enqueue(string path)
    {
        var q = _queue;
        if (q == null) return;
        if (!q.Writer.TryWrite(path))
        {
            // queue full: keep the path in the overflow set instead of dropping it
            lock (_gate) _overflow?.Add(path);
        }
    }

    private async Task ConsumeAsync(Channel<string> queue, CancellationToken ct)
    {
        var lastSeen = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        using var slots = new SemaphoreSlim(2);
        var running = new List<Task>();
        while (!ct.IsCancellationRequested)
        {
            try
            {
                List<string>? extra = null;
                lock (_gate)
                {
                    if (_overflow is { Count: > 0 })
                    {
                        extra = _overflow.ToList();
                        _overflow.Clear();
                    }
                }
                if (extra != null)
                    foreach (var p in extra) lastSeen[p] = DateTime.UtcNow;

                while (queue.Reader.TryRead(out var path))
                    lastSeen[path] = DateTime.UtcNow;

                var now = DateTime.UtcNow;
                var policy = _policy();
                foreach (var due in lastSeen.Where(kv => now - kv.Value > Debounce).Select(kv => kv.Key).ToList())
                {
                    lastSeen.Remove(due);
                    if (policy.IsExcluded(due) || !File.Exists(due)) continue;
                    await slots.WaitAsync(ct).ConfigureAwait(false);
                    running.Add(Task.Run(async () =>
                    {
                        try { await _scanFile(due, ct).ConfigureAwait(false); }
                        catch (OperationCanceledException) { }
                        catch (Exception ex) { DebugLog.Write("RealTime", $"scan failed for {due}: {ex.Message}"); }
                        finally { slots.Release(); }
                    }, CancellationToken.None));
                }
                running.RemoveAll(t => t.IsCompleted);
                await Task.Delay(250, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                DebugLog.Write("RealTime", "guard loop error: " + ex.Message);
                try { await Task.Delay(1000, ct).ConfigureAwait(false); } catch { break; }
            }
        }
        try { await Task.WhenAll(running).ConfigureAwait(false); } catch { }
    }

    public void Dispose() => Stop();
}
