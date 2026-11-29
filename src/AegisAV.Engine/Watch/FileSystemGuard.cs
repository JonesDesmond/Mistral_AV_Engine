using System.Threading.Channels;
using AegisAV.Engine.Scanning;
using AegisAV.Shared.Models;

namespace AegisAV.Engine.Watch;

/// <summary>
/// Watches high-risk directories with FileSystemWatcher (ReadDirectoryChangesW
/// under the hood) and scans newly created/modified files automatically.
/// </summary>
public sealed class FileSystemGuard : IDisposable
{
    private static readonly TimeSpan Debounce = TimeSpan.FromMilliseconds(750);

    private readonly Scanner _scanner;
    private readonly ScannerOptions _opts;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly Channel<string> _queue = Channel.CreateUnbounded<string>();
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _scanSlots = new(2);
    private Task? _consumer;

    public event Action<ThreatInfo>? ThreatDetected;
    public bool IsActive => _watchers.Count > 0 && !_cts.IsCancellationRequested;
    public IReadOnlyList<string> WatchedDirectories => _watchers.Select(w => w.Path).ToList();

    public FileSystemGuard(Scanner scanner, ScannerOptions? options = null)
    {
        _scanner = scanner;
        _opts = options ?? ScannerOptions.CreateDefault();
        _scanner.ThreatFound += t => ThreatDetected?.Invoke(t);
    }

    public static IReadOnlyList<string> DefaultWatchedDirectories()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

        var candidates = new List<string>
        {
            Path.Combine(home, "Downloads"),
            Path.Combine(home, "Desktop"),
            Path.GetTempPath(),
            Path.Combine(localAppData, "Temp"),
            Path.Combine(appData, @"Microsoft\Windows\Start Menu\Programs\Startup"),
            Path.Combine(programData, @"Microsoft\Windows\Start Menu\Programs\Startup")
        };
        return candidates.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public void Start(IEnumerable<string>? directories = null)
    {
        StopWatchers();
        foreach (var dir in directories ?? DefaultWatchedDirectories())
        {
            try
            {
                var watcher = new FileSystemWatcher(dir)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName |
                                   NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime,
                    InternalBufferSize = 1024 * 1024,
                    EnableRaisingEvents = true
                };
                watcher.Created += OnFsEvent;
                watcher.Changed += OnFsEvent;
                watcher.Renamed += OnRenamed;
                _watchers.Add(watcher);
            }
            catch
            {
                // directory vanished or access denied: skip it
            }
        }
        _consumer = Task.Run(ConsumeAsync);
    }

    public void Stop()
    {
        StopWatchers();
        try { _cts.Cancel(); } catch { }
    }

    private void StopWatchers()
    {
        foreach (var w in _watchers)
        {
            try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
        }
        _watchers.Clear();
    }

    private void OnFsEvent(object sender, FileSystemEventArgs e) => _queue.Writer.TryWrite(e.FullPath);

    private void OnRenamed(object sender, RenamedEventArgs e) => _queue.Writer.TryWrite(e.FullPath);

    private async Task ConsumeAsync()
    {
        var lastSeen = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                if (await _queue.Reader.WaitToReadAsync(_cts.Token).ConfigureAwait(false))
                {
                    while (_queue.Reader.TryRead(out var path))
                        lastSeen[path] = DateTime.UtcNow;
                }

                var now = DateTime.UtcNow;
                foreach (var due in lastSeen.Where(kv => now - kv.Value > Debounce).Select(kv => kv.Key).ToList())
                {
                    lastSeen.Remove(due);
                    _ = ScanOneAsync(due);
                }

                await Task.Delay(200).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                await Task.Delay(500).ConfigureAwait(false);
            }
        }
    }

    private async Task ScanOneAsync(string path)
    {
        await _scanSlots.WaitAsync().ConfigureAwait(false);
        try
        {
            if (File.Exists(path))
                await _scanner.ScanFileAsync(path, _opts, CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // single file failure must not stop the guard
        }
        finally
        {
            _scanSlots.Release();
        }
    }

    public void Dispose()
    {
        Stop();
        _cts.Dispose();
        _scanSlots.Dispose();
        _queue.Writer.TryComplete();
    }
}
