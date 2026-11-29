using System.Diagnostics;
using AegisAV.Engine.Audit;
using AegisAV.Engine.Crypto;
using AegisAV.Engine.Pe;
using AegisAV.Engine.Quarantine;
using AegisAV.Engine.Signatures;
using AegisAV.Engine.Watch;
using AegisAV.Engine.Yara;
using AegisAV.Shared.Models;

namespace AegisAV.Engine.Scanning;

public sealed class ScannerOptions
{
    public long MaxFileSizeBytes { get; set; } = 256L * 1024 * 1024;
    public int MaxPatternScanBytes { get; set; } = 64 * 1024 * 1024;
    public bool EnableHashSignatures { get; set; } = true;
    public bool EnableHeuristics { get; set; } = true;
    public bool EnableYara { get; set; } = true;
    public int HeuristicRiskThreshold { get; set; } = 6;
    public bool AutoQuarantine { get; set; } = true;
    public int MaxDegreeOfParallelism { get; set; } = Math.Max(1, Environment.ProcessorCount - 1);
    public int ThrottleDelayMs { get; set; }
    public List<string> Exclusions { get; } = new();

    public static ScannerOptions CreateDefault()
    {
        var opts = new ScannerOptions();
        opts.Exclusions.AddRange(new[]
        {
            "$recycle.bin", "system volume information", "pagefile.sys", "hiberfil.sys",
            "swapfile.sys", "\\windows\\winsxs", "\\windows\\servicing", "\\windows\\installer",
            "\\windows\\csc", "\\$windows.~bt", "\\$windows.~ws", "\\windows\\temp",
            "\\aegisav\\"
        });
        return opts;
    }
}

public sealed class ScanRequest
{
    public ScanMode Mode { get; set; }
    public List<string> CustomPaths { get; } = new();
    public ScannerOptions Options { get; set; } = ScannerOptions.CreateDefault();
}

public readonly record struct FileScanOutcome(long Bytes, bool Skipped, ThreatInfo? Threat);

public sealed class Scanner
{
    private static readonly string[] HashAlgorithms = { "SHA256", "SHA1", "MD5" };

    private readonly SignatureDatabase _db;
    private readonly IYaraEngine? _yara;
    private readonly QuarantineManager? _quarantine;
    private readonly DetectionLog? _log;

    public event Action<ScanProgress>? Progress;
    public event Action<ThreatInfo>? ThreatFound;

    public Scanner(SignatureDatabase db, IYaraEngine? yara = null, QuarantineManager? quarantine = null, DetectionLog? log = null)
    {
        _db = db;
        _yara = yara;
        _quarantine = quarantine;
        _log = log;
    }

    public async Task<ScanSummary> ScanAsync(ScanRequest request, IProgress<ScanProgress>? progress = null, CancellationToken ct = default)
    {
        var opts = request.Options;
        var summary = new ScanSummary { Mode = request.Mode, StartedUtc = DateTime.UtcNow };

        long filesScanned = 0, bytesScanned = 0, skipped = 0, threats = 0;
        var gate = new object();
        var lastReport = DateTime.MinValue;

        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Max(1, opts.MaxDegreeOfParallelism),
            CancellationToken = ct
        };

        await Parallel.ForEachAsync(EnumerateFiles(request, ct), parallelOptions, async (file, token) =>
        {
            if (opts.ThrottleDelayMs > 0)
                await Task.Delay(opts.ThrottleDelayMs, token).ConfigureAwait(false);

            var outcome = await ScanFileAsync(file, opts, token).ConfigureAwait(false);

            Interlocked.Add(ref bytesScanned, outcome.Bytes);
            if (outcome.Skipped) Interlocked.Increment(ref skipped);
            else Interlocked.Increment(ref filesScanned);
            if (outcome.Threat != null)
            {
                lock (gate) summary.Threats.Add(outcome.Threat);
                Interlocked.Increment(ref threats);
            }

            if (DateTime.UtcNow - lastReport > TimeSpan.FromMilliseconds(400))
            {
                lastReport = DateTime.UtcNow;
                Report(progress, request.Mode, file,
                    Interlocked.Read(ref filesScanned), Interlocked.Read(ref bytesScanned),
                    Interlocked.Read(ref threats), Interlocked.Read(ref skipped));
            }
        }).ConfigureAwait(false);

        summary.FinishedUtc = DateTime.UtcNow;
        summary.FilesScanned = Interlocked.Read(ref filesScanned);
        summary.BytesScanned = Interlocked.Read(ref bytesScanned);
        summary.FilesSkipped = Interlocked.Read(ref skipped);
        Report(progress, request.Mode, "(done)", summary.FilesScanned, summary.BytesScanned, threats, skipped);
        return summary;
    }

    private void Report(IProgress<ScanProgress>? progress, ScanMode mode, string currentFile,
        long files, long bytes, long threats, long skipped)
    {
        var p = new ScanProgress
        {
            Phase = mode.ToString(),
            CurrentFile = currentFile,
            FilesScanned = files,
            BytesScanned = bytes,
            ThreatsFound = threats,
            FilesSkipped = skipped
        };
        progress?.Report(p);
        Progress?.Invoke(p);
    }

    public async Task<FileScanOutcome> ScanFileAsync(string path, ScannerOptions opts, CancellationToken ct = default)
    {
        try
        {
            FileInfo fi;
            try
            {
                fi = new FileInfo(path);
                if (!fi.Exists) return new FileScanOutcome(0, true, null);
            }
            catch
            {
                return new FileScanOutcome(0, true, null);
            }
            if (fi.Length > opts.MaxFileSizeBytes) return new FileScanOutcome(0, true, null);

            var hashes = await FileHasher.ComputeAsync(path, ct).ConfigureAwait(false);

            if (opts.EnableHashSignatures)
            {
                foreach (var algo in HashAlgorithms)
                {
                    var hex = hashes.Lookup(algo);
                    if (hex != null && _db.MatchHash(algo, hex) is { } name)
                    {
                        var threat = await HandleThreatAsync(new ThreatInfo
                        {
                            ThreatName = name,
                            FilePath = path,
                            Sha256 = hashes.Sha256,
                            DetectionKind = "Signature",
                            Details = $"{algo} hash match"
                        }, opts, ct).ConfigureAwait(false);
                        return new FileScanOutcome(fi.Length, false, threat);
                    }
                }
            }

            int scanLen = (int)Math.Min(fi.Length, opts.MaxPatternScanBytes);
            byte[] buffer;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 1 << 20, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                buffer = new byte[scanLen];
                int off = 0, r;
                while (off < scanLen && (r = await fs.ReadAsync(buffer.AsMemory(off, scanLen - off), ct).ConfigureAwait(false)) > 0)
                    off += r;
                if (off < scanLen) Array.Resize(ref buffer, off);
            }

            if (opts.EnableHashSignatures)
            {
                foreach (var (name, _) in _db.MatchPatterns(buffer))
                {
                    var threat = await HandleThreatAsync(new ThreatInfo
                    {
                        ThreatName = name,
                        FilePath = path,
                        Sha256 = hashes.Sha256,
                        DetectionKind = "Signature",
                        Details = "Byte-sequence (hex) signature match"
                    }, opts, ct).ConfigureAwait(false);
                    return new FileScanOutcome(fi.Length, false, threat);
                }
            }

            if (opts.EnableYara && _yara != null && _yara.IsAvailable)
            {
                var matches = await _yara.ScanFileAsync(path, ct).ConfigureAwait(false);
                if (matches.Count > 0)
                {
                    var threat = await HandleThreatAsync(new ThreatInfo
                    {
                        ThreatName = "YARA." + matches[0],
                        FilePath = path,
                        Sha256 = hashes.Sha256,
                        DetectionKind = "Yara",
                        Details = "YARA rules matched: " + string.Join(", ", matches)
                    }, opts, ct).ConfigureAwait(false);
                    return new FileScanOutcome(fi.Length, false, threat);
                }
            }

            if (opts.EnableHeuristics && buffer.Length >= 2 && buffer[0] == (byte)'M' && buffer[1] == (byte)'Z')
            {
                var pe = PeAnalyzer.Analyze(buffer, Path.GetFileName(path));
                if (pe.IsPe && pe.RiskScore >= opts.HeuristicRiskThreshold)
                {
                    var threat = await HandleThreatAsync(new ThreatInfo
                    {
                        ThreatName = "Heur.PE.Suspicious",
                        FilePath = path,
                        Sha256 = hashes.Sha256,
                        DetectionKind = "Heuristic",
                        Details = string.Join("; ", pe.Flags)
                    }, opts, ct).ConfigureAwait(false);
                    return new FileScanOutcome(fi.Length, false, threat);
                }
            }

            return new FileScanOutcome(fi.Length, false, null);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            // locked, in-use or access-denied file
            return new FileScanOutcome(0, true, null);
        }
    }

    private async Task<ThreatInfo> HandleThreatAsync(ThreatInfo threat, ScannerOptions opts, CancellationToken ct)
    {
        threat.DetectedAtUtc = DateTime.UtcNow;
        if (opts.AutoQuarantine && _quarantine != null)
        {
            try
            {
                await _quarantine.QuarantineAsync(threat, ct).ConfigureAwait(false);
                threat.Quarantined = true;
            }
            catch
            {
                // quarantine failure must not stop the scan
            }
        }
        try { _log?.Add(threat); } catch { }
        ThreatFound?.Invoke(threat);
        return threat;
    }

    private IEnumerable<string> EnumerateFiles(ScanRequest request, CancellationToken ct)
    {
        var opts = request.Options;
        switch (request.Mode)
        {
            case ScanMode.Full:
                foreach (var drive in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed))
                {
                    ct.ThrowIfCancellationRequested();
                    foreach (var f in EnumerateSafe(drive.RootDirectory.FullName, opts, ct))
                        yield return f;
                }
                break;
            case ScanMode.Quick:
                foreach (var f in QuickTargets(opts, ct))
                    yield return f;
                break;
            case ScanMode.Custom:
                foreach (var p in request.CustomPaths)
                {
                    ct.ThrowIfCancellationRequested();
                    if (File.Exists(p))
                    {
                        if (!IsExcluded(p, opts)) yield return p;
                    }
                    else if (Directory.Exists(p))
                    {
                        foreach (var f in EnumerateSafe(p, opts, ct))
                            yield return f;
                    }
                }
                break;
        }
    }

    private IEnumerable<string> QuickTargets(ScannerOptions opts, CancellationToken ct)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var proc in Process.GetProcesses())
        {
            ct.ThrowIfCancellationRequested();
            string? path = null;
            try { path = proc.MainModule?.FileName; } catch { }
            if (path != null && File.Exists(path) && seen.Add(path) && !IsExcluded(path, opts))
                yield return path;
        }

        foreach (var entry in PersistenceScanner.Audit())
        {
            ct.ThrowIfCancellationRequested();
            var candidate = PersistenceScanner.ExtractExecutablePath(entry.Command);
            if (candidate != null && File.Exists(candidate) && seen.Add(candidate) && !IsExcluded(candidate, opts))
                yield return candidate;
        }

        foreach (var dir in FileSystemGuard.DefaultWatchedDirectories())
        {
            ct.ThrowIfCancellationRequested();
            if (Directory.Exists(dir))
            {
                foreach (var f in EnumerateSafe(dir, opts, ct))
                    yield return f;
            }
        }
    }

    private static IEnumerable<string> EnumerateSafe(string root, ScannerOptions opts, CancellationToken ct)
    {
        var pending = new Stack<string>();
        pending.Push(root);
        while (pending.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var dir = pending.Pop();
            string[] files;
            string[] dirs;
            try
            {
                files = Directory.GetFiles(dir);
                dirs = Directory.GetDirectories(dir);
            }
            catch
            {
                continue;
            }
            foreach (var f in files)
                if (!IsExcluded(f, opts))
                    yield return f;
            foreach (var d in dirs)
                if (!IsExcluded(d + Path.DirectorySeparatorChar, opts))
                    pending.Push(d);
        }
    }

    private static bool IsExcluded(string path, ScannerOptions opts)
    {
        var lower = path.ToLowerInvariant();
        foreach (var ex in opts.Exclusions)
            if (lower.Contains(ex)) return true;
        return false;
    }
}
