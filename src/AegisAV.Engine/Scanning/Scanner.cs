using System.Diagnostics;
using System.Net.Sockets;
using System.Threading.Channels;
using AegisAV.Engine.ClamAV;
using AegisAV.Engine.Pe;
using AegisAV.Engine.Yara;
using AegisAV.Shared;
using AegisAV.Shared.Models;

namespace AegisAV.Engine.Scanning;

public sealed class ScannerOptions
{
    public long MaxFileSizeBytes { get; set; } = 100L * 1024 * 1024;
    public bool EnableHeuristics { get; set; }
    public bool EnableYara { get; set; } = true;
    public int HeuristicRiskThreshold { get; set; } = 10;
    public bool AutoQuarantine { get; set; }
    public int MaxDegreeOfParallelism { get; set; } = 2;
    public int ThrottleDelayMs { get; set; }

    public static ScannerOptions FromSettings(AppSettings s) => new()
    {
        MaxFileSizeBytes = Math.Clamp(s.MaxFileSizeMB, 1, 2000) * 1024L * 1024,
        EnableHeuristics = s.EnableHeuristics,
        EnableYara = s.EnableYara,
        HeuristicRiskThreshold = s.HeuristicRiskThreshold,
        AutoQuarantine = s.AutoQuarantine,
        MaxDegreeOfParallelism = Math.Clamp(s.MaxDegreeOfParallelism, 1, 16),
        ThrottleDelayMs = Math.Max(0, s.ThrottleDelayMs)
    };
}

public sealed class ScanRequest
{
    public ScanMode Mode { get; set; }
    public List<string> CustomPaths { get; } = new();
    public ScannerOptions Options { get; set; } = new();
    /// <summary>Shown in history, e.g. "Quick scan" or "Scheduled scan".</summary>
    public string Source { get; set; } = string.Empty;
}

/// <summary>Why a file was not scanned; shown to the user in the scan summary.</summary>
public static class SkipReason
{
    public const string TooLarge = "Larger than the size limit";
    public const string InUse = "In use by another program";
    public const string AccessDenied = "Access denied by Windows";
    public const string CloudOnly = "Online-only cloud file (not downloaded)";
    public const string Vanished = "Deleted before it could be scanned";
    public const string EngineError = "The scan engine could not read it";
}

/// <summary>
/// Scans files with ClamAV (clamd) and, optionally, YARA rules and AegisAV's PE heuristic.
/// The directory walk runs in parallel with scanning so progress starts immediately;
/// once the walk is finished the progress bar becomes a real percentage with an ETA.
/// </summary>
public sealed class Scanner
{
    private const FileAttributes RecallOnDataAccess = (FileAttributes)0x00400000;
    private const FileAttributes RecallOnOpen = (FileAttributes)0x00040000;
    private const int MaxConsecutiveEngineFailures = 3;

    private readonly Func<ClamdClient> _clamd;
    private readonly IYaraEngine? _yara;
    private readonly ThreatHandler _handler;
    private readonly ScanPolicy _policy;

    public Scanner(Func<ClamdClient> clamd, ThreatHandler handler, ScanPolicy policy, IYaraEngine? yara = null)
    {
        _clamd = clamd;
        _handler = handler;
        _policy = policy;
        _yara = yara;
    }

    public async Task<ScanSummary> ScanAsync(ScanRequest request, IProgress<ScanProgress>? progress = null,
        PauseController? pause = null, CancellationToken ct = default)
    {
        var opts = request.Options;
        var summary = new ScanSummary
        {
            Mode = request.Mode,
            Source = string.IsNullOrEmpty(request.Source) ? request.Mode + " scan" : request.Source,
            StartedUtc = DateTime.UtcNow
        };
        if (!await _clamd().PingAsync(ct).ConfigureAwait(false))
            throw new FriendlyException("The scan engine is not running. Please wait for it to start and try again.");

        long discovered = 0, scanned = 0, bytes = 0, skipped = 0, threats = 0;
        int enumerationDone = 0;
        string current = string.Empty;
        var skipReasons = new Dictionary<string, long>();
        var gate = new object();
        var clock = Stopwatch.StartNew();

        var channel = Channel.CreateBounded<string>(new BoundedChannelOptions(20_000)
        {
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait
        });

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var token = linked.Token;

        var producer = Task.Run(async () =>
        {
            try
            {
                foreach (var file in FileEnumerator.Enumerate(request, _policy, token))
                {
                    await channel.Writer.WriteAsync(file, token).ConfigureAwait(false);
                    Interlocked.Increment(ref discovered);
                }
            }
            finally
            {
                Volatile.Write(ref enumerationDone, 1);
                channel.Writer.TryComplete();
            }
        }, token);

        void Skip(string reason)
        {
            Interlocked.Increment(ref skipped);
            lock (gate) skipReasons[reason] = skipReasons.TryGetValue(reason, out var n) ? n + 1 : 1;
        }

        ScanProgress Snapshot()
        {
            long d = Interlocked.Read(ref discovered), s = Interlocked.Read(ref scanned), k = Interlocked.Read(ref skipped);
            bool done = Volatile.Read(ref enumerationDone) == 1;
            double pct = done && d > 0 ? Math.Min(100, (s + k) * 100.0 / d) : 0;
            TimeSpan? remaining = null;
            if (done && s + k > 20 && pct > 0.5)
                remaining = TimeSpan.FromSeconds(clock.Elapsed.TotalSeconds * (100 - pct) / pct);
            return new ScanProgress
            {
                Phase = done ? "Scanning" : "Scanning (still finding files)",
                CurrentFile = Volatile.Read(ref current),
                FilesDiscovered = d,
                FilesScanned = s,
                FilesSkipped = k,
                BytesScanned = Interlocked.Read(ref bytes),
                ThreatsFound = Interlocked.Read(ref threats),
                EnumerationComplete = done,
                Percent = pct,
                Remaining = remaining,
                Elapsed = clock.Elapsed,
                IsPaused = pause?.IsPaused ?? false
            };
        }

        // progress ticker: decoupled from the workers so the UI updates smoothly
        var ticker = Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                progress?.Report(Snapshot());
                try { await Task.Delay(250, token).ConfigureAwait(false); } catch (OperationCanceledException) { break; }
            }
        }, CancellationToken.None);

        int consecutiveEngineFailures = 0;
        Exception? fatal = null;

        async Task Worker()
        {
            ClamdSession? session = null;
            try
            {
                await foreach (var file in channel.Reader.ReadAllAsync(token).ConfigureAwait(false))
                {
                    if (pause != null) await pause.WaitIfPausedAsync(token).ConfigureAwait(false);
                    if (opts.ThrottleDelayMs > 0) await Task.Delay(opts.ThrottleDelayMs, token).ConfigureAwait(false);
                    Volatile.Write(ref current, file);

                    var outcome = await ScanOneWithRetryAsync(file, opts, summary.Source, () => session, s => session = s, token).ConfigureAwait(false);
                    switch (outcome.Kind)
                    {
                        case OutcomeKind.Scanned:
                            Interlocked.Increment(ref scanned);
                            Interlocked.Add(ref bytes, outcome.Bytes);
                            Interlocked.Exchange(ref consecutiveEngineFailures, 0);
                            if (outcome.Threat != null)
                            {
                                Interlocked.Increment(ref threats);
                                lock (gate) summary.Threats.Add(outcome.Threat);
                            }
                            break;
                        case OutcomeKind.Skipped:
                            Skip(outcome.Reason!);
                            break;
                        case OutcomeKind.EngineDown:
                            Skip(SkipReason.EngineError);
                            if (Interlocked.Increment(ref consecutiveEngineFailures) >= MaxConsecutiveEngineFailures)
                                throw new FriendlyException("The scan engine stopped responding, so the scan was stopped. Try again in a minute.");
                            break;
                    }
                }
            }
            finally
            {
                if (session != null) await session.DisposeAsync().ConfigureAwait(false);
            }
        }

        var workers = Enumerable.Range(0, Math.Max(1, opts.MaxDegreeOfParallelism)).Select(_ => Task.Run(Worker, token)).ToArray();
        try
        {
            await Task.WhenAll(workers).ConfigureAwait(false);
            await producer.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            summary.Cancelled = true;
        }
        catch (Exception ex)
        {
            fatal = ex is AggregateException a ? a.InnerExceptions[0] : ex;
        }
        finally
        {
            linked.Cancel();
            try { await Task.WhenAll(workers.Append(producer)).ConfigureAwait(false); } catch { }
            await ticker.ConfigureAwait(false);
        }

        summary.FinishedUtc = DateTime.UtcNow;
        summary.FilesScanned = Interlocked.Read(ref scanned);
        summary.BytesScanned = Interlocked.Read(ref bytes);
        summary.FilesSkipped = Interlocked.Read(ref skipped);
        lock (gate) summary.SkipReasons = new Dictionary<string, long>(skipReasons);
        var final = Snapshot();
        final.Phase = summary.Cancelled ? "Cancelled" : "Done";
        final.Percent = summary.Cancelled ? final.Percent : 100;
        final.Remaining = TimeSpan.Zero;
        progress?.Report(final);

        DebugLog.Write("Scan", $"{summary.Source}: files={summary.FilesScanned} skipped={summary.FilesSkipped} threats={summary.Threats.Count} cancelled={summary.Cancelled} " +
                               $"in {clock.Elapsed:hh\\:mm\\:ss}; skips: {string.Join(", ", summary.SkipReasons.Select(kv => kv.Key + "=" + kv.Value))}");

        if (fatal is FriendlyException)
            throw fatal;
        if (fatal != null)
            throw new FriendlyException(FriendlyErrors.Describe(fatal), fatal);
        return summary;
    }

    private enum OutcomeKind { Scanned, Skipped, EngineDown }

    private readonly record struct Outcome(OutcomeKind Kind, long Bytes = 0, ThreatInfo? Threat = null, string? Reason = null);

    private async Task<Outcome> ScanOneWithRetryAsync(string file, ScannerOptions opts, string source,
        Func<ClamdSession?> getSession, Action<ClamdSession?> setSession, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 2; attempt++)
        {
            var session = getSession();
            try
            {
                if (session == null || session.IsBroken)
                {
                    if (session != null) await session.DisposeAsync().ConfigureAwait(false);
                    session = await _clamd().OpenSessionAsync(ct).ConfigureAwait(false);
                    setSession(session);
                }
                return await ScanOneAsync(file, opts, source, session, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException && !ct.IsCancellationRequested)
            {
                // file IO problems are handled inside ScanOneAsync; this is the clamd connection
                DebugLog.Write("Scan", $"clamd connection problem on {file} (attempt {attempt + 1}): {ex.Message}");
                if (session != null) await session.DisposeAsync().ConfigureAwait(false);
                setSession(null);
                await Task.Delay(500, ct).ConfigureAwait(false);
            }
        }
        return new Outcome(OutcomeKind.EngineDown);
    }

    private async Task<Outcome> ScanOneAsync(string path, ScannerOptions opts, string source, ClamdSession session, CancellationToken ct)
    {
        FileInfo fi;
        try
        {
            fi = new FileInfo(path);
            if (!fi.Exists) return new Outcome(OutcomeKind.Skipped, Reason: SkipReason.Vanished);
            if ((fi.Attributes & (RecallOnDataAccess | RecallOnOpen | FileAttributes.Offline)) != 0)
                return new Outcome(OutcomeKind.Skipped, Reason: SkipReason.CloudOnly);
            if (fi.Length > opts.MaxFileSizeBytes)
                return new Outcome(OutcomeKind.Skipped, Reason: SkipReason.TooLarge);
        }
        catch
        {
            return new Outcome(OutcomeKind.Skipped, Reason: SkipReason.AccessDenied);
        }

        FileStream fs;
        try
        {
            fs = ClamdClient.OpenForScan(path);
        }
        catch (Exception ex)
        {
            return new Outcome(OutcomeKind.Skipped, Reason: ClassifyOpenError(ex));
        }

        ClamdVerdict verdict;
        await using (fs)
        {
            try
            {
                verdict = await session.ScanStreamAsync(fs, opts.MaxFileSizeBytes, ct).ConfigureAwait(false);
            }
            catch (SourceReadException ex)
            {
                // the file (not clamd) failed mid-read; the session is reopened for the next file
                return new Outcome(OutcomeKind.Skipped, Reason: ClassifyOpenError(ex.InnerException ?? ex));
            }
        }

        ThreatInfo? candidate = null;
        switch (verdict.Result)
        {
            case ClamdResult.Infected:
                candidate = new ThreatInfo
                {
                    ThreatName = verdict.SignatureName ?? "Unknown",
                    FilePath = path,
                    DetectionKind = "ClamAV",
                    Confidence = ThreatConfidence.High,
                    Details = "Matched ClamAV signature " + verdict.SignatureName,
                    Source = source
                };
                break;
            case ClamdResult.Error:
                DebugLog.Write("Scan", $"clamd error for {path}: {verdict.Error}");
                return new Outcome(OutcomeKind.Skipped, Reason: SkipReason.EngineError);
        }

        if (candidate == null && opts.EnableYara && _yara is { IsAvailable: true, RuleCount: > 0 })
        {
            var matches = await _yara.ScanFileAsync(path, ct).ConfigureAwait(false);
            if (matches.Count > 0)
            {
                candidate = new ThreatInfo
                {
                    ThreatName = "YARA." + matches[0],
                    FilePath = path,
                    DetectionKind = "YARA",
                    Confidence = ThreatConfidence.High,
                    Details = "Matched your YARA rule(s): " + string.Join(", ", matches),
                    Source = source
                };
            }
        }

        if (candidate == null && opts.EnableHeuristics && LooksLikePe(path))
        {
            try
            {
                var pe = PeAnalyzer.AnalyzeFile(path);
                if (pe.IsPe && pe.RiskScore >= opts.HeuristicRiskThreshold)
                {
                    candidate = new ThreatInfo
                    {
                        ThreatName = "Suspicious.Program (heuristic)",
                        FilePath = path,
                        DetectionKind = "Heuristic",
                        Confidence = ThreatConfidence.Low,
                        Details = string.Join("; ", pe.Flags),
                        Source = source
                    };
                }
            }
            catch
            {
                // heuristics are best effort
            }
        }

        ThreatInfo? threat = null;
        if (candidate != null)
            threat = await _handler.HandleAsync(candidate, opts.AutoQuarantine, ct).ConfigureAwait(false);
        return new Outcome(OutcomeKind.Scanned, fi.Length, threat);
    }

    /// <summary>Real-time protection entry point: scan one file and handle the result.</summary>
    public async Task<ThreatInfo?> ScanSingleFileAsync(string path, ScannerOptions opts, string source, CancellationToken ct = default)
    {
        if (_policy.IsExcluded(path)) return null;
        await using var session = await _clamd().OpenSessionAsync(ct).ConfigureAwait(false);
        var outcome = await ScanOneAsync(path, opts, source, session, ct).ConfigureAwait(false);
        return outcome.Threat;
    }

    private static string ClassifyOpenError(Exception ex) => ex switch
    {
        UnauthorizedAccessException => SkipReason.AccessDenied,
        FileNotFoundException or DirectoryNotFoundException => SkipReason.Vanished,
        IOException => SkipReason.InUse,
        _ => SkipReason.AccessDenied
    };

    private static bool LooksLikePe(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return fs.ReadByte() == 'M' && fs.ReadByte() == 'Z';
        }
        catch
        {
            return false;
        }
    }
}
