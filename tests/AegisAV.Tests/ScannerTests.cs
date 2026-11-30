using AegisAV.Engine.Audit;
using AegisAV.Engine.ClamAV;
using AegisAV.Engine.Quarantine;
using AegisAV.Engine.Scanning;
using AegisAV.Shared;
using AegisAV.Shared.Models;
using Xunit;

namespace AegisAV.Tests;

public class ScannerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "aegis-scan-" + Guid.NewGuid().ToString("N"));
    private readonly string _files;
    private readonly FakeClamd _clamd = new();
    private readonly ThreatHandler _handler;

    public ScannerTests()
    {
        _files = Path.Combine(_dir, "files");
        Directory.CreateDirectory(_files);
        var db = Path.Combine(_dir, "aegis.db");
        _handler = new ThreatHandler(new QuarantineManager(Path.Combine(_dir, "q"), db), new DetectionLog(db), new AllowList(db));
    }

    public void Dispose()
    {
        _clamd.Dispose();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, true); } catch { }
    }

    private Scanner CreateScanner(ScanPolicy? policy = null) =>
        new(() => new ClamdClient(port: _clamd.Port), _handler, policy ?? new ScanPolicy());

    private static ScanRequest Custom(params string[] paths)
    {
        var r = new ScanRequest { Mode = ScanMode.Custom, Options = new ScannerOptions { AutoQuarantine = false, MaxDegreeOfParallelism = 3 } };
        r.CustomPaths.AddRange(paths);
        return r;
    }

    private void WriteCleanFiles(int count)
    {
        var rnd = new Random(1);
        for (int i = 0; i < count; i++)
        {
            var bytes = new byte[rnd.Next(0, 300_000)];
            rnd.NextBytes(bytes);
            // also include things the old engine flagged: MZ headers and common API names
            var prefix = "MZ\x90\0 LoadLibraryA GetProcAddress CreateProcessW RegSetValueExW "u8.ToArray();
            prefix.CopyTo(bytes, 0);
            File.WriteAllBytes(Path.Combine(_files, $"clean{i}.bin"), bytes.Length >= prefix.Length ? bytes : prefix);
        }
    }

    [Fact]
    public async Task CleanFiles_ProduceNoDetections()
    {
        WriteCleanFiles(40);
        var summary = await CreateScanner().ScanAsync(Custom(_files));
        Assert.Empty(summary.Threats);
        Assert.Equal(40, summary.FilesScanned);
        Assert.Equal(0, summary.FilesSkipped);
        Assert.False(summary.Cancelled);
    }

    [Fact]
    public async Task MaliciousFile_IsReported_AndLeftInPlace_WhenAskMode()
    {
        WriteCleanFiles(5);
        var bad = Path.Combine(_files, "bad.txt");
        await File.WriteAllTextAsync(bad, "prefix " + FakeClamd.Marker);

        var summary = await CreateScanner().ScanAsync(Custom(_files));

        var t = Assert.Single(summary.Threats);
        Assert.Equal(FakeClamd.SignatureName, t.ThreatName);
        Assert.Equal(bad, t.FilePath);
        Assert.Equal(ThreatStatus.Pending, t.Status);
        Assert.Equal(ThreatConfidence.High, t.Confidence);
        Assert.True(File.Exists(bad), "ask mode must never remove the file on its own");
        Assert.Contains(_handler.Log.NeedingAttention(), x => x.Id == t.Id);
    }

    [Fact]
    public async Task AllowListedFile_IsNotReported()
    {
        var bad = Path.Combine(_files, "mytool.exe");
        await File.WriteAllTextAsync(bad, FakeClamd.Marker);
        var sha = await AegisAV.Engine.Crypto.FileHasher.Sha256Async(bad);
        _handler.Allow.AddHash(sha, "mytool.exe");

        var summary = await CreateScanner().ScanAsync(Custom(_files));
        Assert.Empty(summary.Threats);
        Assert.Equal(1, summary.FilesScanned);
    }

    [Fact]
    public async Task ExcludedFolder_IsSkipped_EvenWithDifferentCase()
    {
        var sub = Path.Combine(_files, "Games");
        Directory.CreateDirectory(sub);
        await File.WriteAllTextAsync(Path.Combine(sub, "x.bin"), FakeClamd.Marker);
        await File.WriteAllTextAsync(Path.Combine(_files, "ok.bin"), "fine");

        var policy = new ScanPolicy(new[] { sub.ToUpperInvariant() });
        var summary = await CreateScanner(policy).ScanAsync(Custom(_files));

        Assert.Empty(summary.Threats);
        Assert.Equal(1, summary.FilesScanned);
    }

    [Fact]
    public async Task TooLargeFiles_AreSkipped_WithReason()
    {
        await File.WriteAllBytesAsync(Path.Combine(_files, "big.bin"), new byte[3 * 1024 * 1024]);
        var request = Custom(_files);
        request.Options.MaxFileSizeBytes = 1024 * 1024;
        var summary = await CreateScanner().ScanAsync(request);
        Assert.Equal(1, summary.FilesSkipped);
        Assert.Equal(1, summary.SkipReasons[SkipReason.TooLarge]);
    }

    [Fact]
    public async Task Cancel_StopsTheScan_AndKeepsResults()
    {
        WriteCleanFiles(30);
        using var cts = new CancellationTokenSource();
        var pause = new PauseController();
        pause.Pause();
        var task = CreateScanner().ScanAsync(Custom(_files), null, pause, cts.Token);
        await Task.Delay(300);
        cts.Cancel();
        var summary = await task;
        Assert.True(summary.Cancelled);
        Assert.True(summary.FilesScanned < 30);
    }

    [Fact]
    public async Task Progress_ReportsPercentOnceEnumerationIsDone()
    {
        WriteCleanFiles(10);
        var reports = new List<ScanProgress>();
        var progress = new SyncProgress<ScanProgress>(p => { lock (reports) reports.Add(p); });
        await CreateScanner().ScanAsync(Custom(_files), progress);
        var last = reports.Last();
        Assert.True(last.EnumerationComplete);
        Assert.Equal(100, last.Percent);
        Assert.Equal(10, last.FilesDiscovered);
    }

    [Fact]
    public async Task EngineDown_GivesFriendlyError()
    {
        var scanner = new Scanner(() => new ClamdClient(port: 1), _handler, new ScanPolicy());
        var ex = await Assert.ThrowsAsync<FriendlyException>(() => scanner.ScanAsync(Custom(_files)));
        Assert.Contains("scan engine", ex.Message);
    }

    private sealed class SyncProgress<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }
}
