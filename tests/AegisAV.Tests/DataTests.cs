using AegisAV.Engine.Audit;
using AegisAV.Engine.Quarantine;
using AegisAV.Engine.Watch;
using AegisAV.Engine.Scanning;
using AegisAV.Shared;
using AegisAV.Shared.Models;
using Microsoft.Data.Sqlite;
using Xunit;

namespace AegisAV.Tests;

public class DataTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "aegis-data-" + Guid.NewGuid().ToString("N"));

    public DataTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, true); } catch { }
    }

    [Fact]
    public void DetectionLog_MigratesV1Database_WithoutFloodingTheUi()
    {
        var db = Path.Combine(_dir, "v1.db");
        using (var conn = new SqliteConnection($"Data Source={db};Pooling=False"))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE Detections(Id INTEGER PRIMARY KEY AUTOINCREMENT, DetectedAtUtc TEXT NOT NULL, ThreatName TEXT NOT NULL,
                    FilePath TEXT NOT NULL, Sha256 TEXT NOT NULL, DetectionKind TEXT NOT NULL, Details TEXT NOT NULL, Quarantined INTEGER NOT NULL);
                INSERT INTO Detections(DetectedAtUtc, ThreatName, FilePath, Sha256, DetectionKind, Details, Quarantined)
                VALUES ('2026-01-01T10:00:00.0000000Z', 'Old.FalseAlarm', 'C:\a.exe', '', 'Signature', '', 0),
                       ('2026-01-02T10:00:00.0000000Z', 'Old.Quarantined', 'C:\b.exe', '', 'Signature', '', 1);
                """;
            cmd.ExecuteNonQuery();
        }

        var log = new DetectionLog(db);
        var all = log.Recent();
        Assert.Equal(2, all.Count);
        Assert.Contains(all, t => t.ThreatName == "Old.Quarantined" && t.Status == ThreatStatus.Quarantined);
        Assert.Contains(all, t => t.ThreatName == "Old.FalseAlarm" && t.Status == ThreatStatus.Ignored);
        Assert.Empty(log.NeedingAttention());
        Assert.All(all, t => Assert.False(string.IsNullOrEmpty(t.Id)));
    }

    [Fact]
    public void DetectionLog_TracksStatusChanges()
    {
        var log = new DetectionLog(Path.Combine(_dir, "a.db"));
        var t = new ThreatInfo { ThreatName = "X", FilePath = @"C:\x.exe", DetectionKind = "ClamAV", Status = ThreatStatus.Pending };
        log.Add(t);
        Assert.Single(log.NeedingAttention());
        log.UpdateStatus(t.Id, ThreatStatus.Allowed, "safe");
        Assert.Empty(log.NeedingAttention());
        Assert.Equal(ThreatStatus.Allowed, log.Get(t.Id)!.Status);
        log.Clear();
        Assert.Empty(log.Recent());
    }

    [Fact]
    public void AllowList_MatchesHashesAndFolders()
    {
        var allow = new AllowList(Path.Combine(_dir, "a.db"));
        allow.AddHash("abcdef", "tool");
        var folder = Path.Combine(_dir, "Trusted");
        allow.AddPath(folder);

        Assert.True(allow.IsAllowed(Path.Combine(_dir, "anything.exe"), "ABCDEF"));
        Assert.True(allow.IsAllowed(Path.Combine(folder, "sub", "x.exe"), null));
        Assert.False(allow.IsAllowed(Path.Combine(_dir, "TrustedNot", "x.exe"), null));
        Assert.False(allow.IsAllowed(Path.Combine(_dir, "other.exe"), "123"));

        var entry = allow.List().First(e => e.Kind == AllowKind.Hash);
        allow.Remove(entry.Id);
        Assert.False(allow.IsAllowed(Path.Combine(_dir, "anything.exe"), "ABCDEF"));
    }

    [Fact]
    public async Task Quarantine_EncryptsRemovesAndRestores_LargeFile()
    {
        if (!OperatingSystem.IsWindows()) return; // DPAPI is Windows-only; runs in CI on windows-latest

        var path = Path.Combine(_dir, "sample.bin");
        var payload = new byte[(3 << 20) + 12345]; // several 1 MB chunks + a partial one
        new Random(7).NextBytes(payload);
        await File.WriteAllBytesAsync(path, payload);

        var qDir = Path.Combine(_dir, "quarantine");
        var manager = new QuarantineManager(qDir, Path.Combine(_dir, "q.db"));
        var record = await manager.QuarantineAsync(new ThreatInfo { ThreatName = "Test", FilePath = path });

        Assert.False(File.Exists(path));
        var vault = Path.Combine(qDir, record.QuarantineFileName);
        Assert.True(File.Exists(vault));
        File.SetAttributes(vault, FileAttributes.Normal);
        var head = new byte[4];
        using (var fs = File.OpenRead(vault)) fs.ReadExactly(head);
        Assert.Equal("QAV2"u8.ToArray(), head);
        Assert.Single(manager.List());

        var restored = await manager.RestoreAsync(record.Id);
        Assert.Equal(path, restored);
        Assert.Equal(payload, await File.ReadAllBytesAsync(restored));
        Assert.Empty(manager.List());
        Assert.False(File.Exists(vault));
    }

    [Fact]
    public async Task Quarantine_IsRolledBack_WhenOriginalCannotBeDeleted()
    {
        if (!OperatingSystem.IsWindows()) return; // Windows file locking semantics

        var path = Path.Combine(_dir, "locked.bin");
        await File.WriteAllTextAsync(path, "data");
        var manager = new QuarantineManager(Path.Combine(_dir, "q"), Path.Combine(_dir, "q.db"));
        // another program holds the file open without FILE_SHARE_DELETE
        using var holder = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);

        var ex = await Assert.ThrowsAsync<FriendlyException>(() => manager.QuarantineAsync(new ThreatInfo { ThreatName = "T", FilePath = path }));
        Assert.Contains("not quarantined", ex.Message);
        Assert.Empty(manager.List());
        Assert.True(File.Exists(path));
    }

    [Fact]
    public async Task FileSystemGuard_CanBeStoppedAndStartedAgain()
    {
        var watched = Path.Combine(_dir, "watched");
        Directory.CreateDirectory(watched);
        var seen = new List<string>();
        var guard = new FileSystemGuard((p, _) => { lock (seen) seen.Add(p); return Task.CompletedTask; }, () => new ScanPolicy());

        guard.Start(new[] { watched });
        guard.Stop();
        guard.Start(new[] { watched });
        Assert.True(guard.IsActive);

        var file = Path.Combine(watched, "new.exe");
        await File.WriteAllTextAsync(file, "x");
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (DateTime.UtcNow < deadline)
        {
            lock (seen) if (seen.Contains(file)) break;
            await Task.Delay(100);
        }
        guard.Stop();
        Assert.False(guard.IsActive);
        lock (seen) Assert.Contains(file, seen);
    }
}
