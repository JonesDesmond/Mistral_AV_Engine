using AegisAV.Engine.Crypto;
using AegisAV.Engine.Pe;
using AegisAV.Engine.Quarantine;
using AegisAV.Engine.Scanning;
using AegisAV.Engine.Signatures;
using AegisAV.Shared.Models;
using Xunit;

namespace AegisAV.Tests;

public class ScannerAndPeTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "aegis-scan-" + Guid.NewGuid().ToString("N"));

    public ScannerAndPeTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, true);

    private const string SyntheticPayload = "synthetic test payload - not real malware";

    [Fact]
    public async Task KnownHashFile_IsDetectedBySignature()
    {
        // Synthetic content + its own hash, so the test does not depend on the
        // EICAR string (which Windows Defender blocks in %TEMP% without an exclusion).
        var path = Path.Combine(_dir, "sample.bin");
        await File.WriteAllTextAsync(path, SyntheticPayload);

        var hashes = await FileHasher.ComputeAsync(path);
        var db = new SignatureDatabase();
        db.AddHash("SHA256", hashes.Sha256, "Test.Synthetic");

        var scanner = new Scanner(db);
        var opts = new ScannerOptions { AutoQuarantine = false };

        var outcome = await scanner.ScanFileAsync(path, opts);

        Assert.NotNull(outcome.Threat);
        Assert.Equal("Test.Synthetic", outcome.Threat!.ThreatName);
        Assert.Equal("Signature", outcome.Threat.DetectionKind);
    }

    [Fact]
    public async Task Quarantine_EncryptsMovesAndRestores()
    {
        var path = Path.Combine(_dir, "sample.bin");
        await File.WriteAllTextAsync(path, SyntheticPayload);
        var hashes = await FileHasher.ComputeAsync(path);

        var qDir = Path.Combine(_dir, "quarantine");
        var dbPath = Path.Combine(_dir, "test.db");
        var manager = new QuarantineManager(qDir, dbPath);

        var threat = new ThreatInfo
        {
            ThreatName = "Test.Synthetic",
            FilePath = path,
            Sha256 = hashes.Sha256,
            DetectionKind = "Signature"
        };

        var record = await manager.QuarantineAsync(threat);

        Assert.False(File.Exists(path), "original file should be removed after quarantine");
        Assert.True(File.Exists(Path.Combine(qDir, record.QuarantineFileName)));
        var vaultBytes = await File.ReadAllBytesAsync(Path.Combine(qDir, record.QuarantineFileName));
        Assert.True(vaultBytes.AsSpan(0, 4).SequenceEqual("QAV1"u8));
        Assert.DoesNotContain(SyntheticPayload, System.Text.Encoding.ASCII.GetString(vaultBytes));

        var items = manager.List();
        Assert.Single(items);
        Assert.Equal("Test.Synthetic", items[0].ThreatName);

        var restoreDir = Path.Combine(_dir, "restored");
        var restoredPath = await manager.RestoreAsync(record.Id, restoreDir);
        Assert.Equal(SyntheticPayload, await File.ReadAllTextAsync(restoredPath));

        await manager.DeletePermanentlyAsync(record.Id);
        Assert.Empty(manager.List());
        Assert.False(File.Exists(Path.Combine(qDir, record.QuarantineFileName)));
    }

    [Fact]
    public void PeAnalyzer_DetectsMinimalPe()
    {
        var data = new byte[0x400];
        data[0] = (byte)'M';
        data[1] = (byte)'Z';
        BitConverter.GetBytes(0x80).CopyTo(data, 0x3C);
        data[0x80] = (byte)'P';
        data[0x81] = (byte)'E';
        int coff = 0x84;
        BitConverter.GetBytes((ushort)0x14C).CopyTo(data, coff);
        BitConverter.GetBytes((ushort)1).CopyTo(data, coff + 2);
        BitConverter.GetBytes((uint)(DateTimeOffset.UtcNow.AddDays(-2).ToUnixTimeSeconds())).CopyTo(data, coff + 4);
        BitConverter.GetBytes((ushort)0xE0).CopyTo(data, coff + 16);
        int opt = coff + 20;
        BitConverter.GetBytes((ushort)0x10B).CopyTo(data, opt);
        int sec = opt + 0xE0;
        var name = System.Text.Encoding.ASCII.GetBytes(".text");
        Array.Copy(name, 0, data, sec, name.Length);
        BitConverter.GetBytes(0x100u).CopyTo(data, sec + 8);
        BitConverter.GetBytes(0x1000u).CopyTo(data, sec + 12);
        BitConverter.GetBytes(0x200u).CopyTo(data, sec + 16);
        BitConverter.GetBytes(0x200u).CopyTo(data, sec + 20);

        var report = PeAnalyzer.Analyze(data, "sample.exe");

        Assert.True(report.IsPe);
        Assert.False(report.Is64Bit);
        Assert.Equal(1, report.NumberOfSections);
        Assert.True(report.RiskScore < 6, $"clean PE should not be flagged, score={report.RiskScore}, flags={string.Join(";", report.Flags)}");
    }

    [Fact]
    public void PeAnalyzer_FlagsDoubleExtension()
    {
        Assert.NotNull(PeAnalyzer.CheckExtensionMismatch("invoice.pdf.exe"));
        Assert.Null(PeAnalyzer.CheckExtensionMismatch("notepad.exe"));
    }

    [Fact]
    public void Entropy_RangeIsSane()
    {
        Assert.Equal(0, PeAnalyzer.Entropy(new byte[256]));
        var random = new byte[8192];
        new Random(42).NextBytes(random);
        Assert.True(PeAnalyzer.Entropy(random) > 7.5);
    }
}
