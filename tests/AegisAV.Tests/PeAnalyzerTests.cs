using AegisAV.Engine.Pe;
using Xunit;

namespace AegisAV.Tests;

public class PeAnalyzerTests
{
    private static byte[] MinimalPe(uint sectionCharacteristics = 0x60000020, byte[]? sectionData = null)
    {
        var data = new byte[0x2000];
        data[0] = (byte)'M';
        data[1] = (byte)'Z';
        BitConverter.GetBytes(0x80).CopyTo(data, 0x3C);
        data[0x80] = (byte)'P';
        data[0x81] = (byte)'E';
        int coff = 0x84;
        BitConverter.GetBytes((ushort)0x14C).CopyTo(data, coff);
        BitConverter.GetBytes((ushort)1).CopyTo(data, coff + 2);
        BitConverter.GetBytes((ushort)0xE0).CopyTo(data, coff + 16);
        int opt = coff + 20;
        BitConverter.GetBytes((ushort)0x10B).CopyTo(data, opt);
        int sec = opt + 0xE0;
        System.Text.Encoding.ASCII.GetBytes(".text").CopyTo(data, sec);
        BitConverter.GetBytes(0x1000u).CopyTo(data, sec + 8);
        BitConverter.GetBytes(0x1000u).CopyTo(data, sec + 12);
        BitConverter.GetBytes(0x1000u).CopyTo(data, sec + 16);
        BitConverter.GetBytes(0x400u).CopyTo(data, sec + 20);
        BitConverter.GetBytes(sectionCharacteristics).CopyTo(data, sec + 36);
        sectionData?.CopyTo(data, 0x400);
        return data;
    }

    [Fact]
    public void CleanPe_IsNotFlagged()
    {
        var report = PeAnalyzer.Analyze(MinimalPe(), "sample.exe");
        Assert.True(report.IsPe);
        Assert.Equal(1, report.NumberOfSections);
        Assert.Equal(0, report.RiskScore);
    }

    [Fact]
    public void HighEntropyData_InNonExecutableSection_IsNormal()
    {
        var random = new byte[0x1000];
        new Random(1).NextBytes(random);
        // 0x40000040 = initialized data, readable (e.g. compressed resources)
        var report = PeAnalyzer.Analyze(MinimalPe(0x40000040, random), "installer.exe");
        Assert.Equal(0, report.RiskScore);
    }

    [Fact]
    public void HighEntropyCode_IsFlagged_ButBelowDefaultThreshold()
    {
        var random = new byte[0x1000];
        new Random(1).NextBytes(random);
        var report = PeAnalyzer.Analyze(MinimalPe(0x60000020, random), "packed.exe");
        Assert.True(report.RiskScore > 0);
        Assert.True(report.RiskScore < new AegisAV.Shared.AppSettings().HeuristicRiskThreshold);
    }

    [Fact]
    public void DoubleExtension_IsDetected()
    {
        Assert.NotNull(PeAnalyzer.CheckExtensionMismatch("invoice.pdf.exe"));
        Assert.Null(PeAnalyzer.CheckExtensionMismatch("notepad.exe"));
        Assert.Null(PeAnalyzer.CheckExtensionMismatch("my.report.docx"));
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
