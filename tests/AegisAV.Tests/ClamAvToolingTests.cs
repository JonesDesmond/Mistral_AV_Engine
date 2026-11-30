using System.Text;
using AegisAV.Engine.ClamAV;
using AegisAV.Shared;
using Xunit;

namespace AegisAV.Tests;

public class ClamAvToolingTests
{
    [Fact]
    public void CvdHeader_IsParsedPositionally()
    {
        var header = "ClamAV-VDB:29 Nov 2026 07-33 -0500:27458:2069547:90:0123456789abcdef0123456789abcdef:SIGNATURE:raynman:1795955580";
        var bytes = Encoding.ASCII.GetBytes(header.PadRight(512));
        var h = Definitions.ParseHeader(bytes);
        Assert.Equal("ClamAV-VDB", h.Magic);
        Assert.Equal(27458u, h.Version);
        Assert.Equal(2069547, h.SignatureCount);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1795955580).UtcDateTime, h.BuildTimeUtc);
    }

    [Fact]
    public void FreshclamOutput_ParsesProgress()
    {
        string? file = null;
        var p1 = FreshclamOutput.ParseLine("Retrieving https://database.clamav.net/daily-27459.cdiff", ref file);
        Assert.Equal("daily-27459.cdiff", file);
        Assert.Equal("Downloading", p1!.Phase);

        var p2 = FreshclamOutput.ParseLine("Time:    1.2s, ETA:    0.8s [=============>          ]   30.00MiB/60.00MiB", ref file);
        Assert.NotNull(p2);
        Assert.Equal(50, p2!.Percent!.Value, 1);

        var p3 = FreshclamOutput.ParseLine("daily.cld database is up-to-date (version: 27458, sigs: 2069547, f-level: 90, builder: raynman)", ref file);
        Assert.Equal("Already up to date", p3!.Phase);

        Assert.Null(FreshclamOutput.ParseLine("ClamAV update process started at Sun Nov 30", ref file));
    }

    [Theory]
    [InlineData("WARNING: FreshClam received error code 429 from the ClamAV Content Delivery Network (CDN).", "wait")]
    [InlineData("ERROR: Can't resolve hostname database.clamav.net", "internet")]
    [InlineData("ERROR: Failed to lock the database directory", "already running")]
    // real freshclam 1.5 output when offline / behind a blocking proxy
    [InlineData("ERROR: remote_cvdhead: Download failed (56) ERROR: Message: Failure when receiving data from the peer\nERROR: Database update process failed: HTTP GET failed", "internet")]
    [InlineData("something odd", "debug log")]
    public void FreshclamFailures_AreExplainedInPlainLanguage(string log, string expectedFragment)
    {
        Assert.Contains(expectedFragment, FreshclamOutput.DescribeFailure(log, 55), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ClamdConfig_BindsToLoopback_AndMatchesLimits()
    {
        var s = new AppSettings { MaxFileSizeMB = 150, ClamdPort = 3311, DetectPua = true };
        var conf = ClamConfig.BuildClamd(s, @"C:\data\db", @"C:\data\logs");
        Assert.Contains("TCPAddr 127.0.0.1", conf);
        Assert.Contains("TCPSocket 3311", conf);
        Assert.Contains("StreamMaxLength 151M", conf);
        Assert.Contains("MaxFileSize 150M", conf);
        Assert.Contains("DetectPUA yes", conf);
        Assert.Contains(@"DatabaseDirectory C:\data\db", conf);
    }

    [Fact]
    public void FreshclamConfig_UsesOfficialMirror_ByDefault_OrPrivateMirror()
    {
        var official = ClamConfig.BuildFreshclam(new AppSettings(), "db", "logs", "clamd.conf");
        Assert.Contains("DatabaseMirror database.clamav.net", official);
        Assert.DoesNotContain("PrivateMirror", official);

        var custom = ClamConfig.BuildFreshclam(new AppSettings { Mirror = "https://mirror.example.org/" }, "db", "logs", "clamd.conf");
        Assert.Contains("PrivateMirror https://mirror.example.org", custom);
        Assert.DoesNotContain("DatabaseMirror", custom);
    }
}
