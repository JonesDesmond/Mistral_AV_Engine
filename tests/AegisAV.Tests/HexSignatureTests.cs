using AegisAV.Engine.Signatures;
using Xunit;

namespace AegisAV.Tests;

public class HexSignatureTests
{
    [Fact]
    public void WildcardAndJump_MatchExpectedBytes()
    {
        var sig = HexSignature.Parse("Test.Sig", "4D5A??{2-4}50");
        byte[] data = { 0x4D, 0x5A, 0x99, 0x00, 0x11, 0x22, 0x50 };
        Assert.True(sig.Matches(data));
    }

    [Fact]
    public void JumpBelowMinimum_DoesNotMatch()
    {
        var sig = HexSignature.Parse("Test.Sig", "4D5A??{2-4}50");
        byte[] data = { 0x4D, 0x5A, 0x00, 0x50 };
        Assert.False(sig.Matches(data));
    }

    [Fact]
    public void FixedOffset_IsRespected()
    {
        var sig = HexSignature.Parse("Test.Off", "4142", null, "3");
        byte[] data = { 0x00, 0x00, 0x00, 0x41, 0x42, 0x41, 0x42 };
        Assert.True(sig.Matches(data));
        var sigAnywhere = HexSignature.Parse("Test.Any", "4142", null, "*");
        Assert.True(sigAnywhere.Matches(data));
    }

    [Fact]
    public void Star_MatchesAcrossGap()
    {
        var sig = HexSignature.Parse("Test.Star", "AA*BB");
        byte[] data = { 0xAA, 0x01, 0x02, 0x03, 0xBB };
        Assert.True(sig.Matches(data));
    }
}
