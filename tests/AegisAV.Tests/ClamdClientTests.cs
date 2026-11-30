using AegisAV.Engine.ClamAV;
using Xunit;

namespace AegisAV.Tests;

public class ClamdClientTests
{
    [Theory]
    [InlineData("stream: OK", ClamdResult.Clean, null)]
    [InlineData("1: stream: OK", ClamdResult.Clean, null)]
    [InlineData("12: stream: Win.Test.EICAR_HDB-1 FOUND", ClamdResult.Infected, "Win.Test.EICAR_HDB-1")]
    [InlineData("stream: PUA.Win.Packer.Upx-1 FOUND", ClamdResult.Infected, "PUA.Win.Packer.Upx-1")]
    public void ParseReply_UnderstandsClamdAnswers(string reply, ClamdResult expected, string? name)
    {
        var v = ClamdClient.ParseReply(reply);
        Assert.Equal(expected, v.Result);
        Assert.Equal(name, v.SignatureName);
    }

    [Fact]
    public void ParseReply_ReportsErrors()
    {
        var v = ClamdClient.ParseReply("3: INSTREAM size limit exceeded. ERROR");
        Assert.Equal(ClamdResult.Error, v.Result);
        Assert.Contains("size limit", v.Error);
    }

    [Fact]
    public async Task Ping_And_Version_Work()
    {
        using var fake = new FakeClamd();
        var client = new ClamdClient(port: fake.Port);
        Assert.True(await client.PingAsync());
        Assert.StartsWith("ClamAV", await client.VersionAsync());
    }

    [Fact]
    public async Task Ping_ReturnsFalse_WhenNothingListens()
    {
        var client = new ClamdClient(port: 1);
        Assert.False(await client.PingAsync());
    }

    [Fact]
    public async Task Session_StreamsManyFiles_OverOneConnection()
    {
        using var fake = new FakeClamd();
        var client = new ClamdClient(port: fake.Port);
        await using var session = await client.OpenSessionAsync();

        var clean = new MemoryStream(new byte[200_000]); // > one 64 KB chunk
        var bad = new MemoryStream(System.Text.Encoding.ASCII.GetBytes("hello " + FakeClamd.Marker + " world"));

        var v1 = await session.ScanStreamAsync(clean, long.MaxValue, CancellationToken.None);
        var v2 = await session.ScanStreamAsync(bad, long.MaxValue, CancellationToken.None);

        Assert.Equal(ClamdResult.Clean, v1.Result);
        Assert.Equal(ClamdResult.Infected, v2.Result);
        Assert.Equal(FakeClamd.SignatureName, v2.SignatureName);
        Assert.Equal(2, fake.StreamsScanned);
        Assert.All(fake.ChunkSizes, size => Assert.InRange(size, 1, 64 * 1024));
    }

    [Fact]
    public async Task Session_RespectsMaxBytes()
    {
        using var fake = new FakeClamd();
        var client = new ClamdClient(port: fake.Port);
        await using var session = await client.OpenSessionAsync();
        // the marker sits after the limit, so it must not be sent
        var data = System.Text.Encoding.ASCII.GetBytes(new string('a', 1000) + FakeClamd.Marker);
        var v = await session.ScanStreamAsync(new MemoryStream(data), 1000, CancellationToken.None);
        Assert.Equal(ClamdResult.Clean, v.Result);
    }
}
