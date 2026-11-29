using System.Formats.Tar;
using System.IO.Compression;
using System.Text;
using AegisAV.Updater;
using Xunit;

namespace AegisAV.Tests;

public class CvdArchiveTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "aegis-cvd-" + Guid.NewGuid().ToString("N"));

    public CvdArchiveTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, true);

    private string BuildFakeCvd(string hdbContent)
    {
        byte[] body;
        using (var ms = new MemoryStream())
        {
            using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            {
                using var tar = new TarWriter(gz);
                var entry = new PaxTarEntry(TarEntryType.RegularFile, "main.hdb")
                {
                    DataStream = new MemoryStream(Encoding.ASCII.GetBytes(hdbContent))
                };
                tar.WriteEntry(entry);
            }
            body = ms.ToArray();
        }

        var headerText = "ClamAV-VDB:01 Jan 2026 12-00-00:12345:999:0123456789abcdef0123456789abcdef:";
        var header = new byte[CvdArchive.HeaderSize];
        var headerBytes = Encoding.ASCII.GetBytes(headerText);
        Array.Copy(headerBytes, header, headerBytes.Length);

        var path = Path.Combine(_dir, "main.cvd");
        using var fs = File.Create(path);
        fs.Write(header);
        fs.Write(body);
        return path;
    }

    [Fact]
    public void ReadHeader_ParsesVersionMd5AndTime()
    {
        var cvd = BuildFakeCvd("44d88612fea8a8f36de82e1278abb02f:68:Eicar.Test-File\n");
        var header = CvdArchive.ReadHeader(cvd);

        Assert.Equal("ClamAV-VDB", header.Magic);
        Assert.Equal(12345u, header.Version);
        Assert.Equal("0123456789ABCDEF0123456789ABCDEF", header.Md5OfBody);
        Assert.NotNull(header.TimeUtc);
        Assert.True(CvdArchive.LooksLikeCvd(cvd));
    }

    [Fact]
    public async Task ExtractAsync_UnpacksTarGzAfter512ByteHeader()
    {
        var cvd = BuildFakeCvd("44d88612fea8a8f36de82e1278abb02f:68:Eicar.Test-File\n");
        var dest = Path.Combine(_dir, "db");

        var result = await CvdArchive.ExtractAsync(cvd, dest);

        var extracted = Path.Combine(dest, "main.hdb");
        Assert.True(File.Exists(extracted));
        Assert.Contains("Eicar.Test-File", await File.ReadAllTextAsync(extracted));
        Assert.Single(result.ExtractedFiles);
        Assert.Equal(1, result.SignatureLinesByExtension[".hdb"]);
    }
}
