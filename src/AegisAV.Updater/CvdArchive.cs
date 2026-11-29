using System.Formats.Tar;
using System.Globalization;
using System.IO.Compression;
using System.Text;

namespace AegisAV.Updater;

public sealed class CvdHeader
{
    public string Magic { get; set; } = string.Empty;
    public uint Version { get; set; }
    public DateTime? TimeUtc { get; set; }
    public string? Md5OfBody { get; set; }
    public int SignatureCountField { get; set; }
    public long FileSize { get; set; }
}

/// <summary>
/// Parser for ClamAV .cvd/.cld container files: a 512-byte ASCII header
/// ("ClamAV-VDB:...") followed by a (usually gzip-compressed) tar archive
/// holding the raw signature files (.hdb/.hsb/.ndb/.ldb/...).
/// </summary>
public static class CvdArchive
{
    public const int HeaderSize = 512;

    public sealed class ExtractResult
    {
        public List<string> ExtractedFiles { get; } = new();
        public Dictionary<string, long> SignatureLinesByExtension { get; } = new();
    }

    public static CvdHeader ReadHeader(string path)
    {
        using var fs = File.OpenRead(path);
        return ReadHeader(fs, fs.Length);
    }

    public static CvdHeader ReadHeader(Stream stream, long fileSize)
    {
        var header = new byte[HeaderSize];
        int read = 0;
        while (read < HeaderSize)
        {
            int r = stream.Read(header, read, HeaderSize - read);
            if (r <= 0) break;
            read += r;
        }
        var text = Encoding.ASCII.GetString(header).TrimEnd('\0', ' ', '\r', '\n');
        var fields = text.Split(':');

        var result = new CvdHeader { FileSize = fileSize };
        if (fields.Length > 0) result.Magic = fields[0];

        uint? version = null;
        int? sigCount = null;
        long? epoch = null;
        foreach (var raw in fields.Skip(1))
        {
            var f = raw.Trim();
            if (f.Length == 32 && f.All(Uri.IsHexDigit) && result.Md5OfBody == null)
            {
                result.Md5OfBody = f.ToUpperInvariant();
                continue;
            }
            if (version == null && uint.TryParse(f, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v))
            {
                version = v;
                continue;
            }
            if (epoch == null && long.TryParse(f, NumberStyles.Integer, CultureInfo.InvariantCulture, out var l) && l > 1_000_000_000L)
            {
                epoch = l;
                continue;
            }
            if (sigCount == null && int.TryParse(f, NumberStyles.Integer, CultureInfo.InvariantCulture, out var sc))
            {
                sigCount = sc;
            }
        }

        result.Version = version ?? 0;
        result.SignatureCountField = sigCount ?? 0;
        if (epoch is { } e)
            result.TimeUtc = DateTimeOffset.FromUnixTimeSeconds(e).UtcDateTime;
        else
        {
            var formats = new[] { "d MMM yyyy H-mm-ss", "d MMM yyyy HH-mm-ss", "d MMM yyyy H:mm:ss", "d MMM yyyy HH:mm:ss" };
            foreach (var raw in fields.Skip(1))
            {
                var f = raw.Trim();
                if (DateTime.TryParse(f, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dt) ||
                    DateTime.TryParseExact(f, formats, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out dt))
                {
                    result.TimeUtc = DateTime.SpecifyKind(dt, DateTimeKind.Utc);
                    break;
                }
            }
        }
        return result;
    }

    public static bool LooksLikeCvd(string path)
    {
        try
        {
            var header = ReadHeader(path);
            return header.Magic.StartsWith("ClamAV-VDB", StringComparison.Ordinal);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Strips the 512-byte header and extracts the internal tar (gzip-compressed
    /// for .cvd, plain for .cld) into <paramref name="destDir"/>.
    /// </summary>
    public static async Task<ExtractResult> ExtractAsync(string cvdPath, string destDir,
        IProgress<double>? progress = null, CancellationToken ct = default)
    {
        Directory.CreateDirectory(destDir);

        int b0, b1;
        using (var fs = File.OpenRead(cvdPath))
        {
            fs.Position = HeaderSize;
            b0 = fs.ReadByte();
            b1 = fs.ReadByte();
        }
        bool gzipByMagic = b0 == 0x1F && b1 == 0x8B;

        try
        {
            return await ExtractCoreAsync(cvdPath, destDir, gzipByMagic, progress, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // some .cld/.cvd variants use the opposite compression: retry once with the other mode
            return await ExtractCoreAsync(cvdPath, destDir, !gzipByMagic, progress, ct).ConfigureAwait(false);
        }
    }

    private static async Task<ExtractResult> ExtractCoreAsync(string cvdPath, string destDir, bool useGzip,
        IProgress<double>? progress, CancellationToken ct)
    {
        var result = new ExtractResult();

        using var fs = File.OpenRead(cvdPath);
        var body = new MemoryStream();
        fs.Position = HeaderSize;
        await fs.CopyToAsync(body, ct).ConfigureAwait(false);
        body.Position = 0;

        Stream tarStream = useGzip
            ? new GZipStream(body, CompressionMode.Decompress)
            : body;

        long total = Math.Max(1, body.Length);

        using (var reader = new TarReader(tarStream))
        {
            TarEntry? entry;
            while ((entry = await reader.GetNextEntryAsync(false, ct).ConfigureAwait(false)) != null)
            {
                if (entry.DataStream == null)
                    continue;

                var safeName = Path.GetFileName(entry.Name.Replace('\\', '/'));
                if (safeName.Length == 0) continue;

                var dest = Path.Combine(destDir, safeName);
                if (entry.DataStream != null)
                {
                    using var outFs = new FileStream(dest, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20, FileOptions.Asynchronous);
                    await entry.DataStream.CopyToAsync(outFs, 1 << 20, ct).ConfigureAwait(false);
                }

                result.ExtractedFiles.Add(dest);

                var ext = Path.GetExtension(safeName).ToLowerInvariant();
                if (ext is ".hdb" or ".hsb" or ".ndb" or ".ldb" or ".db" or ".fp" or ".mdb" or ".mdb2" or ".wdb")
                {
                    long lines = 0;
                    using (var sr = new StreamReader(dest))
                    {
                        while (await sr.ReadLineAsync(ct).ConfigureAwait(false) != null)
                            lines++;
                    }
                    result.SignatureLinesByExtension[ext] =
                        result.SignatureLinesByExtension.TryGetValue(ext, out var prev) ? prev + lines : lines;
                }

                progress?.Report(Math.Min(100.0, body.Position * 100.0 / total));
            }
        }
        return result;
    }
}
