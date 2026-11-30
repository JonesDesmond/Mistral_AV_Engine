using System.Globalization;
using System.Text;
using AegisAV.Shared.Models;

namespace AegisAV.Engine.ClamAV;

public sealed class CvdHeader
{
    public string Magic { get; set; } = string.Empty;
    public uint Version { get; set; }
    public long SignatureCount { get; set; }
    public DateTime? BuildTimeUtc { get; set; }
}

/// <summary>Reads version info from the 512-byte header of ClamAV .cvd/.cld files.</summary>
public static class Definitions
{
    public const int HeaderSize = 512;

    /// <summary>
    /// Header layout: "ClamAV-VDB:&lt;build time&gt;:&lt;version&gt;:&lt;sigs&gt;:&lt;flevel&gt;:&lt;md5&gt;:&lt;dsig&gt;:&lt;builder&gt;:&lt;stime&gt;".
    /// The build time uses '-' instead of ':' so the fields are positional.
    /// </summary>
    public static CvdHeader ParseHeader(ReadOnlySpan<byte> header)
    {
        var text = Encoding.ASCII.GetString(header).TrimEnd('\0', ' ', '\r', '\n');
        var f = text.Split(':');
        var h = new CvdHeader { Magic = f.Length > 0 ? f[0] : string.Empty };
        if (f.Length > 2 && uint.TryParse(f[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out var v)) h.Version = v;
        if (f.Length > 3 && long.TryParse(f[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out var s)) h.SignatureCount = s;
        if (f.Length > 8 && long.TryParse(f[8].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var epoch) && epoch > 1_000_000_000)
            h.BuildTimeUtc = DateTimeOffset.FromUnixTimeSeconds(epoch).UtcDateTime;
        else if (f.Length > 1)
        {
            // "14 Nov 2026 07-33 -0500"
            var formats = new[] { "d MMM yyyy HH-mm zzz", "d MMM yyyy H-mm zzz" };
            var raw = f[1].Trim();
            var tz = raw.Length > 5 ? raw[^5..] : "";
            if (tz.Length == 5) raw = raw[..^5] + tz[..3] + ":" + tz[3..];
            if (DateTimeOffset.TryParseExact(raw, formats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var dto))
                h.BuildTimeUtc = dto.UtcDateTime;
        }
        return h;
    }

    public static CvdHeader? ReadHeader(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            Span<byte> buf = stackalloc byte[HeaderSize];
            int read = fs.ReadAtLeast(buf, HeaderSize, throwOnEndOfStream: false);
            var h = ParseHeader(buf[..read]);
            return h.Magic.StartsWith("ClamAV-VDB", StringComparison.Ordinal) ? h : null;
        }
        catch
        {
            return null;
        }
    }

    public static bool HasDefinitions(string dir) =>
        FindDb(dir, "main") != null && FindDb(dir, "daily") != null;

    public static DefinitionsInfo Read(string dir)
    {
        var info = new DefinitionsInfo();
        foreach (var name in new[] { "main", "daily", "bytecode" })
        {
            var path = FindDb(dir, name);
            if (path == null) continue;
            var h = ReadHeader(path);
            if (h == null) continue;
            info.SignatureCount += h.SignatureCount;
            switch (name)
            {
                case "main": info.MainVersion = h.Version; break;
                case "daily": info.DailyVersion = h.Version; break;
                default: info.BytecodeVersion = h.Version; break;
            }
            var t = h.BuildTimeUtc ?? File.GetLastWriteTimeUtc(path);
            if (info.NewestBuildUtc == null || t > info.NewestBuildUtc) info.NewestBuildUtc = t;
        }
        return info;
    }

    /// <summary>freshclam keeps either name.cvd or name.cld (after incremental updates).</summary>
    private static string? FindDb(string dir, string name)
    {
        string? best = null;
        DateTime bestTime = DateTime.MinValue;
        foreach (var ext in new[] { ".cld", ".cvd" })
        {
            var p = Path.Combine(dir, name + ext);
            if (!File.Exists(p)) continue;
            var t = File.GetLastWriteTimeUtc(p);
            if (best == null || t > bestTime)
            {
                best = p;
                bestTime = t;
            }
        }
        return best;
    }
}
