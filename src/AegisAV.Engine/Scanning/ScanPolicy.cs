using System.Runtime.InteropServices;
using AegisAV.Shared;

namespace AegisAV.Engine.Scanning;

/// <summary>
/// Decides which paths are skipped. User exclusions can be:
///  - a full path ("C:\Games")         -> that file/folder and everything under it
///  - an extension ("*.iso")           -> files with that extension
///  - anything else ("steamapps")      -> any path containing that text
/// All comparisons are case-insensitive.
/// </summary>
public sealed class ScanPolicy
{
    private static readonly string[] BuiltInContains =
    {
        "\\$recycle.bin\\", "\\system volume information\\", "\\windows\\winsxs\\", "\\windows\\servicing\\",
        "\\windows\\installer\\", "\\windows\\csc\\", "\\$windows.~bt\\", "\\$windows.~ws\\", "\\windows\\softwaredistribution\\download\\"
    };

    private static readonly string[] BuiltInFileNames = { "pagefile.sys", "hiberfil.sys", "swapfile.sys", "dumpstack.log.tmp" };

    private readonly List<string> _prefixes = new();
    private readonly List<string> _extensions = new();
    private readonly List<string> _contains = new();

    public ScanPolicy(IEnumerable<string>? userExclusions = null, IEnumerable<string>? extraPrefixes = null)
    {
        _contains.AddRange(BuiltInContains);
        foreach (var p in extraPrefixes ?? Array.Empty<string>()) AddPrefix(p);
        foreach (var raw in userExclusions ?? Array.Empty<string>()) AddUserExclusion(raw);
    }

    /// <summary>Policy with the user's exclusions plus AegisAV's own data and engine folders.</summary>
    public static ScanPolicy FromSettings(AppSettings settings, string? clamAvDirectory = null)
    {
        var own = new List<string> { DataPaths.DataDir };
        if (!string.IsNullOrEmpty(clamAvDirectory)) own.Add(clamAvDirectory);
        return new ScanPolicy(settings.Exclusions, own);
    }

    private void AddUserExclusion(string raw)
    {
        var e = raw.Trim().Trim('"');
        if (e.Length == 0) return;
        if (e.StartsWith("*.", StringComparison.Ordinal))
            _extensions.Add(e[1..].ToLowerInvariant());
        else if (e.Length >= 2 && (e[1] == ':' || e.StartsWith("\\\\", StringComparison.Ordinal)))
            AddPrefix(e);
        else
            _contains.Add(e.Replace('/', '\\').ToLowerInvariant());
    }

    private void AddPrefix(string path)
    {
        var p = NormalizePath(path).TrimEnd('\\').ToLowerInvariant();
        if (p.Length > 0) _prefixes.Add(p);
    }

    /// <summary>Unifies separators, strips the \\?\ prefix and expands 8.3 short names (PROGRA~1) so all path forms match.</summary>
    private static string NormalizePath(string path)
    {
        var p = path.Replace('/', '\\');
        if (p.StartsWith(@"\\?\UNC\", StringComparison.Ordinal)) p = @"\\" + p[7..];
        else if (p.StartsWith(@"\\?\", StringComparison.Ordinal)) p = p[4..];
        if (OperatingSystem.IsWindows())
        {
            try
            {
                var sb = new System.Text.StringBuilder(1024);
                uint len = GetLongPathNameW(p, sb, (uint)sb.Capacity);
                if (len > 0 && len <= (uint)sb.Capacity) p = sb.ToString();
            }
            catch { }
        }
        return p;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetLongPathNameW(string lpszShortPath, System.Text.StringBuilder lpszLongPath, uint cchBuffer);

    public bool IsExcluded(string path)
    {
        var lower = NormalizePath(path).ToLowerInvariant();
        var withSep = lower.EndsWith('\\') ? lower : lower + "\\";

        foreach (var prefix in _prefixes)
            if (withSep.StartsWith(prefix + "\\", StringComparison.Ordinal)) return true;

        foreach (var c in _contains)
            if (withSep.Contains(c, StringComparison.Ordinal)) return true;

        var trimmed = lower.TrimEnd('\\');
        var name = trimmed[(trimmed.LastIndexOf('\\') + 1)..];
        foreach (var f in BuiltInFileNames)
            if (name == f) return true;

        if (_extensions.Count > 0)
        {
            var ext = Path.GetExtension(name);
            foreach (var e in _extensions)
                if (ext == e) return true;
        }
        return false;
    }
}
