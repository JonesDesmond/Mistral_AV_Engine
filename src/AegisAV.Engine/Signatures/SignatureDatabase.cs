namespace AegisAV.Engine.Signatures;

/// <summary>
/// In-memory signature store. Hash signatures live in per-algorithm
/// dictionaries (hex -&gt; threat name); byte-sequence signatures are kept
/// as parsed <see cref="HexSignature"/> instances.
/// </summary>
public sealed class SignatureDatabase
{
    private static readonly string[] HashExtensions = { ".hdb", ".hsb" };
    private static readonly string[] PatternExtensions = { ".ndb", ".ldb", ".db" };

    private readonly Dictionary<string, Dictionary<string, string>> _hashes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["MD5"] = new(StringComparer.OrdinalIgnoreCase),
        ["SHA1"] = new(StringComparer.OrdinalIgnoreCase),
        ["SHA256"] = new(StringComparer.OrdinalIgnoreCase)
    };

    private readonly List<HexSignature> _patterns = new();
    private readonly List<string> _loadedFiles = new();

    public long HashSignatureCount => _hashes.Values.Sum(h => h.Count);
    public long PatternSignatureCount => _patterns.Count;
    public long SignatureCount => HashSignatureCount + PatternSignatureCount;
    public IReadOnlyList<string> LoadedFiles => _loadedFiles;

    public void AddHash(string algorithm, string hex, string name)
    {
        var algo = algorithm.ToUpperInvariant();
        if (!_hashes.ContainsKey(algo)) _hashes[algo] = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        _hashes[algo][hex.ToUpperInvariant()] = name;
    }

    public string? MatchHash(string algorithm, string hex)
    {
        if (hex is null) return null;
        return _hashes.TryGetValue(algorithm.ToUpperInvariant(), out var set)
            && set.TryGetValue(hex.ToUpperInvariant(), out var name)
            ? name
            : null;
    }

    public List<(string Name, HexSignature Signature)> MatchPatterns(ReadOnlySpan<byte> data)
    {
        var matches = new List<(string Name, HexSignature Signature)>();
        foreach (var pattern in _patterns)
        {
            if (pattern.Matches(data))
                matches.Add((pattern.Name, pattern));
        }
        return matches;
    }

    public void LoadDirectory(string directory)
    {
        if (!Directory.Exists(directory)) return;
        foreach (var file in Directory.EnumerateFiles(directory, "*.*", SearchOption.AllDirectories).OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
        {
            var ext = Path.GetExtension(file).ToLowerInvariant();
            if (HashExtensions.Contains(ext) || PatternExtensions.Contains(ext))
            {
                try { LoadFile(file); }
                catch { /* skip unreadable signature files */ }
            }
        }
    }

    public void LoadFile(string path)
    {
        var ext = Path.GetExtension(path).ToLowerInvariant();
        using var reader = new StreamReader(path);
        string? line;
        long lineNo = 0;
        while ((line = reader.ReadLine()) != null)
        {
            lineNo++;
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#')) continue;
            try
            {
                switch (ext)
                {
                    case ".hdb":
                    case ".hsb":
                        ParseHashLine(line);
                        break;
                    case ".ndb":
                        ParseNdbLine(line);
                        break;
                    case ".ldb":
                    case ".db":
                        ParseLdbLine(line);
                        break;
                }
            }
            catch (FormatException)
            {
                // skip malformed line
            }
        }
        _loadedFiles.Add(path);
    }

    private void ParseHashLine(string line)
    {
        // hdb: md5:size:name   hsb: sha256:size:name   (also tolerates sha1:...)
        var parts = line.Split(':');
        if (parts.Length < 3) return;
        var hex = parts[0].Trim();
        if (hex.Length is not (32 or 40 or 64) || !hex.All(Uri.IsHexDigit)) return;
        var algo = hex.Length switch { 32 => "MD5", 40 => "SHA1", _ => "SHA256" };
        var name = string.Join(':', parts.Skip(2)).Trim();
        if (name.Length == 0) name = "ClamAV.Hash";
        AddHash(algo, hex, name);
    }

    private void ParseNdbLine(string line)
    {
        // name:target:offset:hexpattern
        var parts = line.Split(':');
        if (parts.Length < 4) return;
        var name = parts[0].Trim();
        var target = parts[1].Trim();
        var offset = parts[2].Trim();
        var hex = parts[3].Trim();
        if (name.Length == 0 || hex.Length == 0) return;
        _patterns.Add(HexSignature.Parse(name, hex, target, offset));
    }

    private void ParseLdbLine(string line)
    {
        // name;target;logical;subset;offset;hexsig[;hexsig...]
        var parts = line.Split(';');
        if (parts.Length < 2) return;
        var name = parts[0].Trim();
        if (name.Length == 0) return;
        string? offset = parts.Length > 4 ? parts[4].Trim() : null;
        for (int i = 1; i < parts.Length; i++)
        {
            var candidate = parts[i].Trim();
            if (candidate.Length >= 8 && candidate.All(c => Uri.IsHexDigit(c) || c is '?' or '*' or '{' or '}' or '-'))
            {
                try
                {
                    var sig = HexSignature.Parse(name, candidate, null, offset);
                    if (sig.HasLiteral) _patterns.Add(sig);
                }
                catch (FormatException) { }
            }
        }
    }
}
