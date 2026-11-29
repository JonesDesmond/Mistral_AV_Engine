namespace AegisAV.Engine.Signatures;

/// <summary>
/// Parsed ClamAV hexadecimal byte-sequence signature (ndb/ldb style).
/// Supports literal bytes, "??" single-byte wildcards, "*" (zero or more bytes)
/// and "{n}" / "{n-m}" bounded jumps.
/// </summary>
public sealed class HexSignature
{
    private const int MaxJump = 65536;

    private enum TokenKind { Literal, AnyByte, Jump }

    private struct Token
    {
        public TokenKind Kind;
        public byte[]? Bytes;
        public int Min;
        public int Max;
    }

    private readonly List<Token> _tokens = new();
    private byte[]? _firstLiteral;

    public string Name { get; }
    public string RawPattern { get; }
    public string? TargetDescription { get; }
    public int? FixedOffset { get; private set; }

    private HexSignature(string name, string rawPattern, string? targetDescription)
    {
        Name = name;
        RawPattern = rawPattern;
        TargetDescription = targetDescription;
    }

    public static HexSignature Parse(string name, string hexPattern, string? targetDescription = null, string? offset = null)
    {
        var sig = new HexSignature(name, hexPattern, targetDescription);
        sig.FixedOffset = ParseOffset(offset);

        var literal = new List<byte>();
        void FlushLiteral()
        {
            if (literal.Count > 0)
            {
                sig._tokens.Add(new Token { Kind = TokenKind.Literal, Bytes = literal.ToArray() });
                literal.Clear();
            }
        }

        int i = 0;
        while (i < hexPattern.Length)
        {
            char c = hexPattern[i];
            if (c == '{')
            {
                FlushLiteral();
                int close = hexPattern.IndexOf('}', i);
                if (close < 0) throw new FormatException($"Unterminated jump in pattern: {hexPattern}");
                var body = hexPattern[(i + 1)..close];
                int dash = body.IndexOf('-');
                int min, max;
                if (dash >= 0)
                {
                    min = int.Parse(body[..dash]);
                    var maxPart = body[(dash + 1)..];
                    max = maxPart.Length == 0 ? MaxJump : int.Parse(maxPart);
                }
                else
                {
                    min = max = int.Parse(body);
                }
                sig._tokens.Add(new Token { Kind = TokenKind.Jump, Min = min, Max = Math.Min(max, MaxJump) });
                i = close + 1;
            }
            else if (c == '*')
            {
                FlushLiteral();
                sig._tokens.Add(new Token { Kind = TokenKind.Jump, Min = 0, Max = MaxJump });
                i++;
            }
            else if (c == '?')
            {
                FlushLiteral();
                sig._tokens.Add(new Token { Kind = TokenKind.AnyByte });
                i += (i + 1 < hexPattern.Length && hexPattern[i + 1] == '?') ? 2 : 1;
            }
            else if (Uri.IsHexDigit(c))
            {
                if (i + 1 >= hexPattern.Length || !Uri.IsHexDigit(hexPattern[i + 1]))
                    throw new FormatException($"Odd-length hex digit in pattern: {hexPattern}");
                literal.Add(Convert.ToByte(hexPattern.Substring(i, 2), 16));
                i += 2;
            }
            else
            {
                i++;
            }
        }
        FlushLiteral();

        foreach (var t in sig._tokens)
        {
            if (t.Kind == TokenKind.Literal && t.Bytes is { Length: > 0 })
            {
                sig._firstLiteral = t.Bytes;
                break;
            }
        }
        return sig;
    }

    private static int? ParseOffset(string? offset)
    {
        if (string.IsNullOrWhiteSpace(offset) || offset == "*") return null;
        if (offset.StartsWith("EOF", StringComparison.OrdinalIgnoreCase)) return null;
        return int.TryParse(offset, out var n) ? n : null;
    }

    public bool HasLiteral => _tokens.Any(t => t.Kind == TokenKind.Literal);

    public bool Matches(ReadOnlySpan<byte> data)
    {
        if (_tokens.Count == 0) return false;
        if (!_tokens.Any(t => t.Kind is TokenKind.Literal or TokenKind.AnyByte)) return false;

        if (FixedOffset is int off)
            return off >= 0 && off <= data.Length && MatchTokens(0, off, data);

        if (_firstLiteral is { Length: > 0 } first)
        {
            int pos = 0;
            while (pos <= data.Length - first.Length)
            {
                int idx = data.Slice(pos).IndexOf(first);
                if (idx < 0) return false;
                int start = pos + idx;
                if (MatchTokens(0, start, data)) return true;
                pos = start + 1;
            }
            return false;
        }

        return MatchTokens(0, 0, data);
    }

    private bool MatchTokens(int tokenIndex, int pos, ReadOnlySpan<byte> data)
    {
        if (tokenIndex >= _tokens.Count) return true;
        var t = _tokens[tokenIndex];
        switch (t.Kind)
        {
            case TokenKind.Literal:
                if (t.Bytes is null || pos + t.Bytes.Length > data.Length) return false;
                if (!data.Slice(pos, t.Bytes.Length).SequenceEqual(t.Bytes)) return false;
                return MatchTokens(tokenIndex + 1, pos + t.Bytes.Length, data);
            case TokenKind.AnyByte:
                if (pos >= data.Length) return false;
                return MatchTokens(tokenIndex + 1, pos + 1, data);
            case TokenKind.Jump:
                int max = Math.Min(t.Max, data.Length - pos);
                for (int k = t.Min; k <= max; k++)
                {
                    if (MatchTokens(tokenIndex + 1, pos + k, data)) return true;
                }
                return false;
            default:
                return false;
        }
    }
}
