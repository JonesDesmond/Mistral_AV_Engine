using AegisAV.Engine.Data;
using AegisAV.Shared.Models;

namespace AegisAV.Engine.Audit;

/// <summary>
/// Files the user has said are safe. Hash entries follow the file content; path entries
/// cover a file or a whole folder.
/// </summary>
public sealed class AllowList
{
    private readonly string _dbPath;

    public event Action? Changed;

    public AllowList(string databasePath)
    {
        _dbPath = databasePath;
        using var conn = SqliteDb.Open(_dbPath);
        SqliteDb.Exec(conn, """
            CREATE TABLE IF NOT EXISTS AllowList(
                Id TEXT PRIMARY KEY,
                Kind TEXT NOT NULL,
                Value TEXT NOT NULL COLLATE NOCASE,
                DisplayName TEXT NOT NULL,
                AddedUtc TEXT NOT NULL,
                UNIQUE(Kind, Value)
            );
            """);
    }

    public void AddHash(string sha256, string displayName) => Add(AllowKind.Hash, sha256.ToUpperInvariant(), displayName);

    public void AddPath(string path, string? displayName = null) =>
        Add(AllowKind.Path, Normalize(path), displayName ?? path);

    private void Add(AllowKind kind, string value, string displayName)
    {
        if (string.IsNullOrWhiteSpace(value)) return;
        using var conn = SqliteDb.Open(_dbPath);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO AllowList(Id, Kind, Value, DisplayName, AddedUtc) VALUES ($id, $k, $v, $n, $t)
            ON CONFLICT(Kind, Value) DO UPDATE SET DisplayName = excluded.DisplayName;
            """;
        cmd.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
        cmd.Parameters.AddWithValue("$k", kind.ToString());
        cmd.Parameters.AddWithValue("$v", value);
        cmd.Parameters.AddWithValue("$n", displayName);
        cmd.Parameters.AddWithValue("$t", DateTime.UtcNow.ToString("o"));
        cmd.ExecuteNonQuery();
        Changed?.Invoke();
    }

    public void Remove(string id)
    {
        using var conn = SqliteDb.Open(_dbPath);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM AllowList WHERE Id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
        Changed?.Invoke();
    }

    public List<AllowListEntry> List()
    {
        var list = new List<AllowListEntry>();
        using var conn = SqliteDb.Open(_dbPath);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Id, Kind, Value, DisplayName, AddedUtc FROM AllowList ORDER BY AddedUtc DESC;";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            list.Add(new AllowListEntry
            {
                Id = r.GetString(0),
                Kind = Enum.TryParse<AllowKind>(r.GetString(1), out var k) ? k : AllowKind.Hash,
                Value = r.GetString(2),
                DisplayName = r.GetString(3),
                AddedUtc = SqliteDb.ParseUtc(r.GetString(4))
            });
        }
        return list;
    }

    public bool IsAllowed(string path, string? sha256)
    {
        var normalized = Normalize(path);
        foreach (var e in List())
        {
            if (e.Kind == AllowKind.Hash && sha256 != null && e.Value.Equals(sha256, StringComparison.OrdinalIgnoreCase))
                return true;
            if (e.Kind == AllowKind.Path && IsSameOrUnder(normalized, e.Value))
                return true;
        }
        return false;
    }

    internal static bool IsSameOrUnder(string path, string root)
    {
        if (path.Equals(root, StringComparison.OrdinalIgnoreCase)) return true;
        var withSep = root.EndsWith('\\') ? root : root + "\\";
        return path.StartsWith(withSep, StringComparison.OrdinalIgnoreCase);
    }

    internal static string Normalize(string path)
    {
        try { path = Path.GetFullPath(path); } catch { }
        return path.Replace('/', '\\').TrimEnd('\\');
    }
}
