using Microsoft.Data.Sqlite;

namespace AegisAV.Engine.Data;

/// <summary>Opens aegis.db with settings suitable for being shared by the app and the service.</summary>
internal static class SqliteDb
{
    private static readonly HashSet<string> Initialized = new(StringComparer.OrdinalIgnoreCase);

    public static SqliteConnection Open(string path)
    {
        // Default Timeout = how long to wait for the other process's lock before failing
        var conn = new SqliteConnection($"Data Source={path};Pooling=False;Default Timeout=15");
        conn.Open();
        lock (Initialized)
        {
            if (Initialized.Add(path))
            {
                try { Exec(conn, "PRAGMA journal_mode=WAL;"); } catch { /* read-only or busy: keep default */ }
            }
        }
        return conn;
    }

    public static void Exec(SqliteConnection conn, string sql)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    public static HashSet<string> Columns(SqliteConnection conn, string table)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"PRAGMA table_info({table});";
        using var r = cmd.ExecuteReader();
        while (r.Read()) set.Add(r.GetString(1));
        return set;
    }

    public static DateTime ParseUtc(string s) =>
        DateTime.Parse(s, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal);
}
