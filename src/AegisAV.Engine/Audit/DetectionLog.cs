using AegisAV.Shared.Models;
using Microsoft.Data.Sqlite;

namespace AegisAV.Engine.Audit;

/// <summary>SQLite-backed detection history shared by the app and the service.</summary>
public sealed class DetectionLog
{
    private readonly string _dbPath;

    public DetectionLog(string databasePath)
    {
        _dbPath = databasePath;
        var parent = Path.GetDirectoryName(_dbPath);
        if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS Detections(
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                DetectedAtUtc TEXT NOT NULL,
                ThreatName TEXT NOT NULL,
                FilePath TEXT NOT NULL,
                Sha256 TEXT NOT NULL,
                DetectionKind TEXT NOT NULL,
                Details TEXT NOT NULL,
                Quarantined INTEGER NOT NULL
            );
            """;
        cmd.ExecuteNonQuery();
    }

    private SqliteConnection Open()
    {
        var conn = new SqliteConnection($"Data Source={_dbPath};Pooling=False");
        conn.Open();
        return conn;
    }

    public void Add(ThreatInfo t)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO Detections(DetectedAtUtc, ThreatName, FilePath, Sha256, DetectionKind, Details, Quarantined)
            VALUES ($ts, $name, $path, $sha, $kind, $details, $q);
            """;
        cmd.Parameters.AddWithValue("$ts", t.DetectedAtUtc.ToString("o"));
        cmd.Parameters.AddWithValue("$name", t.ThreatName);
        cmd.Parameters.AddWithValue("$path", t.FilePath);
        cmd.Parameters.AddWithValue("$sha", t.Sha256);
        cmd.Parameters.AddWithValue("$kind", t.DetectionKind);
        cmd.Parameters.AddWithValue("$details", t.Details);
        cmd.Parameters.AddWithValue("$q", t.Quarantined ? 1 : 0);
        cmd.ExecuteNonQuery();
    }

    public List<ThreatInfo> Recent(int limit = 500)
    {
        var list = new List<ThreatInfo>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT DetectedAtUtc, ThreatName, FilePath, Sha256, DetectionKind, Details, Quarantined
            FROM Detections ORDER BY Id DESC LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$limit", limit);
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new ThreatInfo
            {
                DetectedAtUtc = DateTime.Parse(reader.GetString(0)),
                ThreatName = reader.GetString(1),
                FilePath = reader.GetString(2),
                Sha256 = reader.GetString(3),
                DetectionKind = reader.GetString(4),
                Details = reader.GetString(5),
                Quarantined = reader.GetInt64(6) != 0
            });
        }
        return list;
    }

    public void Clear()
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM Detections;";
        cmd.ExecuteNonQuery();
    }
}
