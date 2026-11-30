using AegisAV.Engine.Data;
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
        using var conn = SqliteDb.Open(_dbPath);
        SqliteDb.Exec(conn, """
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
            """);
        Migrate(conn);
    }

    /// <summary>v1 databases lack the status columns. Old rows become "Ignored" so v1 false alarms don't flood the UI.</summary>
    private static void Migrate(SqliteConnection conn)
    {
        var cols = SqliteDb.Columns(conn, "Detections");
        void Add(string name, string ddl)
        {
            if (!cols.Contains(name)) SqliteDb.Exec(conn, $"ALTER TABLE Detections ADD COLUMN {ddl};");
        }
        bool hadStatus = cols.Contains("Status");
        Add("ThreatId", "ThreatId TEXT NOT NULL DEFAULT ''");
        Add("Status", "Status TEXT NOT NULL DEFAULT 'Ignored'");
        Add("Confidence", "Confidence TEXT NOT NULL DEFAULT 'High'");
        Add("Source", "Source TEXT NOT NULL DEFAULT ''");
        Add("IsProtected", "IsProtected INTEGER NOT NULL DEFAULT 0");
        Add("StatusMessage", "StatusMessage TEXT NOT NULL DEFAULT ''");
        if (!hadStatus)
        {
            SqliteDb.Exec(conn, "UPDATE Detections SET Status = 'Quarantined' WHERE Quarantined = 1;");
            SqliteDb.Exec(conn, "UPDATE Detections SET ThreatId = lower(hex(randomblob(16))) WHERE ThreatId = '';");
        }
        SqliteDb.Exec(conn, "CREATE INDEX IF NOT EXISTS IX_Detections_ThreatId ON Detections(ThreatId);");
    }

    public void Add(ThreatInfo t)
    {
        using var conn = SqliteDb.Open(_dbPath);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO Detections(DetectedAtUtc, ThreatName, FilePath, Sha256, DetectionKind, Details, Quarantined,
                                   ThreatId, Status, Confidence, Source, IsProtected, StatusMessage)
            VALUES ($ts, $name, $path, $sha, $kind, $details, $q, $tid, $status, $conf, $src, $prot, $msg);
            """;
        cmd.Parameters.AddWithValue("$ts", t.DetectedAtUtc.ToUniversalTime().ToString("o"));
        cmd.Parameters.AddWithValue("$name", t.ThreatName);
        cmd.Parameters.AddWithValue("$path", t.FilePath);
        cmd.Parameters.AddWithValue("$sha", t.Sha256 ?? string.Empty);
        cmd.Parameters.AddWithValue("$kind", t.DetectionKind);
        cmd.Parameters.AddWithValue("$details", t.Details ?? string.Empty);
        cmd.Parameters.AddWithValue("$q", t.Quarantined ? 1 : 0);
        cmd.Parameters.AddWithValue("$tid", t.Id);
        cmd.Parameters.AddWithValue("$status", t.Status.ToString());
        cmd.Parameters.AddWithValue("$conf", t.Confidence.ToString());
        cmd.Parameters.AddWithValue("$src", t.Source ?? string.Empty);
        cmd.Parameters.AddWithValue("$prot", t.IsProtectedFile ? 1 : 0);
        cmd.Parameters.AddWithValue("$msg", t.StatusMessage ?? string.Empty);
        cmd.ExecuteNonQuery();
    }

    public void UpdateStatus(string threatId, ThreatStatus status, string message = "")
    {
        using var conn = SqliteDb.Open(_dbPath);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE Detections SET Status = $s, StatusMessage = $m, Quarantined = $q WHERE ThreatId = $id;";
        cmd.Parameters.AddWithValue("$s", status.ToString());
        cmd.Parameters.AddWithValue("$m", message);
        cmd.Parameters.AddWithValue("$q", status == ThreatStatus.Quarantined ? 1 : 0);
        cmd.Parameters.AddWithValue("$id", threatId);
        cmd.ExecuteNonQuery();
    }

    public List<ThreatInfo> Recent(int limit = 500) =>
        Query("ORDER BY Id DESC LIMIT $limit", c => c.Parameters.AddWithValue("$limit", limit));

    /// <summary>Detections that still need a decision from the user.</summary>
    public List<ThreatInfo> NeedingAttention() =>
        Query("WHERE Status IN ('Pending','QuarantineFailed') ORDER BY Id DESC LIMIT 500", _ => { });

    public ThreatInfo? Get(string threatId) =>
        Query("WHERE ThreatId = $id LIMIT 1", c => c.Parameters.AddWithValue("$id", threatId)).FirstOrDefault();

    private List<ThreatInfo> Query(string tail, Action<SqliteCommand> bind)
    {
        var list = new List<ThreatInfo>();
        using var conn = SqliteDb.Open(_dbPath);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT DetectedAtUtc, ThreatName, FilePath, Sha256, DetectionKind, Details,
                   ThreatId, Status, Confidence, Source, IsProtected, StatusMessage
            FROM Detections {tail};
            """;
        bind(cmd);
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new ThreatInfo
            {
                DetectedAtUtc = SqliteDb.ParseUtc(reader.GetString(0)),
                ThreatName = reader.GetString(1),
                FilePath = reader.GetString(2),
                Sha256 = reader.GetString(3),
                DetectionKind = reader.GetString(4),
                Details = reader.GetString(5),
                Id = reader.GetString(6),
                Status = Enum.TryParse<ThreatStatus>(reader.GetString(7), out var s) ? s : ThreatStatus.Ignored,
                Confidence = Enum.TryParse<ThreatConfidence>(reader.GetString(8), out var c) ? c : ThreatConfidence.High,
                Source = reader.GetString(9),
                IsProtectedFile = reader.GetInt64(10) != 0,
                StatusMessage = reader.GetString(11)
            });
        }
        return list;
    }

    public void Clear()
    {
        using var conn = SqliteDb.Open(_dbPath);
        SqliteDb.Exec(conn, "DELETE FROM Detections WHERE Status NOT IN ('Pending','QuarantineFailed');");
    }
}
