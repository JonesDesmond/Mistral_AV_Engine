using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using AegisAV.Shared.Models;
using Microsoft.Data.Sqlite;

namespace AegisAV.Engine.Quarantine;

/// <summary>
/// Encrypted quarantine vault. Files are AES-256-GCM encrypted with a random
/// per-file key (itself DPAPI-protected with the current user's scope), stored
/// under the quarantine directory with a restrictive ACL, and the original file
/// is deleted. Metadata lives in a local SQLite database so items can be
/// restored or permanently deleted later.
/// </summary>
public sealed class QuarantineManager
{
    public const string Magic = "QAV1";
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private static readonly byte[] Entropy = "AegisAV-Quarantine-v1"u8.ToArray();

    private readonly string _dir;
    private readonly string _dbPath;

    public string QuarantineDirectory => _dir;

    public QuarantineManager(string quarantineDir, string databasePath)
    {
        _dir = quarantineDir;
        _dbPath = databasePath;
        Directory.CreateDirectory(_dir);
        var parent = Path.GetDirectoryName(_dbPath);
        if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        using var conn = Open();
        Exec(conn, """
            CREATE TABLE IF NOT EXISTS Quarantine(
                Id TEXT PRIMARY KEY,
                OriginalPath TEXT NOT NULL,
                ThreatName TEXT NOT NULL,
                Sha256 TEXT NOT NULL,
                SizeBytes INTEGER NOT NULL,
                DetectedAtUtc TEXT NOT NULL,
                FileName TEXT NOT NULL,
                KeyBlob TEXT NOT NULL,
                Restored INTEGER NOT NULL DEFAULT 0
            );
            """);
    }

    private SqliteConnection Open()
    {
        var conn = new SqliteConnection($"Data Source={_dbPath};Pooling=False");
        conn.Open();
        return conn;
    }

    private static void Exec(SqliteConnection conn, string sql)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    public async Task<QuarantineRecord> QuarantineAsync(ThreatInfo threat, CancellationToken ct = default)
    {
        var id = Guid.NewGuid().ToString("N");
        var fileName = id + ".qav";
        var dest = Path.Combine(_dir, fileName);

        byte[] plain;
        using (var fs = new FileStream(threat.FilePath, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete, 1 << 20, FileOptions.Asynchronous | FileOptions.SequentialScan))
        {
            plain = new byte[fs.Length];
            int off = 0, r;
            while (off < plain.Length && (r = await fs.ReadAsync(plain.AsMemory(off), ct).ConfigureAwait(false)) > 0)
                off += r;
            if (off < plain.Length) Array.Resize(ref plain, off);
        }

        var key = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var tag = new byte[TagSize];
        var cipher = new byte[plain.Length];
        using (var aes = new AesGcm(key, TagSize))
            aes.Encrypt(nonce, plain, cipher, tag);

        using (var outFs = new FileStream(dest, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 20, FileOptions.Asynchronous))
        {
            var magic = new byte[] { (byte)'Q', (byte)'A', (byte)'V', (byte)'1' };
            await outFs.WriteAsync(magic, ct).ConfigureAwait(false);
            await outFs.WriteAsync(nonce, ct).ConfigureAwait(false);
            await outFs.WriteAsync(tag, ct).ConfigureAwait(false);
            await outFs.WriteAsync(cipher, ct).ConfigureAwait(false);
        }

        RestrictPermissions(dest);

        var protectedKey = ProtectedData.Protect(key, Entropy, DataProtectionScope.CurrentUser);

        var record = new QuarantineRecord
        {
            Id = id,
            OriginalPath = threat.FilePath,
            ThreatName = threat.ThreatName,
            Sha256 = threat.Sha256,
            SizeBytes = plain.Length,
            DetectedAtUtc = threat.DetectedAtUtc,
            QuarantineFileName = fileName,
            Restored = false
        };

        using (var conn = Open())
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = """
                INSERT INTO Quarantine(Id, OriginalPath, ThreatName, Sha256, SizeBytes, DetectedAtUtc, FileName, KeyBlob, Restored)
                VALUES ($id, $path, $threat, $sha, $size, $ts, $file, $key, 0);
                """;
            cmd.Parameters.AddWithValue("$id", record.Id);
            cmd.Parameters.AddWithValue("$path", record.OriginalPath);
            cmd.Parameters.AddWithValue("$threat", record.ThreatName);
            cmd.Parameters.AddWithValue("$sha", record.Sha256);
            cmd.Parameters.AddWithValue("$size", record.SizeBytes);
            cmd.Parameters.AddWithValue("$ts", record.DetectedAtUtc.ToString("o"));
            cmd.Parameters.AddWithValue("$file", record.QuarantineFileName);
            cmd.Parameters.AddWithValue("$key", Convert.ToBase64String(protectedKey));
            cmd.ExecuteNonQuery();
        }

        for (int attempt = 0; attempt < 3; attempt++)
        {
            try { File.Delete(threat.FilePath); break; }
            catch
            {
                if (attempt < 2) await Task.Delay(250, ct).ConfigureAwait(false);
            }
        }

        return record;
    }

    public async Task<string> RestoreAsync(string id, string destinationDirectory, CancellationToken ct = default)
    {
        var (record, keyBlob) = GetRecordWithKey(id);
        var src = Path.Combine(_dir, record.QuarantineFileName);
        byte[] fileBytes;
        using (var fs = new FileStream(src, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20, FileOptions.Asynchronous))
        {
            fileBytes = new byte[fs.Length];
            int off = 0, r;
            while (off < fileBytes.Length && (r = await fs.ReadAsync(fileBytes.AsMemory(off), ct).ConfigureAwait(false)) > 0)
                off += r;
        }

        if (fileBytes.Length < 4 + NonceSize + TagSize || !fileBytes.AsSpan(0, 4).SequenceEqual("QAV1"u8))
            throw new InvalidDataException("Quarantine file is corrupted or not a QAV1 vault entry.");

        var key = ProtectedData.Unprotect(Convert.FromBase64String(keyBlob), Entropy, DataProtectionScope.CurrentUser);
        var nonce = fileBytes.AsSpan(4, NonceSize).ToArray();
        var tag = fileBytes.AsSpan(4 + NonceSize, TagSize).ToArray();
        var cipher = fileBytes.AsSpan(4 + NonceSize + TagSize).ToArray();
        var plain = new byte[cipher.Length];
        using (var aes = new AesGcm(key, TagSize))
            aes.Decrypt(nonce, cipher, tag, plain);

        Directory.CreateDirectory(destinationDirectory);
        var dest = Path.Combine(destinationDirectory, Path.GetFileName(record.OriginalPath));
        if (File.Exists(dest))
            dest = Path.Combine(destinationDirectory, $"{Path.GetFileNameWithoutExtension(dest)} ({id[..8]}){Path.GetExtension(dest)}");
        using (var outFs = new FileStream(dest, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 20, FileOptions.Asynchronous))
            await outFs.WriteAsync(plain, ct).ConfigureAwait(false);

        using (var conn = Open())
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "UPDATE Quarantine SET Restored = 1 WHERE Id = $id;";
            cmd.Parameters.AddWithValue("$id", id);
            cmd.ExecuteNonQuery();
        }
        return dest;
    }

    public Task DeletePermanentlyAsync(string id, CancellationToken ct = default)
    {
        var record = GetRecord(id);
        var src = Path.Combine(_dir, record.QuarantineFileName);
        try
        {
            if (File.Exists(src))
            {
                File.SetAttributes(src, FileAttributes.Normal);
                File.Delete(src);
            }
        }
        catch { }
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM Quarantine WHERE Id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
        return Task.CompletedTask;
    }

    public List<QuarantineRecord> List()
    {
        var list = new List<QuarantineRecord>();
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Id, OriginalPath, ThreatName, Sha256, SizeBytes, DetectedAtUtc, FileName, Restored FROM Quarantine ORDER BY DetectedAtUtc DESC;";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new QuarantineRecord
            {
                Id = reader.GetString(0),
                OriginalPath = reader.GetString(1),
                ThreatName = reader.GetString(2),
                Sha256 = reader.GetString(3),
                SizeBytes = reader.GetInt64(4),
                DetectedAtUtc = DateTime.Parse(reader.GetString(5)),
                QuarantineFileName = reader.GetString(6),
                Restored = reader.GetInt64(7) != 0
            });
        }
        return list;
    }

    private QuarantineRecord GetRecord(string id)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Id, OriginalPath, ThreatName, Sha256, SizeBytes, DetectedAtUtc, FileName, Restored FROM Quarantine WHERE Id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) throw new InvalidOperationException($"Quarantine record '{id}' not found.");
        return new QuarantineRecord
        {
            Id = reader.GetString(0),
            OriginalPath = reader.GetString(1),
            ThreatName = reader.GetString(2),
            Sha256 = reader.GetString(3),
            SizeBytes = reader.GetInt64(4),
            DetectedAtUtc = DateTime.Parse(reader.GetString(5)),
            QuarantineFileName = reader.GetString(6),
            Restored = reader.GetInt64(7) != 0
        };
    }

    private (QuarantineRecord Record, string KeyBlob) GetRecordWithKey(string id)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Id, OriginalPath, ThreatName, Sha256, SizeBytes, DetectedAtUtc, FileName, KeyBlob, Restored FROM Quarantine WHERE Id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) throw new InvalidOperationException($"Quarantine record '{id}' not found.");
        var record = new QuarantineRecord
        {
            Id = reader.GetString(0),
            OriginalPath = reader.GetString(1),
            ThreatName = reader.GetString(2),
            Sha256 = reader.GetString(3),
            SizeBytes = reader.GetInt64(4),
            DetectedAtUtc = DateTime.Parse(reader.GetString(5)),
            QuarantineFileName = reader.GetString(6),
            Restored = reader.GetInt64(8) != 0
        };
        return (record, reader.GetString(7));
    }

    private static void RestrictPermissions(string path)
    {
        try
        {
            var fileInfo = new FileInfo(path);
            var security = fileInfo.GetAccessControl();
            security.SetAccessRuleProtection(true, false);
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(NTAccount)))
                security.RemoveAccessRule(rule);
            security.AddAccessRule(new FileSystemAccessRule(
                new NTAccount(WindowsIdentity.GetCurrent().Name),
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            fileInfo.SetAccessControl(security);
            File.SetAttributes(path, FileAttributes.ReadOnly | FileAttributes.Hidden);
        }
        catch
        {
            // best effort: the file is already encrypted and non-executable as .qav
        }
    }
}
