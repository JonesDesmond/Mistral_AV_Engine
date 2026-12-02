using System.Buffers.Binary;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using AegisAV.Engine.Data;
using AegisAV.Shared;
using AegisAV.Shared.Models;

namespace AegisAV.Engine.Quarantine;

/// <summary>
/// Encrypted quarantine vault.
///
/// Format QAV2 (streamed, constant memory): "QAV2" | baseNonce[12] | chunkSize:int32 |
/// repeated { plainLen:int32 | tag[16] | cipher[plainLen] }. Each chunk is AES-256-GCM with
/// nonce = baseNonce XOR chunkIndex and AAD = chunkIndex|isFinal, so chunks cannot be
/// reordered or truncated. The per-file key is wrapped with DPAPI (LocalMachine scope) so
/// items quarantined by the background service can be restored from the app and vice versa.
/// QAV1 files written by v1 (single-shot, CurrentUser DPAPI) can still be restored.
/// </summary>
public sealed class QuarantineManager
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int ChunkSize = 1 << 20;

    private static readonly byte[] Entropy = "AegisAV-Quarantine-v1"u8.ToArray();
    private static readonly byte[] MagicV1 = "QAV1"u8.ToArray();
    private static readonly byte[] MagicV2 = "QAV2"u8.ToArray();

    private readonly string _dir;
    private readonly string _dbPath;

    public string QuarantineDirectory => _dir;

    public event Action? Changed;

    public QuarantineManager(string quarantineDir, string databasePath)
    {
        _dir = quarantineDir;
        _dbPath = databasePath;
        Directory.CreateDirectory(_dir);
        var parent = Path.GetDirectoryName(_dbPath);
        if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        using var conn = SqliteDb.Open(_dbPath);
        SqliteDb.Exec(conn, """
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

    /// <summary>
    /// Encrypts the file into the vault and deletes the original. The record is only kept
    /// when the original is really gone; otherwise everything is rolled back and a
    /// <see cref="FriendlyException"/> explains why.
    /// </summary>
    public async Task<QuarantineRecord> QuarantineAsync(ThreatInfo threat, CancellationToken ct = default)
    {
        var id = Guid.NewGuid().ToString("N");
        var fileName = id + ".qav";
        var dest = Path.Combine(_dir, fileName);
        var key = RandomNumberGenerator.GetBytes(32);
        long size;

        string sha256;
        try
        {
            await using (var input = new FileStream(threat.FilePath, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, ChunkSize, FileOptions.Asynchronous | FileOptions.SequentialScan))
            await using (var output = new FileStream(dest, FileMode.CreateNew, FileAccess.Write, FileShare.None, ChunkSize, FileOptions.Asynchronous))
            {
                (size, sha256) = await EncryptAsync(input, output, key, ct).ConfigureAwait(false);
            }
        }
        catch
        {
            TryDelete(dest);
            throw;
        }

        RestrictPermissions(dest);
        var protectedKey = ProtectedData.Protect(key, Entropy, DataProtectionScope.LocalMachine);
        CryptographicOperations.ZeroMemory(key);

        var record = new QuarantineRecord
        {
            Id = id,
            OriginalPath = threat.FilePath,
            ThreatName = threat.ThreatName,
            Sha256 = threat.Sha256,
            SizeBytes = size,
            DetectedAtUtc = threat.DetectedAtUtc,
            QuarantineFileName = fileName,
            Restored = false
        };
        Insert(record, Convert.ToBase64String(protectedKey));

        // Only now remove the original. If that fails the quarantine did NOT happen.
        Exception? deleteError = null;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                var attrs = File.GetAttributes(threat.FilePath);
                if ((attrs & FileAttributes.ReadOnly) != 0)
                    File.SetAttributes(threat.FilePath, attrs & ~FileAttributes.ReadOnly);
                File.Delete(threat.FilePath);
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
            catch (Exception ex)
            {
                deleteError = ex;
            }
            if (!File.Exists(threat.FilePath))
            {
                deleteError = null;
                break;
            }
            await Task.Delay(300 * (attempt + 1), ct).ConfigureAwait(false);
        }

        if (deleteError != null || File.Exists(threat.FilePath))
        {
            DeleteRecord(id);
            ForceDelete(dest);
            var reason = deleteError != null ? FriendlyErrors.Describe(deleteError) : "Windows kept the file in place.";
            throw new FriendlyException("The file could not be removed, so it was not quarantined. " + reason, deleteError);
        }

        // the file can change between scanning and quarantining; flag it if the vaulted
        // bytes no longer match the hash that was recorded at detection time
        if (!string.IsNullOrEmpty(threat.Sha256) && !string.Equals(threat.Sha256, sha256, StringComparison.OrdinalIgnoreCase))
            DebugLog.Write("Quarantine", $"hash mismatch for {threat.FilePath}: scanned {threat.Sha256}, vaulted {sha256} (file changed in between)");

        Changed?.Invoke();
        return record;
    }

    private static async Task<(long Size, string Sha256)> EncryptAsync(Stream input, Stream output, byte[] key, CancellationToken ct)
    {
        var baseNonce = RandomNumberGenerator.GetBytes(NonceSize);
        var header = new byte[4 + NonceSize + 4];
        MagicV2.CopyTo(header, 0);
        baseNonce.CopyTo(header, 4);
        BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(4 + NonceSize), ChunkSize);
        await output.WriteAsync(header, ct).ConfigureAwait(false);

        using var aes = new AesGcm(key, TagSize);
        var plain = new byte[ChunkSize];
        var next = new byte[ChunkSize];
        var cipher = new byte[ChunkSize];
        var tag = new byte[TagSize];
        var nonce = new byte[NonceSize];
        var aad = new byte[9];
        var lenBuf = new byte[4];
        long total = 0;
        long index = 0;
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        int len = await input.ReadAtLeastAsync(plain, ChunkSize, throwOnEndOfStream: false, ct).ConfigureAwait(false);
        while (true)
        {
            // read ahead so we know whether this chunk is the last one
            int nextLen = len == ChunkSize
                ? await input.ReadAtLeastAsync(next, ChunkSize, throwOnEndOfStream: false, ct).ConfigureAwait(false)
                : 0;
            bool final = nextLen == 0;

            ChunkNonce(baseNonce, index, nonce);
            ChunkAad(index, final, aad);
            hasher.AppendData(plain, 0, len);
            aes.Encrypt(nonce, plain.AsSpan(0, len), cipher.AsSpan(0, len), tag, aad);
            BinaryPrimitives.WriteInt32LittleEndian(lenBuf, len);
            await output.WriteAsync(lenBuf, ct).ConfigureAwait(false);
            await output.WriteAsync(tag, ct).ConfigureAwait(false);
            await output.WriteAsync(cipher.AsMemory(0, len), ct).ConfigureAwait(false);
            total += len;
            index++;
            if (final) break;
            (plain, next) = (next, plain);
            len = nextLen;
        }
        CryptographicOperations.ZeroMemory(plain);
        CryptographicOperations.ZeroMemory(next);
        return (total, Convert.ToHexString(hasher.GetHashAndReset()));
    }

    private static async Task DecryptAsync(Stream input, Stream output, byte[] key, CancellationToken ct)
    {
        var header = new byte[4 + NonceSize + 4];
        await input.ReadExactlyAsync(header, ct).ConfigureAwait(false);
        var baseNonce = header.AsSpan(4, NonceSize).ToArray();
        int chunkSize = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(4 + NonceSize));
        if (chunkSize is <= 0 or > 64 << 20) throw new InvalidDataException("Corrupted quarantine file.");

        using var aes = new AesGcm(key, TagSize);
        var cipher = new byte[chunkSize];
        var plain = new byte[chunkSize];
        var tag = new byte[TagSize];
        var nonce = new byte[NonceSize];
        var aad = new byte[9];
        var lenBuf = new byte[4];
        long index = 0;
        while (true)
        {
            int got = await input.ReadAtLeastAsync(lenBuf, 4, throwOnEndOfStream: false, ct).ConfigureAwait(false);
            if (got == 0) throw new InvalidDataException("Quarantine file is truncated.");
            int len = BinaryPrimitives.ReadInt32LittleEndian(lenBuf);
            if (len < 0 || len > chunkSize) throw new InvalidDataException("Corrupted quarantine file.");
            await input.ReadExactlyAsync(tag, ct).ConfigureAwait(false);
            await input.ReadExactlyAsync(cipher.AsMemory(0, len), ct).ConfigureAwait(false);
            bool final = input.Position >= input.Length;
            ChunkNonce(baseNonce, index, nonce);
            ChunkAad(index, final, aad);
            aes.Decrypt(nonce, cipher.AsSpan(0, len), tag, plain.AsSpan(0, len), aad);
            await output.WriteAsync(plain.AsMemory(0, len), ct).ConfigureAwait(false);
            index++;
            if (final) break;
        }
    }

    private static void ChunkNonce(byte[] baseNonce, long index, byte[] nonce)
    {
        baseNonce.CopyTo(nonce, 0);
        Span<byte> ctr = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(ctr, index);
        for (int i = 0; i < 8; i++) nonce[NonceSize - 8 + i] ^= ctr[i];
    }

    private static void ChunkAad(long index, bool final, byte[] aad)
    {
        BinaryPrimitives.WriteInt64BigEndian(aad, index);
        aad[8] = final ? (byte)1 : (byte)0;
    }

    /// <summary>
    /// Restores a file. With <paramref name="destinationDirectory"/> null the file goes back
    /// to its original folder. Never overwrites an existing file.
    /// </summary>
    public async Task<string> RestoreAsync(string id, string? destinationDirectory = null, CancellationToken ct = default)
    {
        var (record, keyBlob) = GetRecordWithKey(id);
        var src = Path.Combine(_dir, record.QuarantineFileName);
        if (!File.Exists(src)) throw new FriendlyException("The quarantined copy of this file is missing from the vault.");

        var targetDir = destinationDirectory ?? Path.GetDirectoryName(record.OriginalPath) ?? throw new FriendlyException("The original folder is unknown.");
        Directory.CreateDirectory(targetDir);
        var dest = Path.Combine(targetDir, Path.GetFileName(record.OriginalPath));
        if (File.Exists(dest))
            dest = Path.Combine(targetDir, $"{Path.GetFileNameWithoutExtension(dest)} (restored {id[..6]}){Path.GetExtension(dest)}");

        var key = UnwrapKey(keyBlob);
        try
        {
            File.SetAttributes(src, FileAttributes.Normal);
            await using var input = new FileStream(src, FileMode.Open, FileAccess.Read, FileShare.Read, ChunkSize, FileOptions.Asynchronous);
            var magic = new byte[4];
            await input.ReadExactlyAsync(magic, ct).ConfigureAwait(false);
            input.Position = 0;

            await using (var output = new FileStream(dest, FileMode.CreateNew, FileAccess.Write, FileShare.None, ChunkSize, FileOptions.Asynchronous))
            {
                if (magic.AsSpan().SequenceEqual(MagicV2))
                    await DecryptAsync(input, output, key, ct).ConfigureAwait(false);
                else if (magic.AsSpan().SequenceEqual(MagicV1))
                    await DecryptV1Async(input, output, key, ct).ConfigureAwait(false);
                else
                    throw new InvalidDataException("Quarantine file is corrupted.");
            }
        }
        catch
        {
            TryDelete(dest);
            RestrictPermissions(src);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        using (var conn = SqliteDb.Open(_dbPath))
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "UPDATE Quarantine SET Restored = 1 WHERE Id = $id;";
            cmd.Parameters.AddWithValue("$id", id);
            cmd.ExecuteNonQuery();
        }
        ForceDelete(src);
        Changed?.Invoke();
        return dest;
    }

    private static async Task DecryptV1Async(Stream input, Stream output, byte[] key, CancellationToken ct)
    {
        // v1 read the whole file into memory; refuse absurd sizes instead of exhausting RAM
        if (input.Length > 2L * 1024 * 1024 * 1024) throw new InvalidDataException("Quarantine file is too large to restore.");
        var all = new byte[input.Length];
        await input.ReadExactlyAsync(all, ct).ConfigureAwait(false);
        if (all.Length < 4 + NonceSize + TagSize) throw new InvalidDataException("Quarantine file is corrupted.");
        var nonce = all.AsSpan(4, NonceSize);
        var tag = all.AsSpan(4 + NonceSize, TagSize);
        var cipher = all.AsSpan(4 + NonceSize + TagSize);
        var plain = new byte[cipher.Length];
        using (var aes = new AesGcm(key, TagSize))
            aes.Decrypt(nonce, cipher, tag, plain);
        await output.WriteAsync(plain, ct).ConfigureAwait(false);
    }

    private static byte[] UnwrapKey(string keyBlob)
    {
        var blob = Convert.FromBase64String(keyBlob);
        try
        {
            return ProtectedData.Unprotect(blob, Entropy, DataProtectionScope.LocalMachine);
        }
        catch (CryptographicException)
        {
            // v1 used the CurrentUser scope
            return ProtectedData.Unprotect(blob, Entropy, DataProtectionScope.CurrentUser);
        }
    }

    public Task DeletePermanentlyAsync(string id, CancellationToken ct = default)
    {
        var record = GetRecord(id);
        ForceDelete(Path.Combine(_dir, record.QuarantineFileName));
        DeleteRecord(id);
        Changed?.Invoke();
        return Task.CompletedTask;
    }

    /// <summary>Items currently in the vault (restored ones are excluded).</summary>
    public List<QuarantineRecord> List(bool includeRestored = false)
    {
        var list = new List<QuarantineRecord>();
        using var conn = SqliteDb.Open(_dbPath);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Id, OriginalPath, ThreatName, Sha256, SizeBytes, DetectedAtUtc, FileName, Restored FROM Quarantine " +
                          (includeRestored ? "" : "WHERE Restored = 0 ") + "ORDER BY DetectedAtUtc DESC;";
        using var reader = cmd.ExecuteReader();
        while (reader.Read()) list.Add(ReadRecord(reader));
        return list;
    }

    private static QuarantineRecord ReadRecord(Microsoft.Data.Sqlite.SqliteDataReader r) => new()
    {
        Id = r.GetString(0),
        OriginalPath = r.GetString(1),
        ThreatName = r.GetString(2),
        Sha256 = r.GetString(3),
        SizeBytes = r.GetInt64(4),
        DetectedAtUtc = SqliteDb.ParseUtc(r.GetString(5)),
        QuarantineFileName = r.GetString(6),
        Restored = r.GetInt64(7) != 0
    };

    private void Insert(QuarantineRecord record, string keyBlob)
    {
        using var conn = SqliteDb.Open(_dbPath);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO Quarantine(Id, OriginalPath, ThreatName, Sha256, SizeBytes, DetectedAtUtc, FileName, KeyBlob, Restored)
            VALUES ($id, $path, $threat, $sha, $size, $ts, $file, $key, 0);
            """;
        cmd.Parameters.AddWithValue("$id", record.Id);
        cmd.Parameters.AddWithValue("$path", record.OriginalPath);
        cmd.Parameters.AddWithValue("$threat", record.ThreatName);
        cmd.Parameters.AddWithValue("$sha", record.Sha256 ?? string.Empty);
        cmd.Parameters.AddWithValue("$size", record.SizeBytes);
        cmd.Parameters.AddWithValue("$ts", record.DetectedAtUtc.ToUniversalTime().ToString("o"));
        cmd.Parameters.AddWithValue("$file", record.QuarantineFileName);
        cmd.Parameters.AddWithValue("$key", keyBlob);
        cmd.ExecuteNonQuery();
    }

    private void DeleteRecord(string id)
    {
        using var conn = SqliteDb.Open(_dbPath);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM Quarantine WHERE Id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
    }

    public QuarantineRecord GetRecord(string id) => GetRecordWithKey(id).Record;

    private (QuarantineRecord Record, string KeyBlob) GetRecordWithKey(string id)
    {
        using var conn = SqliteDb.Open(_dbPath);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Id, OriginalPath, ThreatName, Sha256, SizeBytes, DetectedAtUtc, FileName, Restored, KeyBlob FROM Quarantine WHERE Id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) throw new FriendlyException("This item is no longer in quarantine.");
        return (ReadRecord(reader), reader.GetString(8));
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }

    private static void ForceDelete(string path)
    {
        try
        {
            if (!File.Exists(path)) return;
            if (OperatingSystem.IsWindows())
            {
                // we restricted the ACL to the creating account; take it back if needed
                try
                {
                    var fi = new FileInfo(path);
                    var sec = fi.GetAccessControl();
                    sec.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl, AccessControlType.Allow));
                    fi.SetAccessControl(sec);
                }
                catch { }
            }
            File.SetAttributes(path, FileAttributes.Normal);
            File.Delete(path);
        }
        catch (Exception ex)
        {
            DebugLog.Write("Quarantine", $"could not delete vault file {path}: {ex.Message}");
        }
    }

    /// <summary>
    /// Vault files: full control for SYSTEM, Administrators and the creating account; other
    /// local users may only read them (no delete/write) so items quarantined by the service
    /// can still be restored from the app. Content stays encrypted either way.
    /// </summary>
    private static void RestrictPermissions(string path)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            var fileInfo = new FileInfo(path);
            var security = new FileSecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                FileSystemRights.Read, AccessControlType.Allow));
            fileInfo.SetAccessControl(security);
            File.SetAttributes(path, FileAttributes.ReadOnly | FileAttributes.Hidden);
        }
        catch
        {
            // best effort: the content is encrypted and named .qav either way
        }
    }
}
