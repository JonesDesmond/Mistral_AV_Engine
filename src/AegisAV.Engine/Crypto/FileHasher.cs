using System.Security.Cryptography;

namespace AegisAV.Engine.Crypto;

public readonly record struct FileHashes(string Md5, string Sha1, string Sha256)
{
    public string? Lookup(string algorithm) => algorithm.ToUpperInvariant() switch
    {
        "MD5" => Md5,
        "SHA1" => Sha1,
        "SHA256" => Sha256,
        _ => null
    };
}

public static class FileHasher
{
    private const int BufferSize = 1 << 20;

    public static async Task<FileHashes> ComputeAsync(string path, CancellationToken ct = default)
    {
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete, BufferSize,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        var buffer = new byte[BufferSize];
        int read;
        while ((read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            md5.AppendData(buffer, 0, read);
            sha1.AppendData(buffer, 0, read);
            sha256.AppendData(buffer, 0, read);
        }

        return new FileHashes(ToHex(md5), ToHex(sha1), ToHex(sha256));
    }

    public static string ToHex(IncrementalHash hash) => Convert.ToHexString(hash.GetHashAndReset());

    public static string ToHex(byte[] bytes) => Convert.ToHexString(bytes);
}
