using System.Buffers;
using System.Buffers.Binary;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace AegisAV.Engine.ClamAV;

public enum ClamdResult
{
    Clean,
    Infected,
    Error
}

public readonly record struct ClamdVerdict(ClamdResult Result, string? SignatureName, string? Error)
{
    public static ClamdVerdict Clean => new(ClamdResult.Clean, null, null);
}

/// <summary>
/// Minimal client for the clamd TCP protocol (see clamd(8)): PING, VERSION, RELOAD,
/// SHUTDOWN and INSTREAM inside an IDSESSION so one connection scans many files.
/// </summary>
public sealed class ClamdClient
{
    public string Host { get; }
    public int Port { get; }

    public ClamdClient(string host = "127.0.0.1", int port = 3310)
    {
        Host = host;
        Port = port;
    }

    public async Task<bool> PingAsync(CancellationToken ct = default)
    {
        try
        {
            var reply = await SimpleCommandAsync("PING", TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
            return reply == "PONG";
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return false;
        }
        catch (Exception ex) when (ex is SocketException or IOException or TimeoutException)
        {
            return false;
        }
    }

    /// <summary>e.g. "ClamAV 1.4.1/27458/Sat Nov 29 09:30:01 2026".</summary>
    public Task<string> VersionAsync(CancellationToken ct = default) =>
        SimpleCommandAsync("VERSION", TimeSpan.FromSeconds(5), ct);

    public Task<string> ReloadAsync(CancellationToken ct = default) =>
        SimpleCommandAsync("RELOAD", TimeSpan.FromSeconds(10), ct);

    public async Task ShutdownAsync(CancellationToken ct = default)
    {
        try
        {
            using var client = await ConnectAsync(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
            var stream = client.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes("zSHUTDOWN\0"), ct).ConfigureAwait(false);
        }
        catch
        {
            // already gone
        }
    }

    public async Task<ClamdSession> OpenSessionAsync(CancellationToken ct = default)
    {
        var client = await ConnectAsync(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        var session = new ClamdSession(client);
        try
        {
            await session.StartAsync(ct).ConfigureAwait(false);
            return session;
        }
        catch
        {
            await session.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Scans one file over a short-lived session (used by real-time protection).</summary>
    public async Task<ClamdVerdict> ScanFileAsync(string path, long maxBytes, CancellationToken ct = default)
    {
        await using var session = await OpenSessionAsync(ct).ConfigureAwait(false);
        await using var fs = OpenForScan(path);
        return await session.ScanStreamAsync(fs, maxBytes, ct).ConfigureAwait(false);
    }

    public static FileStream OpenForScan(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

    private async Task<string> SimpleCommandAsync(string command, TimeSpan timeout, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        using var client = await ConnectAsync(timeout, cts.Token).ConfigureAwait(false);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes("z" + command + "\0"), cts.Token).ConfigureAwait(false);
        return await ReadReplyAsync(stream, cts.Token).ConfigureAwait(false);
    }

    private async Task<TcpClient> ConnectAsync(TimeSpan timeout, CancellationToken ct)
    {
        var client = new TcpClient { NoDelay = true };
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        try
        {
            await client.ConnectAsync(Host, Port, cts.Token).ConfigureAwait(false);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    /// <summary>Reads a NUL-terminated reply.</summary>
    internal static async Task<string> ReadReplyAsync(Stream stream, CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(4096);
        try
        {
            using var bytes = new MemoryStream(64);
            while (true)
            {
                int r = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
                if (r == 0)
                {
                    if (bytes.Length == 0) throw new IOException("clamd closed the connection.");
                    break;
                }
                int nul = Array.IndexOf(buffer, (byte)0, 0, r);
                if (nul >= 0)
                {
                    bytes.Write(buffer, 0, nul);
                    break;
                }
                bytes.Write(buffer, 0, r);
                if (bytes.Length > 64 * 1024) throw new IOException("clamd reply too long.");
            }
            return Encoding.UTF8.GetString(bytes.GetBuffer(), 0, (int)bytes.Length).Trim();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static readonly Regex SessionPrefix = new(@"^\d+:\s*", RegexOptions.Compiled);

    /// <summary>Parses "1: stream: Win.Test.EICAR_HDB-1 FOUND", "stream: OK", "... ERROR".</summary>
    public static ClamdVerdict ParseReply(string reply)
    {
        var text = SessionPrefix.Replace(reply.Trim(), string.Empty);
        if (text.StartsWith("stream:", StringComparison.Ordinal))
            text = text["stream:".Length..].Trim();

        if (text.EndsWith(" FOUND", StringComparison.Ordinal))
            return new ClamdVerdict(ClamdResult.Infected, text[..^" FOUND".Length].Trim(), null);
        if (text == "OK")
            return ClamdVerdict.Clean;
        if (text.EndsWith(" ERROR", StringComparison.Ordinal))
            return new ClamdVerdict(ClamdResult.Error, null, text[..^" ERROR".Length].Trim());
        return new ClamdVerdict(ClamdResult.Error, null, text);
    }
}

/// <summary>Reading the file being scanned failed (not a clamd problem).</summary>
public sealed class SourceReadException : Exception
{
    public SourceReadException(Exception inner) : base("Could not read the file being scanned.", inner) { }
}

/// <summary>An IDSESSION connection: many INSTREAM scans over one TCP connection.</summary>
public sealed class ClamdSession : IAsyncDisposable
{
    private const int ChunkSize = 64 * 1024;
    private static readonly TimeSpan PerFileTimeout = TimeSpan.FromMinutes(5);

    private readonly TcpClient _client;
    private readonly NetworkStream _stream;
    private bool _broken;

    internal ClamdSession(TcpClient client)
    {
        _client = client;
        _stream = client.GetStream();
    }

    public bool IsBroken => _broken;

    internal async Task StartAsync(CancellationToken ct)
    {
        await _stream.WriteAsync(Encoding.ASCII.GetBytes("zIDSESSION\0"), ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Streams up to <paramref name="maxBytes"/> of <paramref name="input"/> to clamd and returns its verdict.
    /// On a protocol/IO failure the session is marked broken and the exception propagates.
    /// </summary>
    public async Task<ClamdVerdict> ScanStreamAsync(Stream input, long maxBytes, CancellationToken ct)
    {
        if (_broken) throw new IOException("clamd session is closed.");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(PerFileTimeout);
        var buffer = ArrayPool<byte>.Shared.Rent(ChunkSize + 4);
        try
        {
            await _stream.WriteAsync(Encoding.ASCII.GetBytes("zINSTREAM\0"), cts.Token).ConfigureAwait(false);
            long sent = 0;
            while (sent < maxBytes)
            {
                int want = (int)Math.Min(ChunkSize, maxBytes - sent);
                int read;
                try
                {
                    read = await input.ReadAsync(buffer.AsMemory(4, want), cts.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    throw new SourceReadException(ex);
                }
                if (read <= 0) break;
                BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(0, 4), (uint)read);
                await _stream.WriteAsync(buffer.AsMemory(0, read + 4), cts.Token).ConfigureAwait(false);
                sent += read;
            }
            BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(0, 4), 0);
            await _stream.WriteAsync(buffer.AsMemory(0, 4), cts.Token).ConfigureAwait(false);

            var reply = await ClamdClient.ReadReplyAsync(_stream, cts.Token).ConfigureAwait(false);
            var verdict = ClamdClient.ParseReply(reply);
            if (verdict.Result == ClamdResult.Error && reply.Contains("size limit", StringComparison.OrdinalIgnoreCase))
                _broken = true; // clamd closes the connection after this error
            return verdict;
        }
        catch
        {
            _broken = true;
            throw;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (!_broken)
                await _stream.WriteAsync(Encoding.ASCII.GetBytes("zEND\0")).ConfigureAwait(false);
        }
        catch
        {
            // ignore
        }
        _client.Dispose();
    }
}
