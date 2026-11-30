using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace AegisAV.Tests;

/// <summary>
/// A tiny in-process stand-in for clamd that speaks the real protocol (PING, VERSION,
/// IDSESSION, INSTREAM, END). It reports "Test.Marker FOUND" for any stream containing
/// <see cref="Marker"/>, so tests never need real malware or even the EICAR string.
/// </summary>
public sealed class FakeClamd : IDisposable
{
    public const string Marker = "AEGIS-TEST-MALWARE-MARKER";
    public const string SignatureName = "Test.Marker";

    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private int _streams;

    public int Port { get; }
    public int StreamsScanned => Volatile.Read(ref _streams);
    public List<int> ChunkSizes { get; } = new();

    public FakeClamd()
    {
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _ = AcceptLoop();
    }

    private async Task AcceptLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await _listener.AcceptTcpClientAsync(_cts.Token); }
            catch { break; }
            _ = Handle(client);
        }
    }

    private async Task Handle(TcpClient client)
    {
        using var _ = client;
        var s = client.GetStream();
        try
        {
            var cmd = await ReadCommand(s);
            switch (cmd)
            {
                case "zPING": await Reply(s, "PONG"); return;
                case "zVERSION": await Reply(s, "ClamAV 1.4.1/27000/Fake"); return;
                case "zRELOAD": await Reply(s, "RELOADING"); return;
                case "zIDSESSION": break;
                default: await Reply(s, "UNKNOWN COMMAND ERROR"); return;
            }
            int id = 0;
            while (true)
            {
                var c = await ReadCommand(s);
                if (c is null or "zEND") return;
                if (c != "zINSTREAM") { await Reply(s, $"{++id}: UNKNOWN COMMAND ERROR"); return; }
                var data = new MemoryStream();
                var lenBuf = new byte[4];
                while (true)
                {
                    await s.ReadExactlyAsync(lenBuf);
                    int len = (int)BinaryPrimitives.ReadUInt32BigEndian(lenBuf);
                    if (len == 0) break;
                    lock (ChunkSizes) ChunkSizes.Add(len);
                    var chunk = new byte[len];
                    await s.ReadExactlyAsync(chunk);
                    data.Write(chunk);
                }
                Interlocked.Increment(ref _streams);
                var text = Encoding.ASCII.GetString(data.ToArray());
                await Reply(s, text.Contains(Marker) ? $"{++id}: stream: {SignatureName} FOUND" : $"{++id}: stream: OK");
            }
        }
        catch
        {
            // client went away
        }
    }

    private static async Task<string?> ReadCommand(NetworkStream s)
    {
        var sb = new StringBuilder();
        var one = new byte[1];
        while (true)
        {
            int r = await s.ReadAsync(one);
            if (r == 0) return sb.Length == 0 ? null : sb.ToString();
            if (one[0] == 0 || one[0] == '\n') return sb.ToString();
            sb.Append((char)one[0]);
        }
    }

    private static Task Reply(NetworkStream s, string text) =>
        s.WriteAsync(Encoding.ASCII.GetBytes(text + "\0")).AsTask();

    public void Dispose()
    {
        _cts.Cancel();
        _listener.Stop();
    }
}
