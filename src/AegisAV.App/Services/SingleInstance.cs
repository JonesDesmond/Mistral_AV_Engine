using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using AegisAV.Shared;

namespace AegisAV.App.Services;

/// <summary>
/// Only one AegisAV window per user. A second launch (e.g. "Scan with AegisAV" from Explorer)
/// hands its command line to the running instance and exits.
/// </summary>
public sealed class SingleInstance : IDisposable
{
    private static readonly string Id = "AegisAV.App.v2." + (WindowsIdentity.GetCurrent().User?.Value ?? Environment.UserName);

    private readonly Mutex _mutex;
    private readonly CancellationTokenSource _cts = new();

    public bool IsFirst { get; }

    public event Action<string[]>? ArgumentsReceived;

    public SingleInstance()
    {
        _mutex = new Mutex(true, @"Local\" + Id, out bool created);
        IsFirst = created;
    }

    public void Listen() => _ = Task.Run(() => ListenAsync(_cts.Token));

    private async Task ListenAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await using var server = new NamedPipeServerStream(Id, PipeDirection.In, 1, PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                using var reader = new StreamReader(server);
                var lines = new List<string>();
                string? line;
                while ((line = await reader.ReadLineAsync(ct).ConfigureAwait(false)) != null && lines.Count < 64)
                    lines.Add(line);
                ArgumentsReceived?.Invoke(lines.ToArray());
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                DebugLog.Write("App", "single-instance pipe error: " + ex.Message);
                try { await Task.Delay(500, ct).ConfigureAwait(false); } catch { break; }
            }
        }
    }

    /// <summary>Sends our arguments to the first instance. Returns false if it could not be reached.</summary>
    public static bool Forward(string[] args)
    {
        try
        {
            using var client = new NamedPipeClientStream(".", Id, PipeDirection.Out, PipeOptions.CurrentUserOnly);
            client.Connect(3000);
            using var writer = new StreamWriter(client);
            foreach (var a in args) writer.WriteLine(a);
            if (args.Length == 0) writer.WriteLine("--show");
            writer.Flush();
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        try { _cts.Cancel(); } catch { }
        try { if (IsFirst) _mutex.ReleaseMutex(); } catch { }
        _mutex.Dispose();
    }
}
