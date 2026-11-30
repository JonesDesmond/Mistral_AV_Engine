using System.IO;
using System.IO.Pipes;
using System.Text;
using AegisAV.Shared;
using AegisAV.Shared.Ipc;
using AegisAV.Shared.Models;

namespace AegisAV.App.Services;

/// <summary>
/// Connection to the AegisAV background service. Reconnects automatically (the service may
/// be installed, restarted or started after the app).
/// </summary>
public sealed class ServiceConnection : IDisposable
{
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private StreamWriter? _writer;
    private Task? _loop;

    public bool IsConnected { get; private set; }
    public ServiceStatus? LastStatus { get; private set; }

    public event Action? ConnectionChanged;
    public event Action<ServiceStatus>? StatusReceived;
    public event Action<ThreatInfo>? ThreatReceived;

    public void Start() => _loop ??= Task.Run(() => RunAsync(_cts.Token));

    private async Task RunAsync(CancellationToken ct)
    {
        var delay = TimeSpan.FromSeconds(2);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await using var pipe = new NamedPipeClientStream(".", PipeChannel.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
                await pipe.ConnectAsync(PipeChannel.ConnectTimeoutMs, ct).ConfigureAwait(false);
                using var reader = new StreamReader(pipe, Encoding.UTF8, false, 4096, leaveOpen: true);
                _writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true };
                IsConnected = true;
                DebugLog.Write("IPC", "connected to AegisAV service");
                ConnectionChanged?.Invoke();
                await SendAsync(new PipeMessage { Type = "subscribe" }).ConfigureAwait(false);
                delay = TimeSpan.FromSeconds(2);

                PipeMessage? msg;
                while ((msg = await PipeChannel.ReadAsync(reader, ct).ConfigureAwait(false)) != null)
                {
                    if (msg.Type == "status" && msg.Status != null)
                    {
                        LastStatus = msg.Status;
                        StatusReceived?.Invoke(msg.Status);
                    }
                    else if (msg.Type == "threat" && msg.Threat != null)
                    {
                        ThreatReceived?.Invoke(msg.Threat);
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                // service not installed / not running
            }

            if (IsConnected)
            {
                IsConnected = false;
                LastStatus = null;
                _writer = null;
                DebugLog.Write("IPC", "service connection lost");
                ConnectionChanged?.Invoke();
            }
            try { await Task.Delay(delay, ct).ConfigureAwait(false); } catch { break; }
            delay = TimeSpan.FromSeconds(Math.Min(30, delay.TotalSeconds * 2));
        }
    }

    public async Task<bool> SendAsync(PipeMessage message)
    {
        var writer = _writer;
        if (!IsConnected || writer == null) return false;
        await _writeLock.WaitAsync().ConfigureAwait(false);
        try
        {
            await writer.WriteLineAsync(PipeChannel.Serialize(message)).ConfigureAwait(false);
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public void Dispose()
    {
        try { _cts.Cancel(); } catch { }
        _cts.Dispose();
    }
}
