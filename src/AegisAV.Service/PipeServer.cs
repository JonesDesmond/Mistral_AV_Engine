using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using AegisAV.Shared;
using AegisAV.Shared.Ipc;

namespace AegisAV.Service;

/// <summary>One connected app instance. All writes go through one lock so messages never interleave.</summary>
internal sealed class PipeClient : IAsyncDisposable
{
    private readonly NamedPipeServerStream _pipe;
    private readonly StreamWriter _writer;
    private readonly SemaphoreSlim _writeLock = new(1, 1);

    public PipeClient(NamedPipeServerStream pipe)
    {
        _pipe = pipe;
        _writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true };
        Reader = new StreamReader(pipe, Encoding.UTF8, false, 4096, leaveOpen: true);
    }

    public StreamReader Reader { get; }

    /// <summary>
    /// True when the connected client process runs as a member of the local Administrators
    /// group. Fails closed: any impersonation problem counts as "not admin".
    /// </summary>
    public bool ClientIsAdmin()
    {
        try
        {
            bool admin = false;
            _pipe.RunAsClient(() => admin = WindowsIdentity.GetCurrent().IsInRole(WindowsBuiltInRole.Administrator));
            return admin;
        }
        catch
        {
            return false;
        }
    }

    public async Task<bool> SendAsync(PipeMessage message, CancellationToken ct)
    {
        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            await _writer.WriteLineAsync(PipeChannel.Serialize(message).AsMemory(), timeout.Token).ConfigureAwait(false);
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

    public async ValueTask DisposeAsync()
    {
        try { await _writer.DisposeAsync().ConfigureAwait(false); } catch { }
        try { Reader.Dispose(); } catch { }
        try { await _pipe.DisposeAsync().ConfigureAwait(false); } catch { }
        _writeLock.Dispose();
    }
}

/// <summary>
/// Named-pipe server. Only SYSTEM, Administrators and interactively signed-in users may
/// connect; network access is explicitly denied.
/// </summary>
internal sealed class PipeServer
{
    private readonly List<PipeClient> _clients = new();
    private readonly object _gate = new();
    private readonly Func<PipeClient, PipeMessage, CancellationToken, Task> _onMessage;

    public PipeServer(Func<PipeClient, PipeMessage, CancellationToken, Task> onMessage)
    {
        _onMessage = onMessage;
    }

    private static PipeSecurity CreateSecurity()
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return security;
    }

    public async Task RunAsync(CancellationToken ct)
    {
        var security = CreateSecurity();
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream server;
            try
            {
                server = NamedPipeServerStreamAcl.Create(PipeChannel.PipeName, PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous,
                    0, 0, security);
                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                DebugLog.Write("Service", "pipe accept failed: " + ex.Message);
                try { await Task.Delay(1000, ct).ConfigureAwait(false); } catch { break; }
                continue;
            }

            var client = new PipeClient(server);
            lock (_gate) _clients.Add(client);
            _ = HandleClientAsync(client, ct);
        }
    }

    private async Task HandleClientAsync(PipeClient client, CancellationToken ct)
    {
        try
        {
            PipeMessage? msg;
            while ((msg = await PipeChannel.ReadAsync(client.Reader, ct).ConfigureAwait(false)) != null)
                await _onMessage(client, msg, ct).ConfigureAwait(false);
        }
        catch
        {
            // client disconnected
        }
        finally
        {
            lock (_gate) _clients.Remove(client);
            await client.DisposeAsync().ConfigureAwait(false);
        }
    }

    public async Task BroadcastAsync(PipeMessage message, CancellationToken ct)
    {
        List<PipeClient> snapshot;
        lock (_gate) snapshot = _clients.ToList();
        foreach (var client in snapshot)
            await client.SendAsync(message, ct).ConfigureAwait(false);
    }

    public async Task CloseAllAsync()
    {
        List<PipeClient> snapshot;
        lock (_gate)
        {
            snapshot = _clients.ToList();
            _clients.Clear();
        }
        foreach (var c in snapshot) await c.DisposeAsync().ConfigureAwait(false);
    }
}
