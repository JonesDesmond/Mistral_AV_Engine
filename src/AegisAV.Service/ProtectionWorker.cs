using System.IO.Pipes;
using System.Text;
using AegisAV.Engine.Audit;
using AegisAV.Engine.Quarantine;
using AegisAV.Engine.Scanning;
using AegisAV.Engine.Signatures;
using AegisAV.Engine.Watch;
using AegisAV.Engine.Yara;
using AegisAV.Shared.Ipc;
using AegisAV.Shared.Models;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisAV.Service;

/// <summary>
/// Background service hosting the real-time protector and a named-pipe server
/// that the WPF dashboard connects to (subscribe to threat events, toggle the
/// shield, request scans).
/// </summary>
public sealed class ProtectionWorker : BackgroundService
{
    private readonly ILogger<ProtectionWorker> _logger;
    private readonly string _dataDir;
    private readonly List<NamedPipeServerStream> _clients = new();
    private readonly object _gate = new();

    private SignatureDatabase? _db;
    private QuarantineManager? _quarantine;
    private DetectionLog? _log;
    private RealTimeProtector? _protector;

    public ProtectionWorker(ILogger<ProtectionWorker> logger)
    {
        _logger = logger;
        _dataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "AegisAV");
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        Directory.CreateDirectory(_dataDir);
        var dbDir = Path.Combine(_dataDir, "db");
        var rulesDir = Path.Combine(_dataDir, "rules");

        _db = new SignatureDatabase();
        BuiltinSignatures.AddTo(_db);
        try
        {
            _db.LoadDirectory(dbDir);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to load signature database from {DbDir}", dbDir);
        }

        using var yara = new NativeYaraEngine();
        if (yara.IsAvailable)
        {
            yara.LoadRulesFromDirectory(rulesDir);
            _logger.LogInformation("YARA engine loaded {Count} rule(s)", yara.RuleCount);
        }
        else
        {
            _logger.LogWarning("YARA native engine unavailable; YARA scanning disabled");
        }

        _quarantine = new QuarantineManager(Path.Combine(_dataDir, "Quarantine"), Path.Combine(_dataDir, "aegis.db"));
        _log = new DetectionLog(Path.Combine(_dataDir, "aegis.db"));

        _protector = new RealTimeProtector(_db, _quarantine, _log, yara);
        _protector.ThreatDetected += t =>
        {
            _logger.LogWarning("Threat detected: {Name} at {Path}", t.ThreatName, t.FilePath);
            Broadcast(new PipeMessage { Type = "threat", Threat = t });
        };
        _protector.Start(includeProcessMonitor: true);
        _logger.LogInformation(
            "Real-time protection started. Signatures loaded: {Count}. FS guard: {Fs}, process monitor: {Proc}{Error}",
            _db.SignatureCount, _protector.FileSystemGuardActive, _protector.ProcessMonitorActive,
            _protector.ProcessMonitorError is null ? "" : $" (error: {_protector.ProcessMonitorError})");

        await RunPipeServerAsync(stoppingToken).ConfigureAwait(false);
    }

    public override Task StopAsync(CancellationToken cancellationToken)
    {
        _protector?.Dispose();
        lock (_gate)
        {
            foreach (var client in _clients)
            {
                try { client.Dispose(); } catch { }
            }
            _clients.Clear();
        }
        return base.StopAsync(cancellationToken);
    }

    private async Task RunPipeServerAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream server;
            try
            {
                server = new NamedPipeServerStream(PipeChannel.PipeName, PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Pipe accept failed; retrying");
                await Task.Delay(1000, ct).ConfigureAwait(false);
                continue;
            }

            lock (_gate) _clients.Add(server);
            _ = HandleClientAsync(server, ct);
        }
    }

    private async Task HandleClientAsync(NamedPipeServerStream server, CancellationToken ct)
    {
        try
        {
            using var reader = new StreamReader(server, Encoding.UTF8, false, 1024, leaveOpen: true);
            var writer = new StreamWriter(server, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };

            PipeMessage? msg;
            while ((msg = await PipeChannel.ReadAsync(reader, ct).ConfigureAwait(false)) != null)
            {
                switch (msg.Type)
                {
                    case "ping":
                        await PipeChannel.WriteAsync(writer, new PipeMessage { Type = "pong" }, ct).ConfigureAwait(false);
                        break;
                    case "subscribe":
                        await PipeChannel.WriteAsync(writer, new PipeMessage
                        {
                            Type = "status",
                            Text = $"shield=on;signatures={_db?.SignatureCount ?? 0}"
                        }, ct).ConfigureAwait(false);
                        break;
                    case "setShield":
                        if (_protector != null)
                        {
                            if (msg.Enabled) _protector.Start(); else _protector.Stop();
                        }
                        await PipeChannel.WriteAsync(writer, new PipeMessage
                        {
                            Type = "status",
                            Text = $"shield={(msg.Enabled ? "on" : "off")}"
                        }, ct).ConfigureAwait(false);
                        break;
                    case "scan":
                        _ = RunScanAsync(msg.Mode ?? "quick", writer, ct);
                        break;
                }
            }
        }
        catch (Exception)
        {
            // client disconnected
        }
        finally
        {
            lock (_gate) _clients.Remove(server);
            try { server.Dispose(); } catch { }
        }
    }

    private async Task RunScanAsync(string mode, StreamWriter reply, CancellationToken ct)
    {
        if (_db == null || _quarantine == null || _log == null) return;
        try
        {
            var scanner = new Scanner(_db, null, _quarantine, _log);
            var request = new ScanRequest
            {
                Mode = Enum.TryParse<ScanMode>(mode, true, out var m) ? m : ScanMode.Quick
            };
            scanner.Progress += p =>
            {
                try { PipeChannel.WriteAsync(reply, new PipeMessage { Type = "scanProgress", Progress = p }, CancellationToken.None).Wait(); }
                catch { }
            };
            var summary = await scanner.ScanAsync(request, null, ct).ConfigureAwait(false);
            await PipeChannel.WriteAsync(reply, new PipeMessage
            {
                Type = "scanDone",
                Text = $"mode={summary.Mode};files={summary.FilesScanned};threats={summary.Threats.Count};skipped={summary.FilesSkipped}"
            }, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            try
            {
                await PipeChannel.WriteAsync(reply, new PipeMessage { Type = "scanDone", Text = "error: " + ex.Message }, ct).ConfigureAwait(false);
            }
            catch { }
        }
    }

    private void Broadcast(PipeMessage message)
    {
        var line = PipeChannel.Serialize(message) + "\n";
        List<NamedPipeServerStream> snapshot;
        lock (_gate) snapshot = _clients.ToList();
        foreach (var client in snapshot)
        {
            try
            {
                using var writer = new StreamWriter(client, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };
                writer.Write(line);
            }
            catch
            {
                // drop broken client
            }
        }
    }
}
