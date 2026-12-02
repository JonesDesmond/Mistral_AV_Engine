using AegisAV.Engine.Audit;
using AegisAV.Engine.ClamAV;
using AegisAV.Engine.Maintenance;
using AegisAV.Engine.Quarantine;
using AegisAV.Engine.Scanning;
using AegisAV.Engine.Watch;
using AegisAV.Engine.Yara;
using AegisAV.Shared;
using AegisAV.Shared.Ipc;
using AegisAV.Shared.Models;
using AegisAV.Shared.State;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisAV.Service;

/// <summary>
/// The AegisAV Windows service (runs as SYSTEM):
///  - keeps the ClamAV clamd engine running (restarts it if it dies);
///  - runs real-time protection for every user profile;
///  - updates definitions automatically and runs the weekly scheduled scan;
///  - tells connected apps about threats and its real status over a secured named pipe.
/// </summary>
public sealed class ProtectionWorker : BackgroundService
{
    private static readonly TimeSpan SupervisorInterval = TimeSpan.FromSeconds(30);

    private readonly ILogger<ProtectionWorker> _logger;
    private readonly PipeServer _pipe;
    private readonly FreshclamRunner _freshclam = new();
    private readonly SemaphoreSlim _applyGate = new(1, 1);

    private volatile AppSettings _settings = new();
    private ClamdHost? _host;
    private ThreatHandler? _handler;
    private RealTimeProtector? _protector;
    private MaintenanceScheduler? _scheduler;
    private IYaraEngine? _yara;
    private string _lastStatusJson = string.Empty;
    private CancellationToken _stopping;

    public ProtectionWorker(ILogger<ProtectionWorker> logger)
    {
        _logger = logger;
        _pipe = new PipeServer(OnMessageAsync);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _stopping = stoppingToken;

        // make the shared folder writable for the signed-in user's app before anything else
        DataFolderAccess.GrantUsersModify(DataPaths.SharedDataDir);
        DataPaths.Override(DataPaths.SharedDataDir);
        DebugLog.Write("Service", $"starting, data={DataPaths.DataDir}");

        _settings = AppSettings.Load(DataPaths.SettingsFile);
        SanitizeServiceSettings(_settings);
        DataFolderAccess.ProtectSharedFile(DataPaths.SettingsFile);
        // other local users may create (but not delete) vault items and may not add YARA
        // rules that this SYSTEM process would load
        DataFolderAccess.ProtectSharedDirectory(DataPaths.QuarantineDir, usersMayCreateFiles: true);
        DataFolderAccess.ProtectSharedDirectory(DataPaths.RulesDir, usersMayCreateFiles: false);
        var quarantine = new QuarantineManager(DataPaths.QuarantineDir, DataPaths.DatabaseFile);
        var log = new DetectionLog(DataPaths.DatabaseFile);
        var allow = new AllowList(DataPaths.DatabaseFile);
        _handler = new ThreatHandler(quarantine, log, allow);
        _handler.ThreatFound += t =>
        {
            _logger.LogWarning("Threat detected: {Name} at {Path} ({Status})", t.ThreatName, t.FilePath, t.Status);
            _ = _pipe.BroadcastAsync(new PipeMessage { Type = "threat", Threat = t }, CancellationToken.None);
        };

        var yara = new NativeYaraEngine();
        if (yara.IsAvailable) yara.LoadRulesFromDirectory(DataPaths.RulesDir);
        _yara = yara;

        _host = new ClamdHost(() => _settings);
        _protector = new RealTimeProtector(CreateScanner, () => RealTimeOptions(), () => ScanPolicy.FromSettings(_settings, _host.Install?.Directory));
        _scheduler = new MaintenanceScheduler(() => _settings, UpdateAsync, ScheduledScanAsync);
        _scheduler.Start();

        var supervisor = SuperviseAsync(stoppingToken);
        await _pipe.RunAsync(stoppingToken).ConfigureAwait(false);
        try { await supervisor.ConfigureAwait(false); } catch (OperationCanceledException) { }
    }

    private Scanner CreateScanner() =>
        new(() => _host!.Client, _handler!, ScanPolicy.FromSettings(_settings, _host!.Install?.Directory), _yara);

    /// <summary>
    /// When running as SYSTEM, ignore engine-location overrides from the shared settings file:
    /// the scan engine must always come from the trusted install directory, never from a
    /// user-writable path.
    /// </summary>
    private static void SanitizeServiceSettings(AppSettings s)
    {
        if (!UserLocations.IsRunningAsSystem) return;
        s.ClamAvDirectory = string.Empty;
    }

    /// <summary>
    /// The generated engine configs are read by clamd/freshclam running as SYSTEM, so after
    /// every rewrite they are locked down to SYSTEM/Admins/creator (a local user must not be
    /// able to e.g. redirect clamd's LogFile).
    /// </summary>
    private static void SecureEngineConfig()
    {
        DataFolderAccess.ProtectSharedFile(ClamConfig.ClamdConfPath);
        DataFolderAccess.ProtectSharedFile(ClamConfig.FreshclamConfPath);
    }

    /// <summary>Real-time detections follow the user's auto-quarantine choice (protected files still wait).</summary>
    private ScannerOptions RealTimeOptions()
    {
        var o = ScannerOptions.FromSettings(_settings);
        o.EnableHeuristics = false; // heuristics only in on-demand scans
        return o;
    }

    /// <summary>Keeps clamd alive and the shield in the state the user chose.</summary>
    private async Task SuperviseAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var state = await _host!.EnsureRunningAsync(ct).ConfigureAwait(false);
                SecureEngineConfig();
                if (state == EngineState.NoDefinitions)
                {
                    await UpdateAsync(ct).ConfigureAwait(false);
                    state = await _host.EnsureRunningAsync(ct).ConfigureAwait(false);
                }
                await ApplyShieldAsync().ConfigureAwait(false);
                await BroadcastStatusIfChangedAsync().ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Supervisor error");
                DebugLog.Error("Service", "supervisor", ex);
            }
            try { await Task.Delay(SupervisorInterval, ct).ConfigureAwait(false); } catch { break; }
        }
    }

    private async Task ApplyShieldAsync()
    {
        await _applyGate.WaitAsync().ConfigureAwait(false);
        try
        {
            bool want = _settings.RealTimeProtection && _host!.State == EngineState.Ready;
            if (want && !_protector!.Enabled)
            {
                _protector.Start(includeProcessMonitor: true);
                DebugLog.Write("Service", "real-time protection started");
            }
            else if (!want && _protector!.Enabled)
            {
                _protector.Stop();
                DebugLog.Write("Service", "real-time protection stopped");
            }
            else if (want && !_protector!.FileGuardActive)
            {
                // something broke: restart it rather than pretend
                _protector.Stop();
                _protector.Start(includeProcessMonitor: true);
            }
        }
        finally
        {
            _applyGate.Release();
        }
    }

    private ServiceStatus BuildStatus()
    {
        var status = new ServiceStatus
        {
            EngineState = _host?.State ?? EngineState.Unknown,
            EngineMessage = _host?.Message ?? string.Empty
        };
        _protector?.FillStatus(status);
        status.ShieldEnabled = _settings.RealTimeProtection;
        if (status.ShieldEnabled && !status.ShieldActive && status.ShieldProblem == null)
            status.ShieldProblem = status.EngineState == EngineState.Ready ? "Real-time protection is starting." : "Waiting for the scan engine.";
        return status;
    }

    private async Task BroadcastStatusIfChangedAsync()
    {
        var status = BuildStatus();
        var json = System.Text.Json.JsonSerializer.Serialize(status);
        if (json == _lastStatusJson) return;
        _lastStatusJson = json;
        await _pipe.BroadcastAsync(new PipeMessage { Type = "status", Status = status }, _stopping).ConfigureAwait(false);
    }

    private async Task OnMessageAsync(PipeClient client, PipeMessage msg, CancellationToken ct)
    {
        switch (msg.Type)
        {
            case "ping":
                await client.SendAsync(new PipeMessage { Type = "pong" }, ct).ConfigureAwait(false);
                break;

            case "subscribe":
                await client.SendAsync(new PipeMessage { Type = "status", Status = BuildStatus() }, ct).ConfigureAwait(false);
                break;

            case "setShield":
                // turning the machine-wide shield OFF needs an administrator; anyone may turn it on
                if (!msg.Enabled && !client.ClientIsAdmin())
                {
                    DebugLog.Write("Service", "refused setShield=off from a non-admin client");
                    await client.SendAsync(new PipeMessage { Type = "status", Status = BuildStatus() }, ct).ConfigureAwait(false);
                    break;
                }
                _settings.RealTimeProtection = msg.Enabled;
                try
                {
                    _settings.Save(DataPaths.SettingsFile);
                    DataFolderAccess.ProtectSharedFile(DataPaths.SettingsFile);
                }
                catch (Exception ex) { DebugLog.Write("Service", "settings save failed: " + ex.Message); }
                await ApplyShieldAsync().ConfigureAwait(false);
                _lastStatusJson = string.Empty;
                await BroadcastStatusIfChangedAsync().ConfigureAwait(false);
                break;

            case "saveSettings":
                // the app cannot write the (protected) settings file itself when the service
                // is installed, so it sends the new settings here; the service validates them
                try
                {
                    var incoming = AppSettings.FromJson(msg.SettingsJson);
                    if (incoming == null) break;
                    incoming.Normalize();
                    SanitizeServiceSettings(incoming);
                    if (!incoming.RealTimeProtection && _settings.RealTimeProtection && !client.ClientIsAdmin())
                        incoming.RealTimeProtection = true; // shield-off needs admin, also via settings
                    _settings = incoming;
                    _settings.Save(DataPaths.SettingsFile);
                    DataFolderAccess.ProtectSharedFile(DataPaths.SettingsFile);
                    if (ClamConfig.WriteAll(_settings))
                        await _host!.RestartIfOwnedAsync(ct).ConfigureAwait(false);
                    SecureEngineConfig();
                    await ApplyShieldAsync().ConfigureAwait(false);
                    _lastStatusJson = string.Empty;
                    await BroadcastStatusIfChangedAsync().ConfigureAwait(false);
                }
                catch (Exception ex) { DebugLog.Error("Service", "saveSettings failed", ex); }
                break;

            case "reloadSettings":
                _settings = AppSettings.Load(DataPaths.SettingsFile);
                SanitizeServiceSettings(_settings);
                if (ClamConfig.WriteAll(_settings))
                    await _host!.RestartIfOwnedAsync(ct).ConfigureAwait(false);
                SecureEngineConfig();
                await ApplyShieldAsync().ConfigureAwait(false);
                _lastStatusJson = string.Empty;
                await BroadcastStatusIfChangedAsync().ConfigureAwait(false);
                break;

            case "reloadEngine":
                if (_host!.State == EngineState.Ready) await _host.ReloadAsync(ct).ConfigureAwait(false);
                else await _host.EnsureRunningAsync(ct).ConfigureAwait(false);
                await ApplyShieldAsync().ConfigureAwait(false);
                await BroadcastStatusIfChangedAsync().ConfigureAwait(false);
                break;
        }
    }

    private async Task UpdateAsync(CancellationToken ct)
    {
        var result = await _freshclam.RunAsync(_settings, null, ct).ConfigureAwait(false);
        _logger.LogInformation("Definitions update: {Message}", result.Message);
        if (result.Success)
        {
            if (_host!.State == EngineState.Ready) await _host.ReloadAsync(ct).ConfigureAwait(false);
            else await _host.EnsureRunningAsync(ct).ConfigureAwait(false);
        }
    }

    private async Task ScheduledScanAsync(CancellationToken ct)
    {
        if (_host!.State != EngineState.Ready) return;
        var request = new ScanRequest
        {
            Mode = ScanMode.Quick,
            Source = "Scheduled scan",
            Options = ScannerOptions.FromSettings(_settings)
        };
        request.Options.MaxDegreeOfParallelism = 1; // stay in the background
        var summary = await CreateScanner().ScanAsync(request, null, null, ct).ConfigureAwait(false);
        StateStore.Update(s =>
        {
            s.LastScanUtc = summary.FinishedUtc;
            s.LastScanMode = summary.Mode;
            s.LastScanFiles = summary.FilesScanned;
            s.LastScanThreats = summary.Threats.Count;
            s.LastScanCancelled = summary.Cancelled;
        });
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        DebugLog.Write("Service", "stopping");
        _scheduler?.Stop();
        _protector?.Dispose();
        await _pipe.CloseAllAsync().ConfigureAwait(false);
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        if (_host != null)
        {
            await _host.StopAsync().ConfigureAwait(false);
            _host.Dispose();
        }
        _yara?.Dispose();
    }
}
