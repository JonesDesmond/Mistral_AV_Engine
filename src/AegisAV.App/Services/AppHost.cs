using System.IO;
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

namespace AegisAV.App.Services;

/// <summary>
/// Composition root of the app. When the AegisAV service is installed it owns the scan
/// engine, real-time protection and the schedule, and the app only talks to it. Without the
/// service (portable / developer use) the app does all of that itself while it is open.
/// </summary>
public sealed class AppHost : IDisposable
{
    private readonly CancellationTokenSource _cts = new();
    private readonly FreshclamRunner _freshclam = new();
    private RealTimeProtector? _localProtector;
    private MaintenanceScheduler? _localScheduler;
    private int _engineLoopStarted;

    public AppSettings Settings { get; private set; }
    public QuarantineManager Quarantine { get; }
    public DetectionLog Log { get; }
    public AllowList Allow { get; }
    public ThreatHandler Handler { get; }
    public IYaraEngine Yara { get; }
    public ClamdHost Engine { get; }
    public ServiceConnection Service { get; } = new();

    /// <summary>Raised (on a background thread) for every new detection, local or from the service.</summary>
    public event Action<ThreatInfo>? ThreatDetected;
    /// <summary>Raised when a detection's status changes (quarantined, allowed...).</summary>
    public event Action<ThreatInfo>? ThreatUpdated;
    /// <summary>Raised whenever engine / shield / service state may have changed.</summary>
    public event Action? StatusChanged;
    public event Action<UpdateProgress>? UpdateProgressChanged;
    public event Action<UpdateResult>? UpdateFinished;

    public bool IsUpdating { get; private set; }
    public UpdateProgress? CurrentUpdateProgress { get; private set; }

    public AppHost()
    {
        Settings = AppSettings.Load(DataPaths.SettingsFile);
        DebugLog.Write("App", $"AegisAV {Version} starting; data={DataPaths.DataDir} shared={DataPaths.IsShared}");

        Quarantine = new QuarantineManager(DataPaths.QuarantineDir, DataPaths.DatabaseFile);
        Log = new DetectionLog(DataPaths.DatabaseFile);
        Allow = new AllowList(DataPaths.DatabaseFile);
        Handler = new ThreatHandler(Quarantine, Log, Allow);
        Handler.ThreatFound += t => ThreatDetected?.Invoke(t);
        Handler.ThreatUpdated += t => ThreatUpdated?.Invoke(t);

        Yara = new NativeYaraEngine();
        if (Yara.IsAvailable) Yara.LoadRulesFromDirectory(DataPaths.RulesDir);

        Engine = new ClamdHost(() => Settings);
        Engine.StateChanged += () => StatusChanged?.Invoke();

        Service.ConnectionChanged += OnServiceConnectionChanged;
        Service.StatusReceived += _ => StatusChanged?.Invoke();
        Service.ThreatReceived += t => ThreatDetected?.Invoke(t);
    }

    public static string Version =>
        typeof(AppHost).Assembly.GetName().Version?.ToString(3) ?? "2.0.0";

    public bool ServiceConnected => Service.IsConnected;

    // ------------------------------------------------------------------ status

    public EngineState EngineState => ServiceConnected && Service.LastStatus is { } s && Engine.State != EngineState.Ready
        ? s.EngineState
        : Engine.State;

    public string EngineMessage => ServiceConnected && Service.LastStatus is { } s && Engine.State != EngineState.Ready
        ? s.EngineMessage
        : Engine.Message;

    public bool ShieldEnabled => Settings.RealTimeProtection;

    public bool ShieldActive => ServiceConnected
        ? Service.LastStatus?.ShieldActive ?? false
        : _localProtector is { Enabled: true, FileGuardActive: true };

    public string? ShieldProblem => ServiceConnected
        ? Service.LastStatus?.ShieldProblem
        : _localProtector?.Problem ?? (ShieldEnabled && !ShieldActive ? "Waiting for the scan engine." : null);

    public DefinitionsInfo Definitions => AegisAV.Engine.ClamAV.Definitions.Read(DataPaths.DefinitionsDir);

    // ------------------------------------------------------------------ startup

    public void Start()
    {
        Service.Start();
        if (Interlocked.Exchange(ref _engineLoopStarted, 1) == 0)
            _ = Task.Run(() => EngineLoopAsync(_cts.Token));
    }

    /// <summary>
    /// Keeps a scan engine available: when the service is present it starts clamd; otherwise
    /// we start it ourselves (downloading definitions first on the very first run).
    /// </summary>
    private async Task EngineLoopAsync(CancellationToken ct)
    {
        // give the service a moment to answer before deciding to host the engine ourselves
        await Task.Delay(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (await Engine.Client.PingAsync(ct).ConfigureAwait(false))
                {
                    await Engine.EnsureRunningAsync(ct).ConfigureAwait(false);
                }
                else if (!ServiceConnected)
                {
                    var state = await Engine.EnsureRunningAsync(ct).ConfigureAwait(false);
                    var lastAttempt = StateStore.Read().LastUpdateAttemptUtc;
                    bool mayRetry = lastAttempt == null || DateTime.UtcNow - lastAttempt > TimeSpan.FromMinutes(15);
                    if (state == EngineState.NoDefinitions && !IsUpdating && mayRetry)
                    {
                        await UpdateDefinitionsAsync(ct).ConfigureAwait(false);
                        await Engine.EnsureRunningAsync(ct).ConfigureAwait(false);
                    }
                }
                ApplyLocalProtection();
                StatusChanged?.Invoke();
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { DebugLog.Error("App", "engine loop", ex); }

            try { await Task.Delay(TimeSpan.FromSeconds(Engine.State == EngineState.Ready ? 30 : 10), ct).ConfigureAwait(false); }
            catch { break; }
        }
    }

    private void OnServiceConnectionChanged()
    {
        ApplyLocalProtection();
        StatusChanged?.Invoke();
    }

    /// <summary>Runs real-time protection and the schedule in-app only when no service does it.</summary>
    private void ApplyLocalProtection()
    {
        bool local = !ServiceConnected;
        bool wantShield = local && Settings.RealTimeProtection && Engine.State == EngineState.Ready;

        _localProtector ??= new RealTimeProtector(CreateScanner, () =>
        {
            var o = ScannerOptions.FromSettings(Settings);
            o.EnableHeuristics = false;
            return o;
        }, CreatePolicy);

        if (wantShield && !_localProtector.Enabled)
            _localProtector.Start(includeProcessMonitor: true);
        else if (!wantShield && _localProtector.Enabled)
            _localProtector.Stop();

        _localScheduler ??= new MaintenanceScheduler(() => Settings,
            async ct => await UpdateDefinitionsAsync(ct).ConfigureAwait(false),
            async ct => await ScheduledScanAsync(ct).ConfigureAwait(false));
        if (local) _localScheduler.Start();
        else _localScheduler.Stop();
    }

    // ------------------------------------------------------------------ actions

    public ScanPolicy CreatePolicy() => ScanPolicy.FromSettings(Settings, Engine.Install?.Directory);

    public Scanner CreateScanner() => new(() => Engine.Client, Handler, CreatePolicy(), Yara);

    public async Task<ScanSummary> RunScanAsync(ScanRequest request, IProgress<ScanProgress>? progress, PauseController? pause, CancellationToken ct)
    {
        if (Engine.State != EngineState.Ready)
            await Engine.EnsureRunningAsync(ct).ConfigureAwait(false);
        if (!await Engine.Client.PingAsync(ct).ConfigureAwait(false))
            throw new FriendlyException(EngineState switch
            {
                EngineState.Starting => "The scan engine is still starting (it loads millions of virus signatures). Please try again in a minute.",
                EngineState.NoDefinitions => "Virus definitions are still being downloaded. Please try again in a few minutes.",
                EngineState.NotInstalled => "The ClamAV scan engine is missing. Please reinstall AegisAV.",
                _ => "The scan engine is not running. " + EngineMessage
            });

        var summary = await CreateScanner().ScanAsync(request, progress, pause, ct).ConfigureAwait(false);
        StateStore.Update(s =>
        {
            s.LastScanUtc = summary.FinishedUtc;
            s.LastScanMode = summary.Mode;
            s.LastScanFiles = summary.FilesScanned;
            s.LastScanThreats = summary.Threats.Count;
            s.LastScanCancelled = summary.Cancelled;
        });
        StatusChanged?.Invoke();
        return summary;
    }

    private async Task ScheduledScanAsync(CancellationToken ct)
    {
        var request = new ScanRequest { Mode = ScanMode.Quick, Source = "Scheduled scan", Options = ScannerOptions.FromSettings(Settings) };
        request.Options.MaxDegreeOfParallelism = 1;
        try { await RunScanAsync(request, null, null, ct).ConfigureAwait(false); }
        catch (Exception ex) when (ex is not OperationCanceledException) { DebugLog.Write("Scheduler", "scheduled scan failed: " + ex.Message); }
    }

    public async Task<UpdateResult> UpdateDefinitionsAsync(CancellationToken ct)
    {
        if (IsUpdating)
            return new UpdateResult { Success = false, Message = "An update is already running." };
        IsUpdating = true;
        CurrentUpdateProgress = new UpdateProgress { Phase = "Checking for new virus definitions..." };
        UpdateProgressChanged?.Invoke(CurrentUpdateProgress);
        StatusChanged?.Invoke();
        UpdateResult result;
        try
        {
            var progress = new Progress<UpdateProgress>(p =>
            {
                CurrentUpdateProgress = p;
                UpdateProgressChanged?.Invoke(p);
            });
            result = await _freshclam.RunAsync(Settings, progress, ct).ConfigureAwait(false);
            if (result.Success)
            {
                if (ServiceConnected) await Service.SendAsync(new PipeMessage { Type = "reloadEngine" }).ConfigureAwait(false);
                else if (Engine.State == EngineState.Ready) await Engine.ReloadAsync(ct).ConfigureAwait(false);
                else _ = Engine.EnsureRunningAsync(_cts.Token);
            }
        }
        finally
        {
            IsUpdating = false;
            CurrentUpdateProgress = null;
        }
        UpdateFinished?.Invoke(result);
        StatusChanged?.Invoke();
        return result;
    }

    public async Task SetShieldAsync(bool on)
    {
        Settings.RealTimeProtection = on;
        await PersistSettingsAsync().ConfigureAwait(false);
        DebugLog.Write("Shield", "set to " + (on ? "ON" : "OFF"));
        if (ServiceConnected)
            await Service.SendAsync(new PipeMessage { Type = "setShield", Enabled = on }).ConfigureAwait(false);
        ApplyLocalProtection();
        StatusChanged?.Invoke();
    }

    /// <summary>Persists settings, tells the service, applies engine limits.</summary>
    public async Task SaveSettingsAsync()
    {
        bool viaService = ServiceConnected;
        await PersistSettingsAsync().ConfigureAwait(false);
        bool clamdChanged = ClamConfig.WriteAll(Settings);
        if (!viaService && clamdChanged)
            await Engine.RestartIfOwnedAsync(_cts.Token).ConfigureAwait(false);
        // when the service is connected it applied the settings when it saved them ("saveSettings")
        ApplyLocalProtection();
        StatusChanged?.Invoke();
    }

    /// <summary>
    /// When the service is installed it owns the (ACL-protected) settings file, so the app
    /// sends the new settings over the pipe instead of writing the file directly.
    /// </summary>
    private Task PersistSettingsAsync()
    {
        if (ServiceConnected)
            return Service.SendAsync(new PipeMessage { Type = "saveSettings", SettingsJson = Settings.ToJson() });
        SaveSettingsFile();
        return Task.CompletedTask;
    }

    private void SaveSettingsFile()
    {
        try { Settings.Save(DataPaths.SettingsFile); }
        catch (Exception ex) { DebugLog.Error("Settings", "save failed", ex); }
    }

    public void Dispose()
    {
        try { _cts.Cancel(); } catch { }
        _localScheduler?.Dispose();
        _localProtector?.Dispose();
        Service.Dispose();
        try { Engine.StopAsync().Wait(TimeSpan.FromSeconds(4)); } catch { }
        Engine.Dispose();
        Yara.Dispose();
        _cts.Dispose();
    }
}
