using System.Diagnostics;
using AegisAV.Engine.Trust;
using AegisAV.Shared;
using AegisAV.Shared.Models;

namespace AegisAV.Engine.ClamAV;

/// <summary>
/// Makes sure a clamd scan engine is reachable: reuses one that is already running
/// (e.g. hosted by the AegisAV service), otherwise starts the bundled clamd.exe with
/// a generated config and waits until it has loaded the virus definitions.
/// </summary>
public sealed class ClamdHost : IDisposable
{
    private static readonly TimeSpan StartupTimeout = TimeSpan.FromMinutes(5);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private Func<AppSettings> _settings;
    private Process? _process;
    private JobObject? _job;

    public EngineState State { get; private set; } = EngineState.Unknown;
    public string Message { get; private set; } = "Not started";
    public string? EngineVersion { get; private set; }
    public ClamdClient Client { get; private set; }
    public bool OwnsProcess => _process is { HasExited: false };

    public event Action? StateChanged;

    public ClamdHost(Func<AppSettings> settings)
    {
        _settings = settings;
        Client = new ClamdClient(port: settings().ClamdPort);
    }

    public ClamAvInstall? Install => ClamAvLocator.Find(_settings().ClamAvDirectory);

    private void Set(EngineState state, string message)
    {
        State = state;
        Message = message;
        DebugLog.Write("Engine", $"{state}: {message}");
        StateChanged?.Invoke();
    }

    /// <summary>Returns quickly when clamd is already up; may take a minute when starting it.</summary>
    public async Task<EngineState> EnsureRunningAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var settings = _settings();
            if (Client.Port != settings.ClamdPort) Client = new ClamdClient(port: settings.ClamdPort);

            if (await Client.PingAsync(ct).ConfigureAwait(false))
            {
                await RefreshVersionAsync(ct).ConfigureAwait(false);
                if (State != EngineState.Ready) Set(EngineState.Ready, "Scan engine ready");
                return State;
            }

            var install = ClamAvLocator.Find(settings.ClamAvDirectory);
            if (install == null)
            {
                Set(EngineState.NotInstalled, "The ClamAV scan engine is missing. Please reinstall AegisAV.");
                return State;
            }

            // never execute an engine binary that is not a trusted, digitally signed build:
            // the service runs this as SYSTEM, so an unsigned clamd.exe would be code execution
            if (!AuthenticodeVerifier.IsSignedAndTrusted(install.ClamdPath, strictRevocation: true))
            {
                DebugLog.Write("Engine", "refusing to start clamd without a valid signature: " + install.ClamdPath);
                Set(EngineState.Failed, "The scan engine binary is not a trusted, digitally signed ClamAV build. Please reinstall AegisAV.");
                return State;
            }

            if (!Definitions.HasDefinitions(DataPaths.DefinitionsDir))
            {
                Set(EngineState.NoDefinitions, "Virus definitions have not been downloaded yet.");
                return State;
            }

            ClamConfig.WriteAll(settings);
            StartProcess(install);
            Set(EngineState.Starting, "Starting the scan engine (loading virus definitions)...");

            var sw = Stopwatch.StartNew();
            while (sw.Elapsed < StartupTimeout)
            {
                ct.ThrowIfCancellationRequested();
                if (_process is { HasExited: true })
                {
                    var reason = ReadLogTail();
                    Set(EngineState.Failed, "The scan engine could not start." + (reason.Length > 0 ? " Details are in the debug log." : string.Empty));
                    DebugLog.Write("Engine", $"clamd exited with code {_process.ExitCode}. clamd.log tail:\n{reason}");
                    return State;
                }
                if (await Client.PingAsync(ct).ConfigureAwait(false))
                {
                    await RefreshVersionAsync(ct).ConfigureAwait(false);
                    Set(EngineState.Ready, "Scan engine ready");
                    return State;
                }
                await Task.Delay(1000, ct).ConfigureAwait(false);
            }

            Set(EngineState.Failed, "The scan engine took too long to start.");
            return State;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            DebugLog.Error("Engine", "EnsureRunning failed", ex);
            Set(EngineState.Failed, FriendlyErrors.Describe(ex));
            return State;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task RefreshVersionAsync(CancellationToken ct)
    {
        try { EngineVersion = await Client.VersionAsync(ct).ConfigureAwait(false); }
        catch { /* not essential */ }
    }

    /// <summary>Asks clamd to reload definitions after an update (no restart, no downtime).</summary>
    public async Task ReloadAsync(CancellationToken ct = default)
    {
        try
        {
            if (await Client.PingAsync(ct).ConfigureAwait(false))
            {
                await Client.ReloadAsync(ct).ConfigureAwait(false);
                await RefreshVersionAsync(ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            DebugLog.Write("Engine", "reload failed: " + ex.Message);
        }
    }

    /// <summary>Restarts a clamd we own (needed after limit settings change).</summary>
    public async Task RestartIfOwnedAsync(CancellationToken ct = default)
    {
        if (!OwnsProcess) return;
        await StopAsync().ConfigureAwait(false);
        await EnsureRunningAsync(ct).ConfigureAwait(false);
    }

    private void StartProcess(ClamAvInstall install)
    {
        StopOwnedProcess();
        var psi = new ProcessStartInfo(install.ClamdPath, $"--config-file=\"{ClamConfig.ClamdConfPath}\"")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = install.Directory,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        var p = new Process { StartInfo = psi, EnableRaisingEvents = true };
        p.OutputDataReceived += (_, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) DebugLog.Write("clamd", e.Data); };
        p.ErrorDataReceived += (_, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) DebugLog.Write("clamd", e.Data); };
        p.Start();
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        try
        {
            _job ??= new JobObject();
            _job.Add(p);
        }
        catch (Exception ex)
        {
            DebugLog.Write("Engine", "could not attach clamd to job object: " + ex.Message);
        }
        try { p.PriorityClass = ProcessPriorityClass.BelowNormal; } catch { }
        _process = p;
        DebugLog.Write("Engine", $"started clamd pid={p.Id} from {install.ClamdPath}");
    }

    private static string ReadLogTail()
    {
        try
        {
            var log = Path.Combine(DataPaths.LogsDir, "clamd.log");
            if (!File.Exists(log)) return string.Empty;
            using var fs = new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var sr = new StreamReader(fs);
            var lines = sr.ReadToEnd().Split('\n');
            return string.Join('\n', lines.TakeLast(15));
        }
        catch
        {
            return string.Empty;
        }
    }

    public async Task StopAsync()
    {
        if (!OwnsProcess) return;
        await Client.ShutdownAsync().ConfigureAwait(false);
        try
        {
            if (_process != null && !_process.WaitForExit(2500)) _process.Kill();
        }
        catch { }
        StopOwnedProcess();
        Set(EngineState.Unknown, "Scan engine stopped");
    }

    private void StopOwnedProcess()
    {
        try
        {
            if (_process is { HasExited: false }) _process.Kill();
        }
        catch { }
        _process?.Dispose();
        _process = null;
    }

    public void Dispose()
    {
        StopOwnedProcess();
        _job?.Dispose();
        _gate.Dispose();
    }
}
