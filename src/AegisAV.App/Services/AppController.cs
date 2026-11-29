using System.IO;
using System.IO.Pipes;
using AegisAV.Engine.Audit;
using AegisAV.Engine.Quarantine;
using AegisAV.Engine.Scanning;
using AegisAV.Engine.Signatures;
using AegisAV.Engine.Watch;
using AegisAV.Engine.Yara;
using AegisAV.Shared.Ipc;
using AegisAV.Shared.Models;
using AegisAV.Updater;

namespace AegisAV.App.Services;

/// <summary>
/// Composition root for the GUI process: loads the signature database, owns
/// the quarantine vault and detection log, prefers the background service over
/// the named pipe for real-time events, and falls back to an in-process
/// protector when the service is not running.
/// </summary>
public sealed class AppController : IDisposable
{
    private readonly CancellationTokenSource _cts = new();
    private RealTimeProtector? _localProtector;
    private NamedPipeClientStream? _pipe;
    private StreamReader? _pipeReader;
    private StreamWriter? _pipeWriter;

    public string DataDir { get; }
    public string DbDir { get; }
    public SignatureDatabase Database { get; private set; }
    public QuarantineManager Quarantine { get; }
    public DetectionLog Log { get; }
    public IYaraEngine Yara { get; }

    public bool ServiceConnected { get; private set; }
    public bool ShieldOn { get; private set; } = true;

    public event Action<ThreatInfo>? ThreatDetected;
    public event Action<string>? StatusChanged;

    public AppController()
    {
        DataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "AegisAV");
        DbDir = Path.Combine(DataDir, "db");
        Directory.CreateDirectory(DataDir);
        Directory.CreateDirectory(DbDir);

        Database = new SignatureDatabase();
        BuiltinSignatures.AddTo(Database);
        try { Database.LoadDirectory(DbDir); } catch { }

        Quarantine = new QuarantineManager(Path.Combine(DataDir, "Quarantine"), Path.Combine(DataDir, "aegis.db"));
        Log = new DetectionLog(Path.Combine(DataDir, "aegis.db"));

        Yara = new NativeYaraEngine();
        if (Yara.IsAvailable)
            Yara.LoadRulesFromDirectory(Path.Combine(DataDir, "rules"));
    }

    public async Task<bool> TryConnectToServiceAsync()
    {
        try
        {
            var pipe = new NamedPipeClientStream(".", PipeChannel.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(PipeChannel.ConnectTimeoutMs, _cts.Token).ConfigureAwait(false);
            _pipe = pipe;
            _pipeReader = new StreamReader(pipe);
            _pipeWriter = new StreamWriter(pipe) { AutoFlush = true };
            await PipeChannel.WriteAsync(_pipeWriter, new PipeMessage { Type = "subscribe" }, _cts.Token).ConfigureAwait(false);
            ServiceConnected = true;
            _ = Task.Run(PipeLoopAsync);
            return true;
        }
        catch
        {
            ServiceConnected = false;
            return false;
        }
    }

    private async Task PipeLoopAsync()
    {
        try
        {
            PipeMessage? msg;
            while ((msg = await PipeChannel.ReadAsync(_pipeReader!, _cts.Token).ConfigureAwait(false)) != null)
            {
                if (msg.Type == "threat" && msg.Threat != null)
                    ThreatDetected?.Invoke(msg.Threat);
                else if (msg.Type == "status" && msg.Text != null)
                    StatusChanged?.Invoke(msg.Text);
            }
        }
        catch
        {
            // pipe closed
        }
        ServiceConnected = false;
    }

    public async Task SetShieldAsync(bool on)
    {
        ShieldOn = on;
        if (ServiceConnected && _pipeWriter != null)
        {
            try
            {
                await PipeChannel.WriteAsync(_pipeWriter, new PipeMessage { Type = "setShield", Enabled = on }, _cts.Token).ConfigureAwait(false);
                return;
            }
            catch
            {
                ServiceConnected = false;
            }
        }

        if (_localProtector == null)
        {
            _localProtector = new RealTimeProtector(Database, Quarantine, Log, Yara);
            _localProtector.ThreatDetected += t => ThreatDetected?.Invoke(t);
        }
        if (on) _localProtector.Start(); else _localProtector.Stop();
    }

    public async Task<UpdateResult> UpdateDatabaseAsync(string? mirror, IProgress<UpdateProgress> progress, CancellationToken ct)
    {
        var updater = new CvdUpdater(DbDir);
        var result = await updater.UpdateAsync(mirror, progress, ct).ConfigureAwait(false);
        if (result.Success)
        {
            var db = new SignatureDatabase();
            BuiltinSignatures.AddTo(db);
            db.LoadDirectory(DbDir);
            Database = db;
        }
        return result;
    }

    public DatabaseStatus GetDatabaseStatus()
    {
        DateTime? last = null;
        var main = string.Empty;
        var daily = string.Empty;
        if (Directory.Exists(DbDir))
        {
            foreach (var file in Directory.EnumerateFiles(DbDir))
            {
                var name = Path.GetFileName(file).ToLowerInvariant();
                var ext = Path.GetExtension(name);
                if (ext is not (".cvd" or ".cld")) continue;
                try
                {
                    var header = CvdArchive.ReadHeader(file);
                    var t = header.TimeUtc ?? File.GetLastWriteTimeUtc(file);
                    if (last == null || t > last) last = t;
                    if (name.StartsWith("main")) main = "v" + header.Version;
                    if (name.StartsWith("daily")) daily = "v" + header.Version;
                }
                catch { }
            }
        }
        return new DatabaseStatus
        {
            DatabaseDirectory = DbDir,
            LastUpdatedUtc = last,
            SignatureCount = Database.SignatureCount,
            MainVersion = main,
            DailyVersion = daily,
            Files = Database.LoadedFiles
        };
    }

    public async Task<ScanSummary> RunScanAsync(ScanRequest request, IProgress<ScanProgress> progress, CancellationToken ct)
    {
        var scanner = new Scanner(Database, Yara, Quarantine, Log);
        scanner.ThreatFound += t => ThreatDetected?.Invoke(t);
        return await scanner.ScanAsync(request, progress, ct).ConfigureAwait(false);
    }

    public void Dispose()
    {
        try { _cts.Cancel(); } catch { }
        _localProtector?.Dispose();
        try { _pipe?.Dispose(); } catch { }
        Yara.Dispose();
        _cts.Dispose();
    }
}
