using System.Text.Json;
using System.Text.Json.Serialization;
using AegisAV.Shared.Models;

namespace AegisAV.Shared.State;

/// <summary>Facts the app and the service share: last scan, last update, schedule bookkeeping.</summary>
public sealed class AppState
{
    public DateTime? LastScanUtc { get; set; }
    public ScanMode? LastScanMode { get; set; }
    public long LastScanFiles { get; set; }
    public int LastScanThreats { get; set; }
    public bool LastScanCancelled { get; set; }

    public DateTime? LastUpdateAttemptUtc { get; set; }
    public DateTime? LastUpdateSuccessUtc { get; set; }
    public string LastUpdateMessage { get; set; } = string.Empty;

    public DateTime? LastScheduledScanUtc { get; set; }
    public DateTime? LastAppUpdateCheckUtc { get; set; }
}

/// <summary>
/// Read-modify-write access to state.json, safe across the app and service processes
/// (an exclusive file handle acts as the lock).
/// </summary>
public static class StateStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string? PathOverride { get; set; }
    private static string FilePath => PathOverride ?? DataPaths.StateFile;

    public static AppState Read()
    {
        try
        {
            if (!File.Exists(FilePath)) return new AppState();
            using var fs = OpenWithRetry(FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return JsonSerializer.Deserialize<AppState>(fs, JsonOptions) ?? new AppState();
        }
        catch (Exception ex)
        {
            DebugLog.Write("State", "state.json unreadable: " + ex.Message);
            return new AppState();
        }
    }

    public static void Update(Action<AppState> change)
    {
        try
        {
            using var fs = OpenWithRetry(FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            AppState state;
            try
            {
                state = fs.Length > 0 ? JsonSerializer.Deserialize<AppState>(fs, JsonOptions) ?? new AppState() : new AppState();
            }
            catch (JsonException)
            {
                state = new AppState();
            }
            change(state);
            fs.SetLength(0);
            fs.Position = 0;
            JsonSerializer.Serialize(fs, state, JsonOptions);
        }
        catch (Exception ex)
        {
            DebugLog.Write("State", "could not update state.json: " + ex.Message);
        }
    }

    private static FileStream OpenWithRetry(FileMode mode, FileAccess access, FileShare share)
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                return new FileStream(FilePath, mode, access, share);
            }
            catch (IOException) when (attempt < 40)
            {
                Thread.Sleep(50);
            }
        }
    }
}
