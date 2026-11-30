namespace AegisAV.Shared;

/// <summary>
/// Resolves the data directory shared by the app and the background service.
/// %ProgramData%\AegisAV is used when it is actually writable (the installer / service grant
/// the Users group modify rights on it); otherwise %LocalAppData%\AegisAV.
/// </summary>
public static class DataPaths
{
    public const string AppFolderName = "AegisAV";

    private static string? _dataDir;
    private static readonly object Gate = new();

    /// <summary>For tests: force a specific data directory.</summary>
    public static void Override(string dir)
    {
        lock (Gate) _dataDir = dir;
    }

    public static string DataDir
    {
        get
        {
            lock (Gate) return _dataDir ??= Resolve();
        }
    }

    public static string SharedDataDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), AppFolderName);

    public static string DefinitionsDir => Sub("db");
    public static string QuarantineDir => Sub("Quarantine");
    public static string LogsDir => Sub("logs");
    public static string RulesDir => Sub("rules");
    public static string ConfigDir => Sub("conf");
    public static string SettingsFile => Path.Combine(DataDir, "settings.json");
    public static string StateFile => Path.Combine(DataDir, "state.json");
    public static string DatabaseFile => Path.Combine(DataDir, "aegis.db");

    public static bool IsShared => string.Equals(DataDir, SharedDataDir, StringComparison.OrdinalIgnoreCase);

    private static string Sub(string name)
    {
        var p = Path.Combine(DataDir, name);
        Directory.CreateDirectory(p);
        return p;
    }

    private static string Resolve()
    {
        var shared = SharedDataDir;
        if (IsWritable(shared)) return shared;

        var local = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), AppFolderName);
        Directory.CreateDirectory(local);
        return local;
    }

    /// <summary>Creating a folder is not enough: files created by the service may still be read-only for us.</summary>
    public static bool IsWritable(string dir)
    {
        try
        {
            Directory.CreateDirectory(dir);
            var probe = Path.Combine(dir, $".write-probe-{Environment.ProcessId}");
            File.WriteAllText(probe, "x");
            File.Delete(probe);

            // existing shared files must be writable too, not just the folder
            foreach (var name in new[] { "settings.json", "state.json", "aegis.db" })
            {
                var f = Path.Combine(dir, name);
                if (!File.Exists(f)) continue;
                using var fs = new FileStream(f, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
            }
            return true;
        }
        catch
        {
            return false;
        }
    }
}
