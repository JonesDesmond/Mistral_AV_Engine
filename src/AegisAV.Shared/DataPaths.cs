namespace AegisAV.Shared;

/// <summary>
/// Resolves the app data directory. Prefers %ProgramData%\AegisAV (shared between
/// the GUI and the service); falls back to %LocalAppData%\AegisAV when ProgramData
/// is not writable (non-elevated GUI run).
/// </summary>
public static class DataPaths
{
    public const string AppFolderName = "AegisAV";

    public static string ResolveDataDir()
    {
        var programData = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), AppFolderName);
        try
        {
            Directory.CreateDirectory(programData);
            return programData;
        }
        catch
        {
            var local = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), AppFolderName);
            Directory.CreateDirectory(local);
            return local;
        }
    }
}
