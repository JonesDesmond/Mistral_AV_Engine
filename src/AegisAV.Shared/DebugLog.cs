using System.Text;

namespace AegisAV.Shared;

/// <summary>
/// Simple shareable log file (%DataDir%\debug.log). Rotated at 5 MB so it never grows forever.
/// Technical details go here; the UI only shows friendly messages.
/// </summary>
public static class DebugLog
{
    private const long MaxBytes = 5L * 1024 * 1024;
    private static readonly object Gate = new();
    private static string? _path;

    public static string LogPath => _path ??= Path.Combine(DataPaths.DataDir, "debug.log");

    public static void Write(string category, string message)
    {
        var line = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff}] [{Environment.ProcessId}] [{category}] {message}";
        lock (Gate)
        {
            try
            {
                var fi = new FileInfo(LogPath);
                if (fi.Exists && fi.Length > MaxBytes)
                    File.Move(LogPath, Path.ChangeExtension(LogPath, ".old.log"), overwrite: true);
                File.AppendAllText(LogPath, line + Environment.NewLine, Encoding.UTF8);
            }
            catch
            {
                // logging must never crash the app
            }
        }
    }

    public static void Error(string category, string context, Exception ex) =>
        Write(category, $"{context}: {ex}");
}
