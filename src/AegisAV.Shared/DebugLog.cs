using System.Text;

namespace AegisAV.Shared;

/// <summary>
/// Simple file logger. Everything is appended to %DataDir%\debug.log with
/// timestamps, so the user can send the file for debugging.
/// </summary>
public static class DebugLog
{
    private static readonly object Gate = new();
    private static string? _path;

    public static string LogPath => _path ??= Path.Combine(DataPaths.ResolveDataDir(), "debug.log");

    public static void Write(string category, string message)
    {
        var line = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff}] [{category}] {message}";
        lock (Gate)
        {
            try
            {
                File.AppendAllText(LogPath, line + Environment.NewLine, Encoding.UTF8);
            }
            catch
            {
                // logging must never crash the app
            }
        }
    }
}
