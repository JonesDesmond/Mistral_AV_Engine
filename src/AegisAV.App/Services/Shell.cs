using System.Diagnostics;
using System.IO;
using AegisAV.Shared;

namespace AegisAV.App.Services;

/// <summary>Explorer / clipboard / browser helpers.</summary>
public static class Shell
{
    public static void OpenLocation(string path)
    {
        try
        {
            if (File.Exists(path))
                Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
            else if (Directory.Exists(path))
                Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = true });
            else if (Path.GetDirectoryName(path) is { } dir && Directory.Exists(dir))
                Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dir}\"") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            DebugLog.Write("UI", "open in explorer failed: " + ex.Message);
        }
    }

    public static void OpenUrl(string url)
    {
        try
        {
            if (url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            DebugLog.Write("UI", "open url failed: " + ex.Message);
        }
    }

    public static void CopyText(string text)
    {
        try { System.Windows.Clipboard.SetText(text); }
        catch (Exception ex) { DebugLog.Write("UI", "clipboard failed: " + ex.Message); }
    }

    public static string ExePath
    {
        get
        {
            // under "dotnet run" ProcessPath is dotnet.exe; prefer the real apphost
            var apphost = Path.Combine(AppContext.BaseDirectory, "AegisAV.exe");
            return File.Exists(apphost) ? apphost : (Environment.ProcessPath ?? "AegisAV.exe");
        }
    }
}
