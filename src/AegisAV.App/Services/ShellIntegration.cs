using AegisAV.Shared;
using Microsoft.Win32;

namespace AegisAV.App.Services;

/// <summary>
/// Installs/removes the per-user (HKCU, no admin) "Scan with AegisAV"
/// Explorer context-menu entries for files, folders, drives and the
/// folder background. On Windows 11 the entry appears under
/// "Show more options" in the right-click menu.
/// </summary>
public static class ShellIntegration
{
    private static readonly string[] Keys =
    {
        @"*\shell\AegisAV",
        @"Directory\shell\AegisAV",
        @"Directory\Background\shell\AegisAV",
        @"Drive\shell\AegisAV"
    };

    public static bool IsInstalled(string exePath)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Classes\*\shell\AegisAV\command");
            return key?.GetValue("") is string command
                   && command.Contains(exePath, StringComparison.OrdinalIgnoreCase)
                   && command.Contains("--scan", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    public static string Install(string exePath)
    {
        try
        {
            foreach (var key in Keys)
            {
                using var k = Registry.CurrentUser.CreateSubKey($@"Software\Classes\{key}");
                if (k == null) continue;
                k.SetValue("", "Scan with AegisAV");
                k.SetValue("Icon", exePath);
                var arg = key == @"Directory\Background\shell\AegisAV" ? "%V" : "%1";
                var command = $"\"{exePath}\" --scan \"{arg}\"";
                using var cmd = k.CreateSubKey("command");
                cmd?.SetValue("", command);
                DebugLog.Write("Shell", $"set HKCU\\Software\\Classes\\{key}\\command = {command}");
            }
            DebugLog.Write("Shell", $"context menu installed for {exePath}");
            return "Installed. On Windows 11 right-click -> 'Show more options' -> 'Scan with AegisAV'.";
        }
        catch (Exception ex)
        {
            DebugLog.Write("Shell", "install failed: " + ex.Message);
            return "Install failed: " + ex.Message;
        }
    }

    public static string Uninstall()
    {
        try
        {
            foreach (var key in Keys)
                Registry.CurrentUser.DeleteSubKeyTree($@"Software\Classes\{key}", throwOnMissingSubKey: false);
            DebugLog.Write("Shell", "context menu removed");
            return "Removed 'Scan with AegisAV' from the Explorer context menu.";
        }
        catch (Exception ex)
        {
            DebugLog.Write("Shell", "uninstall failed: " + ex.Message);
            return "Remove failed: " + ex.Message;
        }
    }
}
