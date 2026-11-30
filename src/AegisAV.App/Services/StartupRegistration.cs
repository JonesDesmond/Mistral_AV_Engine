using AegisAV.Shared;
using Microsoft.Win32;

namespace AegisAV.App.Services;

/// <summary>"Start AegisAV when I sign in" (per user, no admin needed).</summary>
public static class StartupRegistration
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "AegisAV";

    public static void Apply(bool enabled, string exePath)
    {
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(RunKey);
            if (enabled)
                key.SetValue(ValueName, $"\"{exePath}\" --minimized");
            else if (key.GetValue(ValueName) != null)
                key.DeleteValue(ValueName, throwOnMissingValue: false);
        }
        catch (Exception ex)
        {
            DebugLog.Write("Startup", "could not update Run key: " + ex.Message);
        }
    }
}
