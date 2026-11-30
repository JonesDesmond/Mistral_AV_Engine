using AegisAV.Shared;
using Wpf.Ui.Appearance;
using Wpf.Ui.Controls;

namespace AegisAV.App.Services;

/// <summary>Light / dark / follow-Windows theme.</summary>
public static class ThemeService
{
    private static System.Windows.Window? _watched;

    public static void Apply(ThemePreference preference)
    {
        try
        {
            ApplyCore(preference);
        }
        catch (Exception ex)
        {
            // a theme problem must never stop the app from starting
            DebugLog.Write("UI", "theme apply failed: " + ex.Message);
        }
    }

    private static void ApplyCore(ThemePreference preference)
    {
        var window = System.Windows.Application.Current?.MainWindow;
        if (_watched != null)
        {
            try { SystemThemeWatcher.UnWatch(_watched); } catch { }
            _watched = null;
        }

        switch (preference)
        {
            case ThemePreference.Light:
                ApplicationThemeManager.Apply(ApplicationTheme.Light, WindowBackdropType.Mica, true);
                break;
            case ThemePreference.Dark:
                ApplicationThemeManager.Apply(ApplicationTheme.Dark, WindowBackdropType.Mica, true);
                break;
            default:
                ApplicationThemeManager.ApplySystemTheme(true);
                if (window != null)
                {
                    SystemThemeWatcher.Watch(window, WindowBackdropType.Mica, true);
                    _watched = window;
                }
                break;
        }
    }
}
