using System.Globalization;
using System.Windows;

namespace AegisAV.App.ViewModels;

/// <summary>Formats values the way people read them.</summary>
public static class Friendly
{
    public static string Bytes(long bytes) => bytes switch
    {
        >= 1L << 30 => $"{bytes / (double)(1L << 30):0.0} GB",
        >= 1L << 20 => $"{bytes / (double)(1L << 20):0.0} MB",
        >= 1L << 10 => $"{bytes / (double)(1L << 10):0} KB",
        1 => "1 byte",
        _ => $"{bytes} bytes"
    };

    /// <summary>"Today, 14:32", "Yesterday, 09:10", "Mon 3 Nov, 18:00", "3 Nov 2025".</summary>
    public static string When(DateTime utc)
    {
        var local = utc.Kind == DateTimeKind.Local ? utc : DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToLocalTime();
        var today = DateTime.Today;
        var time = local.ToString("t", CultureInfo.CurrentCulture);
        if (local.Date == today) return "Today, " + time;
        if (local.Date == today.AddDays(-1)) return "Yesterday, " + time;
        if (local.Year == today.Year) return local.ToString("ddd d MMM", CultureInfo.CurrentCulture) + ", " + time;
        return local.ToString("d MMM yyyy", CultureInfo.CurrentCulture);
    }

    /// <summary>"just now", "5 minutes ago", "2 days ago", "never".</summary>
    public static string Ago(DateTime? utc)
    {
        if (utc is not { } t) return "never";
        var span = DateTime.UtcNow - DateTime.SpecifyKind(t, DateTimeKind.Utc);
        if (span < TimeSpan.Zero) span = TimeSpan.Zero;
        if (span.TotalMinutes < 1) return "just now";
        if (span.TotalMinutes < 60) return Plural((int)span.TotalMinutes, "minute") + " ago";
        if (span.TotalHours < 24) return Plural((int)span.TotalHours, "hour") + " ago";
        if (span.TotalDays < 60) return Plural((int)span.TotalDays, "day") + " ago";
        return Plural((int)(span.TotalDays / 30), "month") + " ago";
    }

    public static string Duration(TimeSpan span)
    {
        if (span.TotalSeconds < 60) return Plural(Math.Max(1, (int)span.TotalSeconds), "second");
        if (span.TotalMinutes < 60) return Plural((int)Math.Round(span.TotalMinutes), "minute");
        var h = (int)span.TotalHours;
        var m = span.Minutes;
        return m == 0 ? Plural(h, "hour") : $"{Plural(h, "hour")} {Plural(m, "minute")}";
    }

    public static string Plural(long n, string word) =>
        $"{n.ToString("N0", CultureInfo.CurrentCulture)} {word}{(n == 1 ? "" : "s")}";

    /// <summary>Runs the action on the UI thread.</summary>
    public static void OnUi(Action action)
    {
        var d = Application.Current?.Dispatcher;
        if (d == null || d.CheckAccess()) action();
        else d.BeginInvoke(action);
    }
}
