using System.Text.Json;
using System.Text.Json.Serialization;

namespace AegisAV.Shared;

public enum ThemePreference
{
    System,
    Light,
    Dark
}

/// <summary>
/// User settings, persisted as JSON in the shared data directory and read by both the
/// app and the background service.
/// </summary>
public sealed class AppSettings
{
    public const int CurrentVersion = 2;
    public const string OfficialMirrorHost = "database.clamav.net";

    /// <summary>Files written by v1 have no version field, so a missing value means 1.</summary>
    public int SettingsVersion { get; set; } = 1;

    // ---- everyday options -------------------------------------------------------------
    public ThemePreference Theme { get; set; } = ThemePreference.System;
    public bool RealTimeProtection { get; set; } = true;
    /// <summary>false = ask the user what to do with each detection (safe default).</summary>
    public bool AutoQuarantine { get; set; }
    public bool AutoUpdate { get; set; } = true;
    public int UpdateIntervalHours { get; set; } = 6;
    public bool ScheduledScanEnabled { get; set; }
    public DayOfWeek ScheduledScanDay { get; set; } = DayOfWeek.Sunday;
    public int ScheduledScanHour { get; set; } = 12;
    public bool StartWithWindows { get; set; } = true;
    public bool DetectPua { get; set; }
    public bool CheckForAppUpdates { get; set; } = true;

    // ---- advanced ---------------------------------------------------------------------
    public bool EnableHeuristics { get; set; }
    public int HeuristicRiskThreshold { get; set; } = 10;
    public bool EnableYara { get; set; } = true;
    public long MaxFileSizeMB { get; set; } = 100;
    public int ThrottleDelayMs { get; set; }
    public int MaxDegreeOfParallelism { get; set; } = Math.Clamp(Environment.ProcessorCount / 2, 1, 4);
    /// <summary>Empty = official ClamAV mirror. Otherwise a private mirror URL (https recommended).</summary>
    public string Mirror { get; set; } = string.Empty;
    public int ClamdPort { get; set; } = 3310;
    /// <summary>Optional folder containing clamd.exe / freshclam.exe; empty = auto-detect.</summary>
    public string ClamAvDirectory { get; set; } = string.Empty;
    public List<string> Exclusions { get; set; } = new();
    public string AppUpdateFeed { get; set; } = "https://api.github.com/repos/JonesDesmond/Mistral_AV_Engine/releases/latest";

    // ---- UI bookkeeping ---------------------------------------------------------------
    public bool HasShownTrayHint { get; set; }

    [JsonIgnore]
    public bool UsesOfficialMirror => string.IsNullOrWhiteSpace(Mirror) ||
                                      Mirror.Contains(OfficialMirrorHost, StringComparison.OrdinalIgnoreCase);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static AppSettings Load(string path)
    {
        AppSettings? settings = null;
        try
        {
            if (File.Exists(path))
                settings = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path), JsonOptions);
        }
        catch (Exception ex)
        {
            DebugLog.Write("Settings", "settings.json unreadable, using defaults: " + ex.Message);
        }
        settings ??= new AppSettings { SettingsVersion = CurrentVersion };
        settings.Normalize();
        return settings;
    }

    /// <summary>Clamps values and migrates settings written by older versions.</summary>
    public void Normalize()
    {
        if (SettingsVersion < 2)
        {
            // v1 quarantined automatically and ran an over-eager heuristic: both deleted
            // innocent files. Reset to the safe defaults once.
            AutoQuarantine = false;
            EnableHeuristics = false;
            HeuristicRiskThreshold = 10;
            if (string.Equals(Mirror, "https://database.clamav.net", StringComparison.OrdinalIgnoreCase)) Mirror = string.Empty;
            if (MaxFileSizeMB > 1024) MaxFileSizeMB = 100;
            SettingsVersion = CurrentVersion;
        }
        MaxFileSizeMB = Math.Clamp(MaxFileSizeMB, 1, 2000);
        UpdateIntervalHours = Math.Clamp(UpdateIntervalHours, 2, 24);
        ScheduledScanHour = Math.Clamp(ScheduledScanHour, 0, 23);
        MaxDegreeOfParallelism = Math.Clamp(MaxDegreeOfParallelism, 1, 16);
        ThrottleDelayMs = Math.Clamp(ThrottleDelayMs, 0, 1000);
        HeuristicRiskThreshold = Math.Clamp(HeuristicRiskThreshold, 1, 30);
        if (ClamdPort is < 1 or > 65535) ClamdPort = 3310;
        Exclusions = (Exclusions ?? new()).Select(e => e.Trim()).Where(e => e.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        Mirror = (Mirror ?? string.Empty).Trim();
    }

    public void Save(string path)
    {
        Normalize();
        AtomicFile.WriteAllText(path, JsonSerializer.Serialize(this, JsonOptions));
    }

    public AppSettings Clone() =>
        JsonSerializer.Deserialize<AppSettings>(JsonSerializer.Serialize(this, JsonOptions), JsonOptions)!;

    /// <summary>Serializes with the same options <see cref="Load"/> reads, for sending over the pipe.</summary>
    public string ToJson() => JsonSerializer.Serialize(this, JsonOptions);

    public static AppSettings? FromJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try { return JsonSerializer.Deserialize<AppSettings>(json, JsonOptions); }
        catch (JsonException) { return null; }
    }
}
