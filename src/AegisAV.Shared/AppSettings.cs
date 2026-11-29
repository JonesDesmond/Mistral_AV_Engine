using System.Text.Json;

namespace AegisAV.Shared;

/// <summary>User settings, persisted as JSON in the app data directory.</summary>
public sealed class AppSettings
{
    public string Mirror { get; set; } = "https://database.clamav.net";
    public long MaxFileSizeMB { get; set; } = 256;
    public int ThrottleDelayMs { get; set; }
    public int MaxDegreeOfParallelism { get; set; } = Math.Max(1, Environment.ProcessorCount - 1);
    public bool AutoQuarantine { get; set; } = true;
    public bool EnableHeuristics { get; set; } = true;
    public bool EnableYara { get; set; } = true;
    public int HeuristicRiskThreshold { get; set; } = 8;
    public List<string> Exclusions { get; set; } = new();

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public static AppSettings Load(string path)
    {
        try
        {
            if (File.Exists(path))
                return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path)) ?? new AppSettings();
        }
        catch
        {
            // corrupted settings file: fall back to defaults
        }
        return new AppSettings();
    }

    public void Save(string path)
    {
        try
        {
            File.WriteAllText(path, JsonSerializer.Serialize(this, JsonOptions));
        }
        catch
        {
            // best effort
        }
    }
}
