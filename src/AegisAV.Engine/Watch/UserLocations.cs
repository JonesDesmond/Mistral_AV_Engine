using System.Security.Principal;

namespace AegisAV.Engine.Watch;

/// <summary>
/// The folders where new malware usually lands (Downloads, Desktop, Temp, Startup).
/// When running as the SYSTEM service, every user profile on the machine is covered,
/// not SYSTEM's own (empty) profile.
/// </summary>
public static class UserLocations
{
    public static bool IsRunningAsSystem
    {
        get
        {
            try { return OperatingSystem.IsWindows() && WindowsIdentity.GetCurrent().IsSystem; }
            catch { return false; }
        }
    }

    public static IReadOnlyList<string> UserProfiles()
    {
        if (!IsRunningAsSystem)
            return new[] { Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) };

        var list = new List<string>();
        try
        {
            var usersRoot = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\", "Users");
            foreach (var dir in Directory.EnumerateDirectories(usersRoot))
            {
                var name = Path.GetFileName(dir);
                if (name.Equals("Public", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("Default", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("Default User", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("All Users", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("defaultuser", StringComparison.OrdinalIgnoreCase))
                    continue;
                if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0) continue;
                list.Add(dir);
            }
        }
        catch
        {
            // fall through with what we have
        }
        return list;
    }

    /// <summary>Folders watched by real-time protection and covered by the Quick scan.</summary>
    public static IReadOnlyList<string> HighRiskFolders()
    {
        var candidates = new List<string>();
        bool system = IsRunningAsSystem;
        foreach (var profile in UserProfiles())
        {
            candidates.Add(Path.Combine(profile, "Downloads"));
            candidates.Add(Path.Combine(profile, "Desktop"));
            candidates.Add(Path.Combine(profile, "AppData", "Local", "Temp"));
            candidates.Add(Path.Combine(profile, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"));
        }
        if (!system)
        {
            // the user may have moved their Desktop (e.g. into OneDrive)
            candidates.Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
            candidates.Add(Path.GetTempPath());
        }
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        candidates.Add(Path.Combine(programData, "Microsoft", "Windows", "Start Menu", "Programs", "StartUp"));
        candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory)));

        return candidates
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.TrimEnd('\\', '/'))
            .Where(Directory.Exists)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }
}
