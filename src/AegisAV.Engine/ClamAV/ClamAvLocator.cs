namespace AegisAV.Engine.ClamAV;

public sealed record ClamAvInstall(string Directory, string ClamdPath, string FreshclamPath)
{
    public string? ClamscanPath
    {
        get
        {
            var p = Path.Combine(Directory, "clamscan.exe");
            return File.Exists(p) ? p : null;
        }
    }
}

/// <summary>
/// Finds the ClamAV binaries. The installer bundles them in "&lt;app&gt;\clamav"; an existing
/// ClamAV installation in Program Files is used as a fallback.
/// </summary>
public static class ClamAvLocator
{
    public static ClamAvInstall? Find(string? overrideDirectory = null)
    {
        foreach (var dir in CandidateDirectories(overrideDirectory))
        {
            try
            {
                var clamd = Path.Combine(dir, "clamd.exe");
                var freshclam = Path.Combine(dir, "freshclam.exe");
                if (File.Exists(clamd) && File.Exists(freshclam))
                    return new ClamAvInstall(Path.GetFullPath(dir), clamd, freshclam);
            }
            catch
            {
                // invalid path in PATH or settings: ignore
            }
        }
        return null;
    }

    public static IEnumerable<string> CandidateDirectories(string? overrideDirectory)
    {
        if (!string.IsNullOrWhiteSpace(overrideDirectory))
            yield return overrideDirectory.Trim();

        yield return Path.Combine(AppContext.BaseDirectory, "clamav");
        yield return AppContext.BaseDirectory;

        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrEmpty(pf))
        {
            yield return Path.Combine(pf, "AegisAV", "clamav");
            yield return Path.Combine(pf, "ClamAV");
        }
        var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        if (!string.IsNullOrEmpty(pf86))
            yield return Path.Combine(pf86, "ClamAV");

        var path = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var entry in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            yield return entry;
    }
}
