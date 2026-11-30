namespace AegisAV.Engine.Trust;

/// <summary>
/// Files that must never be quarantined without the user explicitly confirming:
/// anything under Windows or Program Files, and any validly signed executable.
/// Removing such a file by mistake can break Windows or an installed program.
/// </summary>
public static class ProtectedFilePolicy
{
    private static readonly string[] ProtectedRoots = BuildRoots();

    private static string[] BuildRoots()
    {
        var roots = new List<string>();
        void Add(string? p)
        {
            if (string.IsNullOrWhiteSpace(p)) return;
            roots.Add(p.TrimEnd('\\', '/') + Path.DirectorySeparatorChar);
        }
        Add(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        Add(Environment.GetEnvironmentVariable("ProgramW6432"));
        return roots.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    public static bool IsInProtectedLocation(string path)
    {
        string full;
        try { full = Path.GetFullPath(path); } catch { return false; }
        foreach (var root in ProtectedRoots)
            if (full.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    public static bool IsProtected(string path) =>
        IsInProtectedLocation(path) || (LooksExecutable(path) && AuthenticodeVerifier.IsSignedAndTrusted(path));

    private static bool LooksExecutable(string path)
    {
        var ext = Path.GetExtension(path).ToLowerInvariant();
        return ext is ".exe" or ".dll" or ".sys" or ".msi" or ".cab" or ".cat" or ".ocx" or ".scr" or ".cpl" or ".ps1" or ".msix" or ".appx";
    }
}
