using System.Diagnostics;
using AegisAV.Engine.Watch;
using AegisAV.Shared.Models;

namespace AegisAV.Engine.Scanning;

/// <summary>Produces the list of files for Quick / Full / Custom scans.</summary>
public static class FileEnumerator
{
    public static IEnumerable<string> Enumerate(ScanRequest request, ScanPolicy policy, CancellationToken ct)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        IEnumerable<string> source = request.Mode switch
        {
            ScanMode.Full => FullTargets(policy, ct),
            ScanMode.Quick => QuickTargets(policy, ct),
            _ => CustomTargets(request.CustomPaths, policy, ct)
        };
        foreach (var f in source)
        {
            if (seen.Add(f)) yield return f;
        }
    }

    private static IEnumerable<string> FullTargets(ScanPolicy policy, CancellationToken ct)
    {
        foreach (var drive in DriveInfo.GetDrives())
        {
            bool ok;
            try { ok = drive.IsReady && drive.DriveType == DriveType.Fixed; } catch { ok = false; }
            if (!ok) continue;
            foreach (var f in Walk(drive.RootDirectory.FullName, policy, ct))
                yield return f;
        }
    }

    private static IEnumerable<string> CustomTargets(IEnumerable<string> paths, ScanPolicy policy, CancellationToken ct)
    {
        foreach (var p in paths)
        {
            ct.ThrowIfCancellationRequested();
            if (File.Exists(p))
            {
                // a file the user picked explicitly is scanned even if it matches an exclusion
                yield return Path.GetFullPath(p);
            }
            else if (Directory.Exists(p))
            {
                foreach (var f in Walk(Path.GetFullPath(p), policy, ct))
                    yield return f;
            }
        }
    }

    private static IEnumerable<string> QuickTargets(ScanPolicy policy, CancellationToken ct)
    {
        // 1. programs that are running right now
        foreach (var proc in Process.GetProcesses())
        {
            ct.ThrowIfCancellationRequested();
            string? path = null;
            try { path = proc.MainModule?.FileName; } catch { }
            finally { proc.Dispose(); }
            if (path != null && File.Exists(path) && !policy.IsExcluded(path))
                yield return path;
        }

        // 2. programs that start automatically
        foreach (var entry in PersistenceScanner.Audit())
        {
            ct.ThrowIfCancellationRequested();
            var candidate = PersistenceScanner.ExtractExecutablePath(Environment.ExpandEnvironmentVariables(entry.Command));
            if (candidate != null && File.Exists(candidate) && !policy.IsExcluded(candidate))
                yield return candidate;
        }

        // 3. where downloads and droppers usually land
        foreach (var dir in UserLocations.HighRiskFolders())
        {
            foreach (var f in Walk(dir, policy, ct))
                yield return f;
        }
    }

    /// <summary>
    /// Depth-first walk that never follows junctions/symlinks (avoids loops and duplicates)
    /// and silently skips folders we can't open.
    /// </summary>
    public static IEnumerable<string> Walk(string root, ScanPolicy policy, CancellationToken ct)
    {
        var pending = new Stack<string>();
        pending.Push(root);
        // hidden/system files are scanned too (malware likes to hide); cloud-only files are
        // filtered later by the scanner so OneDrive doesn't download everything
        var fileOptions = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            AttributesToSkip = 0,
            RecurseSubdirectories = false
        };
        var dirOptions = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.ReparsePoint,
            RecurseSubdirectories = false,
            ReturnSpecialDirectories = false
        };
        while (pending.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var dir = pending.Pop();
            if (policy.IsExcluded(dir)) continue;

            IEnumerable<string> files, dirs;
            try
            {
                files = Directory.EnumerateFiles(dir, "*", fileOptions).ToList();
                dirs = Directory.EnumerateDirectories(dir, "*", dirOptions).ToList();
            }
            catch
            {
                continue;
            }
            foreach (var f in files)
                if (!policy.IsExcluded(f))
                    yield return f;
            foreach (var d in dirs)
                pending.Push(d);
        }
    }
}
