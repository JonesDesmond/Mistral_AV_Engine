using System.Diagnostics;
using System.ServiceProcess;
using AegisAV.Shared.Models;
using Microsoft.Win32;

namespace AegisAV.Engine.Watch;

/// <summary>
/// Audits common Windows persistence locations: Run/RunOnce registry keys,
/// Startup folders, auto-start services and scheduled tasks.
/// </summary>
public static class PersistenceScanner
{
    public static IReadOnlyList<PersistenceEntry> Audit()
    {
        var list = new List<PersistenceEntry>();

        var runKeys = new (RegistryHive Hive, string Path)[]
        {
            (RegistryHive.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            (RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
            (RegistryHive.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce")
        };

        foreach (var (hive, path) in runKeys)
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                using var key = baseKey.OpenSubKey(path);
                if (key == null) continue;
                foreach (var name in key.GetValueNames())
                {
                    var value = key.GetValue(name)?.ToString() ?? string.Empty;
                    list.Add(new PersistenceEntry
                    {
                        Location = $"{hive}\\{path}",
                        Name = name,
                        Command = value,
                        Note = NoteFor(value)
                    });
                }
            }
            catch
            {
                // hive not accessible (permissions): skip
            }
        }

        foreach (var dir in StartupFolders())
        {
            try
            {
                foreach (var file in Directory.EnumerateFiles(dir))
                {
                    list.Add(new PersistenceEntry
                    {
                        Location = dir,
                        Name = Path.GetFileName(file),
                        Command = file,
                        Note = "Startup folder entry"
                    });
                }
            }
            catch { }
        }

        try
        {
            foreach (var svc in ServiceController.GetServices())
            {
                try
                {
                    if (svc.StartType == ServiceStartMode.Automatic)
                    {
                        list.Add(new PersistenceEntry
                        {
                            Location = "Services",
                            Name = svc.ServiceName,
                            Command = svc.DisplayName,
                            Note = "Auto-start service"
                        });
                    }
                }
                catch { }
            }
        }
        catch { }

        try
        {
            var psi = new ProcessStartInfo("schtasks.exe", "/query /fo CSV /nh")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc != null)
            {
                var output = proc.StandardOutput.ReadToEnd();
                proc.WaitForExit(15000);
                foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries).Skip(1))
                {
                    var cols = line.Split("\",\"");
                    if (cols.Length >= 2)
                    {
                        list.Add(new PersistenceEntry
                        {
                            Location = "ScheduledTasks",
                            Name = cols[0].Trim('"'),
                            Command = cols[1].Trim('"'),
                            Note = "Scheduled task"
                        });
                    }
                }
            }
        }
        catch { }

        return list;
    }

    private static IEnumerable<string> StartupFolders()
    {
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        yield return Path.Combine(appData, @"Microsoft\Windows\Start Menu\Programs\Startup");
        yield return Path.Combine(programData, @"Microsoft\Windows\Start Menu\Programs\Startup");
    }

    private static string NoteFor(string command)
    {
        var c = command.ToLowerInvariant();
        if (c.Contains(@"\temp\") || c.Contains(@"\appdata\") || c.Contains(@"\programdata\") || c.Contains("%temp%") || c.Contains("%appdata%"))
            return "Run entry points into a user-writable directory (common malware pattern)";
        return string.Empty;
    }

    public static string? ExtractExecutablePath(string command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        command = command.Trim();
        if (command.StartsWith("\""))
        {
            int end = command.IndexOf('"', 1);
            return end > 1 ? command[1..end] : null;
        }
        int space = command.IndexOf(' ');
        var token = space > 0 ? command[..space] : command;
        return token.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? token : null;
    }
}
