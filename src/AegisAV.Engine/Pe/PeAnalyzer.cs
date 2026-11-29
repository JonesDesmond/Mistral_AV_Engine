using System.Text;

namespace AegisAV.Engine.Pe;

public sealed class PeReport
{
    public bool IsPe { get; set; }
    public bool Is64Bit { get; set; }
    public ushort Machine { get; set; }
    public ushort NumberOfSections { get; set; }
    public uint TimeDateStamp { get; set; }
    public double MaxSectionEntropy { get; set; }
    public string? HighestEntropySection { get; set; }
    public List<string> SuspiciousImports { get; } = new();
    public List<string> Flags { get; } = new();
    public int RiskScore { get; set; }
}

/// <summary>
/// Static PE analyzer: parses IMAGE_DOS_HEADER / IMAGE_NT_HEADERS / sections /
/// import table directly from raw bytes and flags packing, suspicious imports
/// and extension masquerading without needing a signature.
/// </summary>
public static class PeAnalyzer
{
    private const double HighEntropyThreshold = 7.2;

    private static readonly HashSet<string> InjectionApis = new(StringComparer.OrdinalIgnoreCase)
    {
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
        "SetWindowsHookExA", "SetWindowsHookExW", "VirtualProtectEx",
        "QueueUserAPC", "NtUnmapViewOfSection", "OpenProcess"
    };

    private static readonly HashSet<string> SuspiciousApis = new(StringComparer.OrdinalIgnoreCase)
    {
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
        "SetWindowsHookExA", "SetWindowsHookExW", "VirtualProtectEx",
        "QueueUserAPC", "NtUnmapViewOfSection", "OpenProcess",
        "LoadLibraryA", "LoadLibraryW", "GetProcAddress", "WinExec",
        "CreateProcessA", "CreateProcessW", "URLDownloadToFileA", "URLDownloadToFileW",
        "ShellExecuteA", "ShellExecuteW", "InternetOpenA", "InternetOpenW",
        "HttpSendRequestA", "HttpSendRequestW", "CryptAcquireContextA", "CryptAcquireContextW",
        "AdjustTokenPrivileges", "RegSetValueExA", "RegSetValueExW"
    };

    private static readonly string[] DocumentExtensions =
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".txt", ".csv", ".zip", ".rar"
    };

    private static readonly string[] ExecutableExtensions = { ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".msi", ".dll", ".cpl" };

    public static PeReport AnalyzeFile(string path, long maxBytesToRead = 128L * 1024 * 1024)
    {
        var report = new PeReport();
        byte[] data;
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete, 1 << 20, FileOptions.SequentialScan))
        {
            if (fs.Length > maxBytesToRead) return report;
            data = new byte[fs.Length];
            int off = 0;
            while (off < data.Length)
            {
                int r = fs.Read(data, off, data.Length - off);
                if (r <= 0) break;
                off += r;
            }
            if (off < data.Length) Array.Resize(ref data, off);
        }
        return Analyze(data, Path.GetFileName(path));
    }

    public static PeReport Analyze(ReadOnlySpan<byte> data, string fileName = "")
    {
        var report = new PeReport();
        if (data.Length < 0x40 || data[0] != (byte)'M' || data[1] != (byte)'Z') return report;

        int eLfanew = BitConverter.ToInt32(data.Slice(0x3C, 4));
        if (eLfanew <= 0 || eLfanew + 24 > data.Length) return report;
        if (data[eLfanew] != 'P' || data[eLfanew + 1] != 'E' || data[eLfanew + 2] != 0 || data[eLfanew + 3] != 0) return report;

        report.IsPe = true;
        int coff = eLfanew + 4;
        report.Machine = BitConverter.ToUInt16(data.Slice(coff, 2));
        report.NumberOfSections = BitConverter.ToUInt16(data.Slice(coff + 2, 2));
        report.TimeDateStamp = BitConverter.ToUInt32(data.Slice(coff + 4, 4));
        ushort sizeOfOptional = BitConverter.ToUInt16(data.Slice(coff + 16, 2));
        int opt = coff + 20;
        if (opt + 2 > data.Length) return report;

        ushort magic = BitConverter.ToUInt16(data.Slice(opt, 2));
        if (magic != 0x10B && magic != 0x20B) return report;
        report.Is64Bit = magic == 0x20B;

        int ddBase = opt + (report.Is64Bit ? 112 : 96);

        var sections = new List<(string Name, uint VirtualSize, uint VirtualAddress, uint RawSize, uint RawPtr)>();
        int sec = opt + sizeOfOptional;
        for (int i = 0; i < report.NumberOfSections && sec + 40 <= data.Length; i++, sec += 40)
        {
            string name = Encoding.ASCII.GetString(data.Slice(sec, 8)).TrimEnd('\0');
            uint vsize = BitConverter.ToUInt32(data.Slice(sec + 8, 4));
            uint vaddr = BitConverter.ToUInt32(data.Slice(sec + 12, 4));
            uint rawsize = BitConverter.ToUInt32(data.Slice(sec + 16, 4));
            uint rawptr = BitConverter.ToUInt32(data.Slice(sec + 20, 4));
            sections.Add((name, vsize, vaddr, rawsize, rawptr));

            long virtualLen = vsize == 0 ? rawsize : vsize;
            int len = (int)Math.Min(rawsize, Math.Min(virtualLen, 4L * 1024 * 1024));
            if (len > 0 && rawptr + len <= data.Length)
            {
                double entropy = Entropy(data.Slice((int)rawptr, len));
                if (entropy > report.MaxSectionEntropy)
                {
                    report.MaxSectionEntropy = entropy;
                    report.HighestEntropySection = name;
                }
            }
        }

        if (report.MaxSectionEntropy > HighEntropyThreshold)
        {
            report.Flags.Add($"High section entropy {report.MaxSectionEntropy:F2} in '{report.HighestEntropySection}' (possible packed/encrypted payload)");
            report.RiskScore += 5;
        }

        if (report.NumberOfSections == 0 || report.NumberOfSections > 96)
        {
            report.Flags.Add($"Unusual section count ({report.NumberOfSections})");
            report.RiskScore += 2;
        }

        foreach (var s in sections)
        {
            if (s.Name.Equals("UPX0", StringComparison.OrdinalIgnoreCase) ||
                s.Name.Equals("UPX1", StringComparison.OrdinalIgnoreCase) ||
                s.Name.StartsWith(".pack", StringComparison.OrdinalIgnoreCase))
            {
                report.Flags.Add($"Packer section '{s.Name}' present");
                report.RiskScore += 3;
            }
        }

        if (report.TimeDateStamp > 0)
        {
            var ts = DateTimeOffset.FromUnixTimeSeconds(report.TimeDateStamp);
            if (ts > DateTimeOffset.UtcNow.AddDays(1))
            {
                report.Flags.Add($"Future PE timestamp ({ts:yyyy-MM-dd HH:mm:ss} UTC)");
                report.RiskScore += 2;
            }
        }

        if (ddBase + 16 <= data.Length)
        {
            uint importRva = BitConverter.ToUInt32(data.Slice(ddBase + 8, 4));
            if (importRva != 0)
            {
                int descOff = RvaToOffset(sections, importRva, data.Length);
                if (descOff >= 0)
                {
                    int thunkSize = report.Is64Bit ? 8 : 4;
                    for (int d = 0; descOff + d * 20 + 20 <= data.Length; d++)
                    {
                        int desc = descOff + d * 20;
                        uint nameRva = BitConverter.ToUInt32(data.Slice(desc + 12, 4));
                        uint firstThunk = BitConverter.ToUInt32(data.Slice(desc + 16, 4));
                        if (nameRva == 0 && firstThunk == 0) break;

                        string dll = ReadCString(data, RvaToOffset(sections, nameRva, data.Length));
                        int thunkOff = RvaToOffset(sections, firstThunk, data.Length);
                        if (thunkOff < 0) continue;

                        for (int t = 0; thunkOff + t * thunkSize + thunkSize <= data.Length; t++)
                        {
                            ulong entry = report.Is64Bit
                                ? BitConverter.ToUInt64(data.Slice(thunkOff + t * thunkSize, 8))
                                : BitConverter.ToUInt32(data.Slice(thunkOff + t * thunkSize, 4));
                            if (entry == 0) break;

                            bool byName = report.Is64Bit
                                ? (entry & (1UL << 63)) == 0
                                : (entry & 0x80000000UL) == 0;
                            if (!byName) continue;

                            int hintOff = RvaToOffset(sections, (uint)(entry & 0x7FFFFFFFUL), data.Length);
                            if (hintOff >= 0 && hintOff + 2 < data.Length)
                            {
                                string api = ReadCString(data, hintOff + 2);
                                if (SuspiciousApis.Contains(api))
                                {
                                    var qualified = $"{dll}!{api}";
                                    if (!report.SuspiciousImports.Contains(qualified))
                                    {
                                        report.SuspiciousImports.Add(qualified);
                                        report.RiskScore += InjectionApis.Contains(api) ? 3 : 2;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if (report.SuspiciousImports.Count > 0)
            report.Flags.Add("Suspicious API imports: " + string.Join(", ", report.SuspiciousImports));

        var mismatch = CheckExtensionMismatch(fileName);
        if (mismatch != null)
        {
            report.Flags.Add(mismatch);
            report.RiskScore += 3;
        }

        return report;
    }

    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return 0;
        Span<int> counts = stackalloc int[256];
        foreach (var b in data) counts[b]++;
        double entropy = 0;
        foreach (var c in counts)
        {
            if (c > 0)
            {
                double p = (double)c / data.Length;
                entropy -= p * Math.Log2(p);
            }
        }
        return entropy;
    }

    public static string? CheckExtensionMismatch(string fileName)
    {
        if (string.IsNullOrEmpty(fileName)) return null;
        var lower = fileName.ToLowerInvariant();
        var exeExt = ExecutableExtensions.FirstOrDefault(lower.EndsWith);
        if (exeExt == null) return null;
        var stem = lower[..^exeExt.Length];
        var docExt = DocumentExtensions.FirstOrDefault(stem.EndsWith);
        if (docExt != null)
            return $"Double extension: '{fileName}' disguises an executable as a {docExt.TrimStart('.').ToUpperInvariant()} document";
        return null;
    }

    private static int RvaToOffset(List<(string Name, uint VirtualSize, uint VirtualAddress, uint RawSize, uint RawPtr)> sections, uint rva, int dataLength)
    {
        foreach (var s in sections)
        {
            uint span = Math.Max(s.VirtualSize, s.RawSize);
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + span)
            {
                long off = (long)s.RawPtr + (rva - s.VirtualAddress);
                return off >= 0 && off < dataLength ? (int)off : -1;
            }
        }
        return rva < dataLength ? (int)rva : -1;
    }

    private static string ReadCString(ReadOnlySpan<byte> data, int offset)
    {
        if (offset < 0 || offset >= data.Length) return string.Empty;
        int end = offset;
        int limit = Math.Min(data.Length, offset + 256);
        while (end < limit && data[end] != 0) end++;
        return Encoding.ASCII.GetString(data.Slice(offset, end - offset));
    }
}
