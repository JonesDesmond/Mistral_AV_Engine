using System.Runtime.InteropServices;
using System.Text;

namespace AegisAV.Engine.Yara;

public interface IYaraEngine : IDisposable
{
    bool IsAvailable { get; }
    int RuleCount { get; }
    void LoadRuleFile(string path);
    void LoadRuleText(string text);
    void LoadRulesFromDirectory(string directory);
    Task<IReadOnlyList<string>> ScanFileAsync(string path, CancellationToken ct = default);
}

/// <summary>
/// YARA integration via P/Invoke into the native libyara library (libyara.dll /
/// libyara.so, x64). Place libyara next to the executable or on PATH; if the
/// library cannot be loaded the engine disables itself (IsAvailable = false)
/// and scanning simply skips YARA.
/// </summary>
public sealed class NativeYaraEngine : IYaraEngine, IDisposable
{
    private const int CallbackMsgRuleMatching = 1;
    private const int MaxScanBytes = 256 * 1024 * 1024;

    // YARA 4.x: int callback(YR_SCAN_CONTEXT* context, int message, void* message_data, void* user_data)
    private delegate int YaraScanCallback(IntPtr context, int message, IntPtr messageData, IntPtr userData);

    [DllImport("libyara", CallingConvention = CallingConvention.Cdecl)]
    private static extern int yr_initialize();

    [DllImport("libyara", CallingConvention = CallingConvention.Cdecl)]
    private static extern void yr_finalize();

    [DllImport("libyara", CallingConvention = CallingConvention.Cdecl)]
    private static extern int yr_compiler_create(out IntPtr compiler);

    [DllImport("libyara", CallingConvention = CallingConvention.Cdecl)]
    private static extern void yr_compiler_destroy(IntPtr compiler);

    [DllImport("libyara", CallingConvention = CallingConvention.Cdecl)]
    private static extern int yr_compiler_add_string(IntPtr compiler,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string rules, IntPtr namespacePtr);

    [DllImport("libyara", CallingConvention = CallingConvention.Cdecl)]
    private static extern int yr_compiler_get_rules(IntPtr compiler, out IntPtr rules);

    [DllImport("libyara", CallingConvention = CallingConvention.Cdecl)]
    private static extern int yr_rules_scan_mem(IntPtr rules, byte[] buffer, UIntPtr size,
        int flags, YaraScanCallback callback, IntPtr userData, int timeout);

    [DllImport("libyara", CallingConvention = CallingConvention.Cdecl)]
    private static extern void yr_rules_destroy(IntPtr rules);

    private IntPtr _compiler;
    private IntPtr _rules;
    private bool _initialized;
    private YaraScanCallback? _callback;

    public bool IsAvailable { get; private set; }
    public int RuleCount { get; private set; }

    public NativeYaraEngine()
    {
        try
        {
            if (yr_initialize() != 0) return;
            _initialized = true;
            if (yr_compiler_create(out _compiler) != 0 || _compiler == IntPtr.Zero) return;
            _callback = OnMatch;
            IsAvailable = true;
        }
        catch (DllNotFoundException)
        {
            IsAvailable = false;
        }
        catch (EntryPointNotFoundException)
        {
            IsAvailable = false;
        }
    }

    public void LoadRuleFile(string path)
    {
        if (!IsAvailable || !File.Exists(path)) return;
        try
        {
            LoadRuleText(File.ReadAllText(path));
        }
        catch
        {
            // unreadable rule file: ignored
        }
    }

    public void LoadRuleText(string text)
    {
        if (!IsAvailable || string.IsNullOrWhiteSpace(text)) return;
        if (yr_compiler_add_string(_compiler, text, IntPtr.Zero) != 0)
            return; // rule failed to compile: skip it
        RuleCount++;
        Recompile();
    }

    public void LoadRulesFromDirectory(string directory)
    {
        if (!Directory.Exists(directory)) return;
        foreach (var file in Directory.EnumerateFiles(directory, "*.yar", SearchOption.AllDirectories))
            LoadRuleFile(file);
    }

    private void Recompile()
    {
        if (_rules != IntPtr.Zero)
        {
            yr_rules_destroy(_rules);
            _rules = IntPtr.Zero;
        }
        if (yr_compiler_get_rules(_compiler, out _rules) != 0)
            _rules = IntPtr.Zero;
    }

    public Task<IReadOnlyList<string>> ScanFileAsync(string path, CancellationToken ct = default)
    {
        if (!IsAvailable || _rules == IntPtr.Zero)
            return Task.FromResult<IReadOnlyList<string>>(Array.Empty<string>());

        ct.ThrowIfCancellationRequested();
        try
        {
            byte[] buffer;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 1 << 20, FileOptions.SequentialScan))
            {
                if (fs.Length > MaxScanBytes)
                    return Task.FromResult<IReadOnlyList<string>>(Array.Empty<string>());
                buffer = new byte[fs.Length];
                int off = 0, r;
                while (off < buffer.Length && (r = fs.Read(buffer, off, buffer.Length - off)) > 0)
                    off += r;
                if (off < buffer.Length) Array.Resize(ref buffer, off);
            }

            // matches are collected per call (via userData) so parallel scans never mix results
            var matches = new List<string>();
            var handle = GCHandle.Alloc(matches);
            int rc;
            try
            {
                rc = yr_rules_scan_mem(_rules, buffer, (UIntPtr)buffer.Length, 0, _callback!, GCHandle.ToIntPtr(handle), 30);
            }
            finally
            {
                handle.Free();
            }
            if (rc != 0)
                return Task.FromResult<IReadOnlyList<string>>(Array.Empty<string>());

            IReadOnlyList<string> result = matches.Distinct(StringComparer.Ordinal).ToList();
            return Task.FromResult(result);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return Task.FromResult<IReadOnlyList<string>>(Array.Empty<string>());
        }
    }

    private static int OnMatch(IntPtr context, int message, IntPtr messageData, IntPtr userData)
    {
        if (message == CallbackMsgRuleMatching && messageData != IntPtr.Zero)
        {
            // YR_RULE on x64: int32 g_flags, int32 t_flags, then const char* identifier at offset 8
            var identifierPtr = Marshal.ReadIntPtr(messageData, 8);
            if (identifierPtr != IntPtr.Zero)
            {
                var identifier = Marshal.PtrToStringAnsi(identifierPtr);
                if (!string.IsNullOrEmpty(identifier) && userData != IntPtr.Zero &&
                    GCHandle.FromIntPtr(userData).Target is List<string> matches)
                {
                    matches.Add(identifier);
                }
            }
        }
        return 0; // CALLBACK_CONTINUE
    }

    public void Dispose()
    {
        if (_rules != IntPtr.Zero)
        {
            yr_rules_destroy(_rules);
            _rules = IntPtr.Zero;
        }
        if (_compiler != IntPtr.Zero)
        {
            yr_compiler_destroy(_compiler);
            _compiler = IntPtr.Zero;
        }
        if (_initialized)
            yr_finalize();
    }
}
