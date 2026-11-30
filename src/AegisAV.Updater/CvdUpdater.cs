using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text.RegularExpressions;
using AegisAV.Shared;
using AegisAV.Shared.Models;

namespace AegisAV.Updater;

/// <summary>
/// Downloads official ClamAV definition containers (main.cvd, daily.cvd /
/// daily.cld, bytecode.cvd) from database.clamav.net or a custom mirror,
/// validates the CVD header and unpacks the signatures into the database dir.
/// Loose signature files (.hdb/.hsb/.ndb/.ldb) can also be fetched directly.
/// </summary>
public sealed class CvdUpdater
{
    private sealed class HttpStatusException : HttpRequestException
    {
        public TimeSpan? RetryAfter { get; }

        public HttpStatusException(string message, System.Net.HttpStatusCode statusCode, TimeSpan? retryAfter)
            : base(message, null, statusCode)
        {
            RetryAfter = retryAfter;
        }
    }

    public const string DefaultMirror = "https://database.clamav.net";
    public const string UserAgent = "CVDUPDATE/1.0";

    private static readonly string[] DefaultDatabases = { "main.cvd", "daily.cvd", "bytecode.cvd" };

    private readonly HttpClient _http;
    private readonly string _databaseDir;

    public string DatabaseDirectory => _databaseDir;

    public CvdUpdater(string databaseDir, HttpClient? http = null)
    {
        _databaseDir = databaseDir;
        Directory.CreateDirectory(databaseDir);
        _http = http ?? new HttpClient { Timeout = TimeSpan.FromMinutes(15) };
    }

    public async Task<UpdateResult> UpdateAsync(string? mirrorUrl = null,
        IProgress<UpdateProgress>? progress = null, CancellationToken ct = default)
    {
        var mirror = string.IsNullOrWhiteSpace(mirrorUrl) ? DefaultMirror : mirrorUrl.Trim().TrimEnd('/');
        var result = new UpdateResult { CompletedUtc = DateTime.UtcNow };

        var errors = new List<string>();
        var skipped = new List<string>();
        try
        {
            var remoteVersions = await GetRemoteVersionsAsync(ct).ConfigureAwait(false);

            foreach (var name in DefaultDatabases)
            {
                var candidates = name == "daily.cvd" ? new[] { "daily.cvd", "daily.cld" } : new[] { name };

                if (IsUpToDate(name, candidates, remoteVersions))
                {
                    skipped.Add($"{name} already up to date (v{GetLocalVersion(candidates)})");
                    continue;
                }

                string? downloaded = null;
                foreach (var candidate in candidates)
                {
                    if (downloaded != null) break;
                    const int maxAttempts = 5;
                    for (int attempt = 1; attempt <= maxAttempts && downloaded == null; attempt++)
                    {
                        try
                        {
                            downloaded = await DownloadAsync($"{mirror}/{candidate}", progress, ct).ConfigureAwait(false);
                        }
                        catch (HttpStatusException h) when (h.StatusCode == System.Net.HttpStatusCode.NotFound)
                        {
                            errors.Add($"{candidate}: HTTP 404 (not on this mirror), trying next candidate");
                            break;
                        }
                        catch (HttpStatusException h) when (h.StatusCode == System.Net.HttpStatusCode.TooManyRequests || (int?)h.StatusCode >= 500)
                        {
                            var rawDelay = h.RetryAfter ?? TimeSpan.FromSeconds(5 * attempt);
                            var delay = TimeSpan.FromSeconds(Math.Min(rawDelay.TotalSeconds, 120)); // never wait longer than 2 min per attempt
                            var note = rawDelay.TotalSeconds > 120 ? $" (mirror asked for {(int)rawDelay.TotalSeconds}s, capped)" : "";
                            errors.Add($"{candidate} (attempt {attempt}): HTTP {(int?)h.StatusCode}, retrying in {(int)delay.TotalSeconds}s{note}");
                            progress?.Report(new UpdateProgress
                            {
                                FileName = candidate,
                                Phase = $"Rate limited (HTTP {(int?)h.StatusCode}) - waiting {(int)delay.TotalSeconds}s{note}",
                                Percent = 0
                            });
                            await Task.Delay(delay, ct).ConfigureAwait(false);
                        }
                        catch (Exception ex) when (ex is not OperationCanceledException)
                        {
                            errors.Add($"{candidate} (attempt {attempt}): {ex.GetType().Name}: {ex.Message}");
                            if (attempt < maxAttempts)
                                await Task.Delay(TimeSpan.FromSeconds(2 * attempt), ct).ConfigureAwait(false);
                        }
                    }
                }
                if (downloaded != null)
                {
                    result.DownloadedFiles.Add(downloaded);
                    await Task.Delay(2000, ct).ConfigureAwait(false); // be polite to the mirror between files
                }
                else
                {
                    errors.Add($"{name}: unavailable on {mirror}");
                }
            }

            foreach (var file in result.DownloadedFiles.ToList())
            {
                var ext = Path.GetExtension(file).ToLowerInvariant();
                if (ext is ".cvd" or ".cld")
                {
                    progress?.Report(new UpdateProgress
                    {
                        FileName = Path.GetFileName(file),
                        Phase = "Extracting signatures",
                        Percent = 0
                    });
                    try
                    {
                        var extracted = await CvdArchive.ExtractAsync(file, _databaseDir, null, ct).ConfigureAwait(false);
                        result.ExtractedFiles.AddRange(extracted.ExtractedFiles);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        errors.Add($"extract {Path.GetFileName(file)}: {ex.GetType().Name}: {ex.Message}");
                    }
                }
                else
                {
                    result.ExtractedFiles.Add(file);
                }
            }

            result.Success = result.DownloadedFiles.Any(f => f.Contains("main", StringComparison.OrdinalIgnoreCase))
                             || skipped.Any(s => s.Contains("main", StringComparison.OrdinalIgnoreCase));
            result.Message = $"Updated {result.DownloadedFiles.Count} database file(s); " +
                             $"{result.ExtractedFiles.Count} signature file(s) installed." +
                             (skipped.Count > 0 ? " Skipped (up to date): " + string.Join(" | ", skipped) : string.Empty) +
                             (errors.Count > 0 ? " Warnings: " + string.Join(" | ", errors) : string.Empty);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result.Success = false;
            result.Message = $"{ex.GetType().Name}: {ex.Message}";
        }

        return result;
    }

    /// <summary>Reads the mirror's published versions from the DNS TXT record current.cvd.clamav.net.</summary>
    private async Task<Dictionary<string, uint>> GetRemoteVersionsAsync(CancellationToken ct)
    {
        var versions = new Dictionary<string, uint>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var psi = new ProcessStartInfo("nslookup", "-type=TXT current.cvd.clamav.net")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc == null) return versions;
            var output = await proc.StandardOutput.ReadToEndAsync(ct).ConfigureAwait(false);
            proc.WaitForExit(10000);
            DebugLog.Write("Update", "nslookup TXT current.cvd.clamav.net: " +
                (output.Length > 600 ? output[..600] : output).ReplaceLineEndings(" | "));
            foreach (Match m in Regex.Matches(output, @"([A-Za-z]+)\s*[:=]\s*(\d+)"))
            {
                if (uint.TryParse(m.Groups[2].Value, out var v))
                    versions[m.Groups[1].Value] = v;
            }
        }
        catch
        {
            // DNS TXT unavailable: just download everything
        }
        return versions;
    }

    private uint GetLocalVersion(IEnumerable<string> candidates)
    {
        foreach (var candidate in candidates)
        {
            var path = Path.Combine(_databaseDir, candidate);
            if (File.Exists(path))
            {
                try { return CvdArchive.ReadHeader(path).Version; }
                catch { }
            }
        }
        return 0;
    }

    private bool IsUpToDate(string name, string[] candidates, Dictionary<string, uint> remoteVersions)
    {
        var key = name.Split('.')[0];
        var local = GetLocalVersion(candidates);
        var upToDate = remoteVersions.TryGetValue(key, out var remote) && local > 0 && local >= remote;
        DebugLog.Write("Update", $"version check {name}: local={local} remote={(remoteVersions.TryGetValue(key, out var r) ? r : 0)} -> {(upToDate ? "SKIP" : "download")}");
        return upToDate;
    }

    /// <summary>Downloads a single loose signature file (e.g. https://mirror/custom.hdb).</summary>
    public Task<string> DownloadSignatureFileAsync(string url, IProgress<UpdateProgress>? progress = null, CancellationToken ct = default)
        => DownloadAsync(url, progress, ct);

    private async Task<string> DownloadAsync(string url, IProgress<UpdateProgress>? progress, CancellationToken ct, string? fileName = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/octet-stream"));

        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            TimeSpan? retryAfter = null;
            if (response.StatusCode == System.Net.HttpStatusCode.TooManyRequests && response.Headers.RetryAfter != null)
            {
                if (response.Headers.RetryAfter.Delta is { } delta)
                    retryAfter = delta;
                else if (response.Headers.RetryAfter.Date is { } date)
                    retryAfter = date - DateTimeOffset.UtcNow;
            }
            throw new HttpStatusException(
                $"HTTP {(int)response.StatusCode} {response.ReasonPhrase} for {url}", response.StatusCode, retryAfter);
        }

        var name = fileName ?? url.Substring(url.LastIndexOf('/') + 1);
        if (name.Contains('?')) name = name[..name.IndexOf('?')];
        var finalPath = Path.Combine(_databaseDir, name);
        var tmpPath = finalPath + ".download";

        var total = response.Content.Headers.ContentLength;
        long received = 0;
        using (var input = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false))
        using (var output = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20, FileOptions.Asynchronous))
        {
            var buffer = new byte[1 << 20];
            int r;
            while ((r = await input.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
            {
                await output.WriteAsync(buffer.AsMemory(0, r), ct).ConfigureAwait(false);
                received += r;
                progress?.Report(new UpdateProgress
                {
                    FileName = name,
                    BytesReceived = received,
                    TotalBytes = total,
                    Percent = total is > 0 ? received * 100.0 / total.Value : 0,
                    Phase = "Downloading"
                });
            }
        }
        if (total is > 0 && received < total.Value)
            throw new IOException($"Truncated download of {name}: got {received} of {total.Value} bytes.");

        var ext = Path.GetExtension(name).ToLowerInvariant();
        if (ext is ".cvd" or ".cld" && !CvdArchive.LooksLikeCvd(tmpPath))
            throw new InvalidDataException($"Downloaded file '{name}' is not a valid CVD/CLD archive (bad header magic).");

        if (File.Exists(finalPath)) File.Delete(finalPath);
        File.Move(tmpPath, finalPath);
        return finalPath;
    }
}
