using System.Net.Http.Headers;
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
        try
        {
            foreach (var name in DefaultDatabases)
            {
                var candidates = name == "daily.cvd" ? new[] { "daily.cvd", "daily.cld" } : new[] { name };
                string? downloaded = null;
                foreach (var candidate in candidates)
                {
                    if (downloaded != null) break;
                    for (int attempt = 1; attempt <= 2 && downloaded == null; attempt++)
                    {
                        try
                        {
                            downloaded = await DownloadAsync($"{mirror}/{candidate}", progress, ct).ConfigureAwait(false);
                        }
                        catch (HttpRequestException h) when (h.StatusCode == System.Net.HttpStatusCode.NotFound)
                        {
                            errors.Add($"{candidate}: HTTP 404 (not on this mirror), trying next candidate");
                            break;
                        }
                        catch (Exception ex) when (ex is not OperationCanceledException)
                        {
                            errors.Add($"{candidate} (attempt {attempt}): {ex.GetType().Name}: {ex.Message}");
                            if (attempt == 1)
                                await Task.Delay(1500, ct).ConfigureAwait(false);
                        }
                    }
                }
                if (downloaded != null)
                    result.DownloadedFiles.Add(downloaded);
                else
                    errors.Add($"{name}: unavailable on {mirror}");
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

            result.Success = result.DownloadedFiles.Any(f => f.Contains("main", StringComparison.OrdinalIgnoreCase));
            result.Message = $"Updated {result.DownloadedFiles.Count} database file(s); " +
                             $"{result.ExtractedFiles.Count} signature file(s) installed." +
                             (errors.Count > 0 ? " Warnings: " + string.Join(" | ", errors) : string.Empty);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result.Success = false;
            result.Message = $"{ex.GetType().Name}: {ex.Message}";
        }

        return result;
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
            throw new HttpRequestException(
                $"HTTP {(int)response.StatusCode} {response.ReasonPhrase} for {url}", null, response.StatusCode);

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
