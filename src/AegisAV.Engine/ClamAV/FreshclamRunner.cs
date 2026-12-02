using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using AegisAV.Engine.Trust;
using AegisAV.Shared;
using AegisAV.Shared.Models;
using AegisAV.Shared.State;

namespace AegisAV.Engine.ClamAV;

/// <summary>
/// Updates virus definitions with ClamAV's own freshclam.exe. freshclam verifies the
/// digital signature of every database, downloads only incremental diffs and respects
/// the ClamAV CDN rate limits, which a homemade downloader did not.
/// </summary>
public sealed class FreshclamRunner
{
    private static readonly SemaphoreSlim InProcessGate = new(1, 1);
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(30);

    public async Task<UpdateResult> RunAsync(AppSettings settings, IProgress<UpdateProgress>? progress, CancellationToken ct)
    {
        var install = ClamAvLocator.Find(settings.ClamAvDirectory);
        if (install == null)
            return Fail("The ClamAV updater (freshclam) is missing. Please reinstall AegisAV.", string.Empty);

        // the service runs freshclam as SYSTEM: only a trusted, signed build may execute
        if (!AuthenticodeVerifier.IsSignedAndTrusted(install.FreshclamPath, strictRevocation: true))
        {
            DebugLog.Write("Update", "refusing to run freshclam without a valid signature: " + install.FreshclamPath);
            return Fail("The updater binary is not a trusted, digitally signed ClamAV build. Please reinstall AegisAV.", string.Empty);
        }

        if (!await InProcessGate.WaitAsync(0, ct).ConfigureAwait(false))
            return Fail("An update is already running.", string.Empty);

        StateStore.Update(s => s.LastUpdateAttemptUtc = DateTime.UtcNow);
        var output = new StringBuilder();
        try
        {
            ClamConfig.WriteAll(settings);
            progress?.Report(new UpdateProgress { Phase = "Checking for new virus definitions..." });

            var psi = new ProcessStartInfo(install.FreshclamPath,
                $"--config-file=\"{ClamConfig.FreshclamConfPath}\" --stdout --show-progress")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = install.Directory,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8
            };

            using var proc = Process.Start(psi) ?? throw new FriendlyException("Could not start the updater.");
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(Timeout);
            using var reg = cts.Token.Register(() => { try { proc.Kill(true); } catch { } });

            var stderrTask = proc.StandardError.ReadToEndAsync(cts.Token);
            string? currentFile = null;
            await foreach (var line in ReadSegmentsAsync(proc.StandardOutput, cts.Token).ConfigureAwait(false))
            {
                // progress bars are redrawn with \r: only keep "real" lines in the log
                if (!FreshclamOutput.IsProgressBar(line)) output.AppendLine(line);
                var p = FreshclamOutput.ParseLine(line, ref currentFile);
                if (p != null) progress?.Report(p);
            }
            await proc.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            var stderr = await stderrTask.ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(stderr)) output.AppendLine(stderr);

            var log = output.ToString();
            DebugLog.Write("Update", $"freshclam exit={proc.ExitCode}\n{log}");

            // freshclam: 0 = updated, 1 = already up to date
            if (proc.ExitCode is 0 or 1)
            {
                bool upToDate = proc.ExitCode == 1 || (!log.Contains(" updated (version", StringComparison.Ordinal) && log.Contains("up-to-date", StringComparison.Ordinal));
                var info = Definitions.Read(DataPaths.DefinitionsDir);
                var message = upToDate
                    ? "Your virus definitions are already up to date."
                    : $"Virus definitions updated (version {info.DailyVersion}).";
                StateStore.Update(s =>
                {
                    s.LastUpdateSuccessUtc = DateTime.UtcNow;
                    s.LastUpdateMessage = message;
                });
                return new UpdateResult { Success = true, AlreadyUpToDate = upToDate, Message = message, Details = log };
            }

            var friendly = FreshclamOutput.DescribeFailure(log, proc.ExitCode);
            StateStore.Update(s => s.LastUpdateMessage = friendly);
            return Fail(friendly, log);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return Fail("The update took too long and was stopped. Please try again later.", output.ToString());
        }
        catch (OperationCanceledException)
        {
            return Fail("Update cancelled.", output.ToString());
        }
        catch (Exception ex)
        {
            DebugLog.Error("Update", "freshclam failed", ex);
            return Fail(FriendlyErrors.Describe(ex), output.ToString());
        }
        finally
        {
            InProcessGate.Release();
        }
    }

    private static UpdateResult Fail(string message, string details) =>
        new() { Success = false, Message = message, Details = details };

    /// <summary>Splits output on both \n and \r so live progress-bar redraws are seen.</summary>
    private static async IAsyncEnumerable<string> ReadSegmentsAsync(StreamReader reader,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        var buffer = new char[4096];
        var sb = new StringBuilder();
        int read;
        while ((read = await reader.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false)) > 0)
        {
            for (int i = 0; i < read; i++)
            {
                char c = buffer[i];
                if (c is '\r' or '\n')
                {
                    if (sb.Length > 0)
                    {
                        yield return sb.ToString();
                        sb.Clear();
                    }
                }
                else
                {
                    sb.Append(c);
                }
            }
        }
        if (sb.Length > 0) yield return sb.ToString();
    }
}

/// <summary>Understands freshclam's console output.</summary>
public static class FreshclamOutput
{
    private static readonly Regex Retrieving = new(@"Retrieving\s+\S*/([^/\s]+)\s*$", RegexOptions.Compiled);
    private static readonly Regex Bar = new(@"\[[=>\s-]*\]\s+([\d.]+)\s*([KMG]?i?B)\s*/\s*([\d.]+)\s*([KMG]?i?B)", RegexOptions.Compiled);
    private static readonly Regex UpToDate = new(@"^(\S+)\s+database is up-to-date", RegexOptions.Compiled);
    private static readonly Regex Updated = new(@"^(\S+)\s+updated \(version: (\d+)", RegexOptions.Compiled);

    public static bool IsProgressBar(string line) => Bar.IsMatch(line);

    public static UpdateProgress? ParseLine(string line, ref string? currentFile)
    {
        line = line.Trim();
        if (line.Length == 0) return null;

        var m = Retrieving.Match(line);
        if (m.Success)
        {
            currentFile = m.Groups[1].Value;
            return new UpdateProgress { Phase = "Downloading", FileName = currentFile, Percent = 0 };
        }

        m = Bar.Match(line);
        if (m.Success)
        {
            double done = ToBytes(m.Groups[1].Value, m.Groups[2].Value);
            double total = ToBytes(m.Groups[3].Value, m.Groups[4].Value);
            return new UpdateProgress
            {
                Phase = "Downloading",
                FileName = currentFile ?? string.Empty,
                Percent = total > 0 ? Math.Min(100, done * 100 / total) : null
            };
        }

        m = UpToDate.Match(line);
        if (m.Success)
            return new UpdateProgress { Phase = "Already up to date", FileName = m.Groups[1].Value, Percent = 100 };

        m = Updated.Match(line);
        if (m.Success)
            return new UpdateProgress { Phase = "Updated", FileName = m.Groups[1].Value, Percent = 100 };

        if (line.StartsWith("Testing database", StringComparison.OrdinalIgnoreCase))
            return new UpdateProgress { Phase = "Checking the downloaded definitions", FileName = currentFile ?? string.Empty };

        return null;
    }

    private static double ToBytes(string number, string unit)
    {
        if (!double.TryParse(number, NumberStyles.Float, CultureInfo.InvariantCulture, out var v)) return 0;
        return unit.ToUpperInvariant() switch
        {
            "KIB" or "KB" => v * 1024,
            "MIB" or "MB" => v * 1024 * 1024,
            "GIB" or "GB" => v * 1024 * 1024 * 1024,
            _ => v
        };
    }

    public static string DescribeFailure(string log, int exitCode)
    {
        bool Has(string s) => log.Contains(s, StringComparison.OrdinalIgnoreCase);

        if (Has("cool-down") || Has("error code 429") || Has("rate limit"))
            return "ClamAV's update servers asked us to wait before downloading again. AegisAV will retry automatically later.";
        if (Has("error code 403"))
            return "ClamAV's update servers refused the download (this can happen on some VPNs or networks). Try again later or from another network.";
        if (Has("Can't resolve") || Has("Could not resolve") || Has("Couldn't resolve") || Has("Can't connect") ||
            Has("Couldn't connect") || Has("Connection timed out") || Has("connect timeout") || Has("Timeout was reached") ||
            Has("HTTP GET failed") || Has("Download failed") || Has("Failure when receiving data") ||
            Has("Failed to get daily database version"))
            return "Couldn't reach the update server. Check your internet connection and try again.";
        if (Has("Database lock") || Has("lock file") || Has("Failed to lock"))
            return "Another update is already running. Please wait a moment.";
        if (Has("Permission denied") || Has("Can't create temporary directory") || Has("Access is denied"))
            return "AegisAV doesn't have permission to save the definitions. Try restarting the AegisAV service or reinstalling.";
        if (Has("Verification: Can't verify database integrity") || Has("Database test FAILED") || Has("Invalid digital signature"))
            return "The downloaded definitions failed their security check and were discarded. AegisAV will try again later.";
        if (Has("No space left") || Has("disk full"))
            return "Your disk is full. Free up some space and try again.";
        if (Has("Unsupported") && Has("PrivateMirror"))
            return "The custom mirror address in Settings is not valid.";
        return $"The update did not complete (code {exitCode}). Details are in the debug log.";
    }
}
