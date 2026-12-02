using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using AegisAV.Shared;
using AegisAV.Shared.State;

namespace AegisAV.App.Services;

public sealed record AppRelease(Version Version, string Url, string Name);

/// <summary>Checks (at most once a day) whether a newer AegisAV release has been published.</summary>
public static class AppUpdateChecker
{
    // the update feed and the release link it returns are pinned to the official GitHub
    // endpoints, so a tampered settings file cannot redirect the user to a lookalike page
    private const string OfficialFeedHost = "api.github.com";
    private const string OfficialReleaseHost = "github.com";

    public static async Task<AppRelease?> CheckAsync(AppSettings settings, bool force, CancellationToken ct)
    {
        if (!settings.CheckForAppUpdates && !force) return null;
        if (string.IsNullOrWhiteSpace(settings.AppUpdateFeed)) return null;
        if (!Uri.TryCreate(settings.AppUpdateFeed, UriKind.Absolute, out var feedUri) ||
            !feedUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) ||
            !feedUri.Host.Equals(OfficialFeedHost, StringComparison.OrdinalIgnoreCase))
        {
            DebugLog.Write("AppUpdate", "ignoring non-official update feed: " + settings.AppUpdateFeed);
            return null;
        }
        var state = StateStore.Read();
        if (!force && state.LastAppUpdateCheckUtc is { } last && DateTime.UtcNow - last < TimeSpan.FromDays(1)) return null;

        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
            http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("AegisAV", AppHost.Version));
            http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            using var response = await http.GetAsync(settings.AppUpdateFeed, ct).ConfigureAwait(false);
            StateStore.Update(s => s.LastAppUpdateCheckUtc = DateTime.UtcNow);
            if (!response.IsSuccessStatusCode)
            {
                DebugLog.Write("AppUpdate", $"feed returned HTTP {(int)response.StatusCode}");
                return null;
            }
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
            var root = doc.RootElement;
            var tag = root.TryGetProperty("tag_name", out var t) ? t.GetString() ?? "" : "";
            var url = root.TryGetProperty("html_url", out var u) ? u.GetString() ?? "" : "";
            var name = root.TryGetProperty("name", out var n) ? n.GetString() ?? tag : tag;
            if (!Version.TryParse(tag.TrimStart('v', 'V'), out var latest)) return null;
            var current = typeof(AppUpdateChecker).Assembly.GetName().Version ?? new Version(0, 0);
            DebugLog.Write("AppUpdate", $"latest={latest} current={current}");
            bool urlOk = Uri.TryCreate(url, UriKind.Absolute, out var releaseUri) &&
                         releaseUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) &&
                         releaseUri.Host.Equals(OfficialReleaseHost, StringComparison.OrdinalIgnoreCase);
            return latest > new Version(current.Major, current.Minor, Math.Max(0, current.Build)) && urlOk
                ? new AppRelease(latest, url, name)
                : null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            DebugLog.Write("AppUpdate", "check failed: " + ex.Message);
            return null;
        }
    }
}
