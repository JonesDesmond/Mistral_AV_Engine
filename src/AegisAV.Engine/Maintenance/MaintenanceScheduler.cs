using AegisAV.Shared;
using AegisAV.Shared.State;

namespace AegisAV.Engine.Maintenance;

/// <summary>
/// Automatic definition updates and the weekly scheduled scan. Runs inside the service
/// when it is installed, otherwise inside the app while it is open.
/// </summary>
public sealed class MaintenanceScheduler : IDisposable
{
    private static readonly TimeSpan Tick = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan RetryAfterFailure = TimeSpan.FromHours(1);
    private static readonly TimeSpan FirstCheckDelay = TimeSpan.FromSeconds(20);

    private readonly Func<AppSettings> _settings;
    private readonly Func<CancellationToken, Task> _runUpdate;
    private readonly Func<CancellationToken, Task> _runScheduledScan;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private int _busy;

    public MaintenanceScheduler(Func<AppSettings> settings, Func<CancellationToken, Task> runUpdate, Func<CancellationToken, Task> runScheduledScan)
    {
        _settings = settings;
        _runUpdate = runUpdate;
        _runScheduledScan = runScheduledScan;
    }

    public bool IsRunning => _loop is { IsCompleted: false };

    public void Start()
    {
        if (IsRunning) return;
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        _loop = Task.Run(async () =>
        {
            try { await Task.Delay(FirstCheckDelay, ct).ConfigureAwait(false); } catch { return; }
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await TickAsync(DateTime.Now, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { DebugLog.Error("Scheduler", "tick failed", ex); }
                try { await Task.Delay(Tick, ct).ConfigureAwait(false); } catch { break; }
            }
        });
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _loop?.Wait(TimeSpan.FromSeconds(5)); } catch { }
        _cts?.Dispose();
        _cts = null;
        _loop = null;
    }

    internal async Task TickAsync(DateTime nowLocal, CancellationToken ct)
    {
        if (Interlocked.Exchange(ref _busy, 1) == 1) return;
        try
        {
            var s = _settings();
            var state = StateStore.Read();
            var nowUtc = nowLocal.ToUniversalTime();

            if (IsUpdateDue(s, state, nowUtc))
            {
                DebugLog.Write("Scheduler", "automatic definitions update");
                await _runUpdate(ct).ConfigureAwait(false);
            }

            if (IsScheduledScanDue(s, state, nowLocal))
            {
                DebugLog.Write("Scheduler", "scheduled scan");
                StateStore.Update(st => st.LastScheduledScanUtc = DateTime.UtcNow);
                await _runScheduledScan(ct).ConfigureAwait(false);
            }
        }
        finally
        {
            Volatile.Write(ref _busy, 0);
        }
    }

    public static bool IsUpdateDue(AppSettings s, AppState state, DateTime nowUtc)
    {
        if (!s.AutoUpdate) return false;
        if (state.LastUpdateSuccessUtc is not { } ok) return state.LastUpdateAttemptUtc is not { } a || nowUtc - a > RetryAfterFailure;
        if (nowUtc - ok < TimeSpan.FromHours(s.UpdateIntervalHours)) return false;
        // after a failure, wait before retrying so we never hammer the mirror
        return state.LastUpdateAttemptUtc is not { } attempt || attempt <= ok || nowUtc - attempt > RetryAfterFailure;
    }

    /// <summary>Due once the chosen day/hour has arrived; a missed slot (PC was off) runs at the next check.</summary>
    public static bool IsScheduledScanDue(AppSettings s, AppState state, DateTime nowLocal)
    {
        if (!s.ScheduledScanEnabled) return false;
        var slot = MostRecentSlot(s.ScheduledScanDay, s.ScheduledScanHour, nowLocal);
        var last = state.LastScheduledScanUtc?.ToLocalTime();
        return last == null || last < slot;
    }

    internal static DateTime MostRecentSlot(DayOfWeek day, int hour, DateTime nowLocal)
    {
        var candidate = nowLocal.Date.AddHours(hour);
        int diff = ((int)nowLocal.DayOfWeek - (int)day + 7) % 7;
        candidate = candidate.AddDays(-diff);
        if (candidate > nowLocal) candidate = candidate.AddDays(-7);
        return candidate;
    }

    public void Dispose() => Stop();
}
