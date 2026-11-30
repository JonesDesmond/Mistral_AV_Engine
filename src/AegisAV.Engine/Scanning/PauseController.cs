namespace AegisAV.Engine.Scanning;

/// <summary>Lets the UI pause and resume a running scan.</summary>
public sealed class PauseController
{
    private volatile TaskCompletionSource _resume = CompletedSource();

    public bool IsPaused { get; private set; }

    public event Action? Changed;

    public void Pause()
    {
        if (IsPaused) return;
        _resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        IsPaused = true;
        Changed?.Invoke();
    }

    public void Resume()
    {
        if (!IsPaused) return;
        IsPaused = false;
        _resume.TrySetResult();
        Changed?.Invoke();
    }

    public Task WaitIfPausedAsync(CancellationToken ct) => _resume.Task.WaitAsync(ct);

    private static TaskCompletionSource CompletedSource()
    {
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        tcs.SetResult();
        return tcs;
    }
}
