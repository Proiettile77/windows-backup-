using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

public sealed class InMemoryClock : IClock
{
    public static readonly DateTimeOffset DefaultInitialTime =
        new(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);

    private readonly object _sync;
    private readonly PersistedSystemState? _state;
    private readonly Action? _onMutated;
    private DateTimeOffset _utcNow;

    public InMemoryClock(DateTimeOffset? initialUtcNow = null)
    {
        _sync = new object();
        _utcNow = initialUtcNow ?? DefaultInitialTime;
    }

    internal InMemoryClock(PersistedSystemState state, Action onMutated, object? stateSync = null)
    {
        _sync = stateSync ?? new object();
        _state = state;
        _onMutated = onMutated;
        _utcNow = state.FixedUtcNow ?? DefaultInitialTime;
    }

    public DateTimeOffset UtcNow
    {
        get
        {
            lock (_sync)
            {
                if (_state is not null)
                {
                    return _state.FixedUtcNow ?? DateTimeOffset.UtcNow;
                }

                return _utcNow;
            }
        }
    }

    public void Set(DateTimeOffset utcNow)
    {
        lock (_sync)
        {
            _utcNow = utcNow.ToUniversalTime();
            if (_state is not null)
            {
                _state.FixedUtcNow = _utcNow;
                _onMutated?.Invoke();
            }
        }
    }

    public void SetFixedTime(DateTimeOffset? utcNow)
    {
        lock (_sync)
        {
            if (utcNow.HasValue)
            {
                _utcNow = utcNow.Value.ToUniversalTime();
            }

            if (_state is not null)
            {
                _state.FixedUtcNow = utcNow?.ToUniversalTime();
                _onMutated?.Invoke();
            }
        }
    }

    public void Advance(TimeSpan delta)
    {
        lock (_sync)
        {
            var current = _state is not null
                ? (_state.FixedUtcNow ?? _utcNow)
                : _utcNow;
            _utcNow = current.Add(delta);
            if (_state is not null)
            {
                _state.FixedUtcNow = _utcNow;
                _onMutated?.Invoke();
            }
        }
    }
}
