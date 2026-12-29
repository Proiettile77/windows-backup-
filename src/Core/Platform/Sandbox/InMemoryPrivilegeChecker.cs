using WinShift.Core.Abstractions.Models;
using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Sandbox;

public sealed class InMemoryPrivilegeChecker : IPrivilegeChecker
{
    public const string SeBackupPrivilege = "SeBackupPrivilege";
    public const string SeRestorePrivilege = "SeRestorePrivilege";

    private readonly object _sync;
    private readonly PersistedSystemState _state;
    private readonly Action? _onMutated;

    public InMemoryPrivilegeChecker(bool isElevated = false)
        : this(new PersistedSystemState { IsElevated = isElevated }, null, null)
    {
    }

    internal InMemoryPrivilegeChecker(PersistedSystemState state, Action? onMutated, object? stateSync = null)
    {
        _sync = stateSync ?? new object();
        _state = state;
        _onMutated = onMutated;
    }

    public void SetElevated(bool elevated)
    {
        lock (_sync)
        {
            _state.IsElevated = elevated;
            _onMutated?.Invoke();
        }
    }

    public void RevokePrivilege(string privilegeName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(privilegeName);
        lock (_sync)
        {
            if (!_state.RevokedPrivileges.Contains(privilegeName, StringComparer.OrdinalIgnoreCase))
            {
                _state.RevokedPrivileges.Add(privilegeName);
                _onMutated?.Invoke();
            }
        }
    }

    public void RestorePrivilege(string privilegeName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(privilegeName);
        lock (_sync)
        {
            var removed = _state.RevokedPrivileges.RemoveAll(p =>
                string.Equals(p, privilegeName, StringComparison.OrdinalIgnoreCase));
            if (removed > 0)
            {
                _onMutated?.Invoke();
            }
        }
    }

    public bool IsElevated()
    {
        lock (_sync)
        {
            return _state.IsElevated;
        }
    }

    public bool HasPrivilege(string privilegeName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(privilegeName);
        lock (_sync)
        {
            if (!_state.IsElevated)
            {
                return false;
            }

            return !_state.RevokedPrivileges.Contains(privilegeName, StringComparer.OrdinalIgnoreCase);
        }
    }

    public bool HasBackupAndRestorePrivileges()
    {
        return HasPrivilege(SeBackupPrivilege) && HasPrivilege(SeRestorePrivilege);
    }

    public bool TryEnableBackupAndRestorePrivileges(out string? errorMessage)
    {
        if (HasBackupAndRestorePrivileges())
        {
            errorMessage = null;
            return true;
        }

        errorMessage =
            "Administrator privileges with SeBackupPrivilege and SeRestorePrivilege are required (ERROR_NOT_ALL_ASSIGNED).";
        return false;
    }

    public void EnsureElevated(string operationName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(operationName);
        if (!IsElevated())
        {
            throw new WinShiftException(
                $"Operation '{operationName}' requires Administrator (UAC) elevation.",
                WinShiftExitCode.ElevationRequired,
                "ELEVATION_REQUIRED");
        }
    }
}
