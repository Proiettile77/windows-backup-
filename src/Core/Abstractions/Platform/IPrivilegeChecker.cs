namespace WinShift.Core.Abstractions.Platform;

public interface IPrivilegeChecker
{
    bool IsElevated();

    bool HasPrivilege(string privilegeName);

    bool HasBackupAndRestorePrivileges();

    bool TryEnableBackupAndRestorePrivileges(out string? errorMessage);

    void EnsureElevated(string operationName);
}
