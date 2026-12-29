namespace WinShift.Core.Abstractions.Models;

/// <summary>
/// Deterministic CLI and Core Engine exit codes (frozen M1 contract).
/// </summary>
public enum WinShiftExitCode
{
    /// <summary>Success or Dry-Run plan generated cleanly.</summary>
    Success = 0,

    /// <summary>Unhandled runtime or I/O error.</summary>
    UnhandledError = 1,

    /// <summary>Invalid CLI arguments or Manifest / JSON Schema validation error.</summary>
    InvalidArgumentsOrSchema = 2,

    /// <summary>Hard Safety Gate blocked (e.g., Resale without verified external SHA-256 snapshot and personal clone).</summary>
    SafetyGateBlocked = 3,

    /// <summary>Dry-Run confirmation missing, token mismatch, or required explicit warning acknowledgement missing.</summary>
    ConfirmationRequired = 4,

    /// <summary>Cryptographic AEAD authentication, wrong passphrase, or SHA-256 integrity failure.</summary>
    CryptoOrIntegrityFailure = 5,

    /// <summary>UAC Administrator elevation required for system mutation.</summary>
    ElevationRequired = 6,

    /// <summary>Post-Sanitize Privacy Audit failed due to residual PII, profile artifacts, or secret tokens.</summary>
    AuditFailed = 7
}

public enum WinShiftOperationMode
{
    Scan,
    Backup,
    Verify,
    Migrate,
    Resale,
    Revert,
    Audit
}

public enum BackupKind
{
    FullSnapshot,
    PersonalClone,
    CombinedSnapshotAndClone
}

/// <summary>
/// Domain exception carrying a deterministic <see cref="WinShiftExitCode"/>.
/// </summary>
public sealed class WinShiftException : Exception
{
    public WinShiftException()
        : this("A WinShift operation failed.", WinShiftExitCode.UnhandledError)
    {
    }

    public WinShiftException(string message)
        : this(message, WinShiftExitCode.UnhandledError)
    {
    }

    public WinShiftException(string message, Exception innerException)
        : this(message, WinShiftExitCode.UnhandledError, null, innerException)
    {
    }

    public WinShiftException(
        string message,
        WinShiftExitCode exitCode,
        string? errorCode = null,
        Exception? innerException = null)
        : base(message, innerException)
    {
        ExitCode = exitCode;
        ErrorCode = errorCode;
    }

    public WinShiftExitCode ExitCode { get; }

    public string? ErrorCode { get; }
}
