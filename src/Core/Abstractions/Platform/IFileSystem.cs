using WinShift.Core.Abstractions.Models;

namespace WinShift.Core.Abstractions.Platform;

/// <summary>
/// Windows-path-normalizing filesystem abstraction.
/// Handles Windows drive (<c>C:\...</c>) and UNC (<c>\\SERVER\share\...</c>) paths identically on Windows and Linux.
/// </summary>
public interface IFileSystem
{
    string NormalizePath(string path);

    bool FileExists(string path);

    bool DirectoryExists(string path);

    FileEntryInfo? GetEntryInfo(string path);

    IReadOnlyList<string> EnumerateFiles(string directoryPath, string searchPattern = "*", bool recursive = false);

    IReadOnlyList<string> EnumerateDirectories(string directoryPath, string searchPattern = "*", bool recursive = false);

    Stream OpenRead(string path);

    Stream OpenWrite(string path, bool overwrite = true);

    Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default);

    Task<string> ReadAllTextAsync(string path, CancellationToken cancellationToken = default);

    Task WriteAllBytesAsync(string path, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default);

    Task WriteAllTextAsync(string path, string content, CancellationToken cancellationToken = default);

    void CreateDirectory(string path);

    void CopyFile(string sourcePath, string destinationPath, bool overwrite = true);

    void MoveFile(string sourcePath, string destinationPath, bool overwrite = true);

    void DeleteFile(string path);

    void DeleteDirectory(string path, bool recursive = true);

    Task SecureDeleteFileAsync(string path, CancellationToken cancellationToken = default);

    long GetDirectorySizeBytes(string path);

    Task<string?> CaptureAclSddlAsync(string path, CancellationToken cancellationToken = default);

    Task RestoreAclSddlAsync(string path, string sddl, CancellationToken cancellationToken = default);
}
