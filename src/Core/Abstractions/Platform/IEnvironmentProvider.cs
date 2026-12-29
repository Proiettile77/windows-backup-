namespace WinShift.Core.Abstractions.Platform;

public interface IEnvironmentProvider
{
    string MachineName { get; }

    string OsVersion { get; }

    string CurrentUserName { get; }

    string CurrentUserSid { get; }

    string UserProfilePath { get; }

    string AppDataPath { get; }

    string LocalAppDataPath { get; }

    string ProgramDataPath { get; }

    string ProgramFilesPath { get; }

    string ProgramFilesX86Path { get; }

    string SystemRootPath { get; }

    string SystemDrive { get; }

    string? GetEnvironmentVariable(string name);

    string ExpandEnvironmentVariables(string template);
}
