namespace WinShift.Core.Abstractions.Platform;

public interface IClock
{
    DateTimeOffset UtcNow { get; }
}
