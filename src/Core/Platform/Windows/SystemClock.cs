using WinShift.Core.Abstractions.Platform;

namespace WinShift.Core.Platform.Windows;

/// <summary>
/// Live system UTC clock implementing <see cref="IClock"/>.
/// </summary>
public sealed class SystemClock : IClock
{
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}
