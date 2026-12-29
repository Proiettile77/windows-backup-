namespace WinShift.Core.Abstractions.Services;

public interface ILogRedactor
{
    void RegisterSecret(string? secret);

    string Redact(string input);

    string RedactTokenMatch(string rawToken);
}
