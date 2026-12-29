using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace WinShift.Core.Updates;

public sealed record UpdateCheckResult(
    string CurrentVersion,
    string? LatestVersion,
    bool IsUpdateAvailable,
    string? ReleaseTag,
    string? ReleaseUrl,
    string? ZipAssetName,
    string? ZipDownloadUrl,
    string? ChecksumsUrl,
    DateTimeOffset? PublishedAtUtc,
    string? ReleaseNotes,
    string? ErrorMessage = null);

public sealed record UpdateApplyResult(
    bool Succeeded,
    string? TargetVersion,
    bool RestartScheduled,
    string Message);

public interface IUpdateService
{
    string GetCurrentVersion();
    Task<UpdateCheckResult> CheckForUpdatesAsync(CancellationToken cancellationToken = default);
    Task<UpdateApplyResult> DownloadVerifyAndApplyUpdateAsync(
        UpdateCheckResult update,
        string installDirectory,
        bool relaunchGuiAfterUpdate = true,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// GitHub Releases update checker and SHA-256-verified self-updater for WinShift.
/// </summary>
public sealed class GitHubUpdateService : IUpdateService, IDisposable
{
    public const string DefaultRepository = "Proiettile77/windows-backup-";

    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly string _repository;
    private readonly string _currentVersion;
    private bool _disposed;

    public GitHubUpdateService(
        string repository = DefaultRepository,
        string? currentVersionOverride = null,
        HttpClient? httpClient = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(repository);
        _repository = repository.Trim().Trim('/');
        _currentVersion = string.IsNullOrWhiteSpace(currentVersionOverride)
            ? ReadAssemblyVersion()
            : NormalizeVersionString(currentVersionOverride);

        if (httpClient is not null)
        {
            _httpClient = httpClient;
            _ownsHttpClient = false;
        }
        else
        {
            _httpClient = new HttpClient
            {
                Timeout = TimeSpan.FromSeconds(15)
            };
            _httpClient.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("WinShift", _currentVersion));
            _httpClient.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            _ownsHttpClient = true;
        }
    }

    public string GetCurrentVersion() => _currentVersion;

    public static bool IsNewerVersion(string currentVersion, string candidateVersion)
    {
        if (!TryParseSemVer(currentVersion, out var cur) || !TryParseSemVer(candidateVersion, out var cand))
        {
            return false;
        }

        return cand > cur;
    }

    public async Task<UpdateCheckResult> CheckForUpdatesAsync(CancellationToken cancellationToken = default)
    {
        var apiUrl = $"https://api.github.com/repos/{_repository}/releases/latest";
        try
        {
            using var response = await _httpClient.GetAsync(apiUrl, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return new UpdateCheckResult(
                    CurrentVersion: _currentVersion,
                    LatestVersion: _currentVersion,
                    IsUpdateAvailable: false,
                    ReleaseTag: null,
                    ReleaseUrl: $"https://github.com/{_repository}/releases",
                    ZipAssetName: null,
                    ZipDownloadUrl: null,
                    ChecksumsUrl: null,
                    PublishedAtUtc: null,
                    ReleaseNotes: null,
                    ErrorMessage: "Nessuna release pubblicata ancora su GitHub.");
            }

            if (!response.IsSuccessStatusCode)
            {
                return new UpdateCheckResult(
                    CurrentVersion: _currentVersion,
                    LatestVersion: null,
                    IsUpdateAvailable: false,
                    ReleaseTag: null,
                    ReleaseUrl: $"https://github.com/{_repository}/releases",
                    ZipAssetName: null,
                    ZipDownloadUrl: null,
                    ChecksumsUrl: null,
                    PublishedAtUtc: null,
                    ReleaseNotes: null,
                    ErrorMessage: $"Impossibile contattare GitHub Releases (HTTP {(int)response.StatusCode}).");
            }

            var json = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            var tagName = root.TryGetProperty("tag_name", out var tagProp) ? tagProp.GetString() : null;
            var htmlUrl = root.TryGetProperty("html_url", out var urlProp) ? urlProp.GetString() : $"https://github.com/{_repository}/releases";
            var body = root.TryGetProperty("body", out var bodyProp) ? bodyProp.GetString() : null;
            DateTimeOffset? publishedAt = null;
            if (root.TryGetProperty("published_at", out var pubProp)
                && DateTimeOffset.TryParse(pubProp.GetString(), out var parsedDate))
            {
                publishedAt = parsedDate;
            }

            string? zipName = null;
            string? zipUrl = null;
            string? checksumsUrl = null;

            if (root.TryGetProperty("assets", out var assetsProp) && assetsProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assetsProp.EnumerateArray())
                {
                    var name = asset.TryGetProperty("name", out var nProp) ? nProp.GetString() : null;
                    var dl = asset.TryGetProperty("browser_download_url", out var dProp) ? dProp.GetString() : null;
                    if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(dl))
                    {
                        continue;
                    }

                    if (name.StartsWith("WinShift-", StringComparison.OrdinalIgnoreCase)
                        && name.EndsWith("-win-x64.zip", StringComparison.OrdinalIgnoreCase))
                    {
                        zipName = name;
                        zipUrl = dl;
                    }
                    else if (string.Equals(name, "SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                    {
                        checksumsUrl = dl;
                    }
                }
            }

            var latestVersion = string.IsNullOrWhiteSpace(tagName) ? null : NormalizeVersionString(tagName);
            var isNewer = !string.IsNullOrWhiteSpace(latestVersion) && IsNewerVersion(_currentVersion, latestVersion);

            return new UpdateCheckResult(
                CurrentVersion: _currentVersion,
                LatestVersion: latestVersion,
                IsUpdateAvailable: isNewer,
                ReleaseTag: tagName,
                ReleaseUrl: htmlUrl,
                ZipAssetName: zipName,
                ZipDownloadUrl: zipUrl,
                ChecksumsUrl: checksumsUrl,
                PublishedAtUtc: publishedAt,
                ReleaseNotes: body);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new UpdateCheckResult(
                CurrentVersion: _currentVersion,
                LatestVersion: null,
                IsUpdateAvailable: false,
                ReleaseTag: null,
                ReleaseUrl: $"https://github.com/{_repository}/releases",
                ZipAssetName: null,
                ZipDownloadUrl: null,
                ChecksumsUrl: null,
                PublishedAtUtc: null,
                ReleaseNotes: null,
                ErrorMessage: $"Controllo aggiornamenti non riuscito (offline o rete non disponibile): {ex.Message}");
        }
    }

    public async Task<UpdateApplyResult> DownloadVerifyAndApplyUpdateAsync(
        UpdateCheckResult update,
        string installDirectory,
        bool relaunchGuiAfterUpdate = true,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(update);
        if (string.IsNullOrWhiteSpace(installDirectory))
        {
            return new UpdateApplyResult(false, update.LatestVersion, false, "Cartella di installazione non valida.");
        }

        if (!update.IsUpdateAvailable || string.IsNullOrWhiteSpace(update.ZipDownloadUrl) || string.IsNullOrWhiteSpace(update.ZipAssetName))
        {
            return new UpdateApplyResult(false, update.LatestVersion, false, "Nessun pacchetto di aggiornamento scaricabile disponibile.");
        }

        if (string.IsNullOrWhiteSpace(update.ChecksumsUrl))
        {
            return new UpdateApplyResult(false, update.LatestVersion, false, "File SHA256SUMS.txt mancante nella release: aggiornamento rifiutato per sicurezza.");
        }

        var stagingRoot = Path.Combine(Path.GetTempPath(), $"winshift-update-{Guid.NewGuid():N}");
        Directory.CreateDirectory(stagingRoot);

        try
        {
            var zipPath = Path.Combine(stagingRoot, update.ZipAssetName);
            var sumsText = await _httpClient.GetStringAsync(update.ChecksumsUrl, cancellationToken).ConfigureAwait(false);
            var expectedHash = FindChecksumForAsset(sumsText, update.ZipAssetName);
            if (string.IsNullOrWhiteSpace(expectedHash))
            {
                return new UpdateApplyResult(false, update.LatestVersion, false, $"Checksum SHA-256 non trovato in SHA256SUMS.txt per '{update.ZipAssetName}'.");
            }

            using (var dlStream = await _httpClient.GetStreamAsync(update.ZipDownloadUrl, cancellationToken).ConfigureAwait(false))
            using (var fileStream = File.Create(zipPath))
            {
                await dlStream.CopyToAsync(fileStream, cancellationToken).ConfigureAwait(false);
            }

            var actualHash = ComputeSha256Hex(zipPath);
            if (!string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase))
            {
                return new UpdateApplyResult(
                    false,
                    update.LatestVersion,
                    false,
                    $"Verifica integrità SHA-256 fallita! Atteso {expectedHash[..12]}..., trovato {actualHash[..12]}.... Aggiornamento annullato.");
            }

            var extractDir = Path.Combine(stagingRoot, "extracted");
            ZipFile.ExtractToDirectory(zipPath, extractDir, overwriteFiles: true);

            if (!OperatingSystem.IsWindows())
            {
                return new UpdateApplyResult(
                    true,
                    update.LatestVersion,
                    false,
                    $"Pacchetto v{update.LatestVersion} scaricato e verificato (SHA-256 OK) in '{extractDir}'.");
            }

            var scriptPath = Path.Combine(stagingRoot, "apply-update.ps1");
            var currentPid = Environment.ProcessId;
            var guiExePath = Path.Combine(installDirectory, "WinShift.Gui.exe");
            var script = BuildWindowsSwapScript(currentPid, extractDir, installDirectory, guiExePath, relaunchGuiAfterUpdate);
            await File.WriteAllTextAsync(scriptPath, script, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), cancellationToken).ConfigureAwait(false);

            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{scriptPath}\"",
                UseShellExecute = false,
                CreateNoWindow = true
            };
            Process.Start(psi);

            return new UpdateApplyResult(
                true,
                update.LatestVersion,
                RestartScheduled: true,
                Message: $"Aggiornamento v{update.LatestVersion} verificato (SHA-256 OK). Chiudi WinShift per completare l'installazione automatica.");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new UpdateApplyResult(false, update.LatestVersion, false, $"Errore durante l'aggiornamento: {ex.Message}");
        }
    }

    public static string? FindChecksumForAsset(string checksumsText, string assetName)
    {
        if (string.IsNullOrWhiteSpace(checksumsText) || string.IsNullOrWhiteSpace(assetName))
        {
            return null;
        }

        foreach (var rawLine in checksumsText.Split('\n'))
        {
            var line = rawLine.Trim();
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#'))
            {
                continue;
            }

            var parts = line.Split((char[])[' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
            {
                var file = parts[^1].TrimStart('*');
                if (string.Equals(file, assetName, StringComparison.OrdinalIgnoreCase) && parts[0].Length == 64)
                {
                    return parts[0].ToLowerInvariant();
                }
            }
        }

        return null;
    }

    private static string ComputeSha256Hex(string filePath)
    {
        using var stream = File.OpenRead(filePath);
        var hash = SHA256.HashData(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static string BuildWindowsSwapScript(int pid, string sourceDir, string targetDir, string relaunchExe, bool relaunch)
    {
        var escSource = sourceDir.Replace("'", "''", StringComparison.Ordinal);
        var escTarget = targetDir.Replace("'", "''", StringComparison.Ordinal);
        var escExe = relaunchExe.Replace("'", "''", StringComparison.Ordinal);
        var sb = new StringBuilder();
        sb.AppendLine("$ErrorActionPreference = 'SilentlyContinue'");
        sb.AppendLine($"Wait-Process -Id {pid} -Timeout 30");
        sb.AppendLine("Start-Sleep -Milliseconds 500");
        sb.AppendLine($"New-Item -ItemType Directory -Force -Path '{escTarget}' | Out-Null");
        sb.AppendLine($"Copy-Item -Path (Join-Path '{escSource}' '*') -Destination '{escTarget}' -Recurse -Force");
        if (relaunch)
        {
            sb.AppendLine($"if (Test-Path '{escExe}') {{ Start-Process -FilePath '{escExe}' -WorkingDirectory '{escTarget}' }}");
        }

        return sb.ToString();
    }

    private static string ReadAssemblyVersion()
    {
        var asm = typeof(GitHubUpdateService).Assembly;
        var infoAttr = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(infoAttr))
        {
            return NormalizeVersionString(infoAttr);
        }

        var v = asm.GetName().Version;
        return v is null ? "0.1.0" : $"{v.Major}.{v.Minor}.{Math.Max(0, v.Build)}";
    }

    private static string NormalizeVersionString(string raw)
    {
        var trimmed = raw.Trim().TrimStart('v', 'V');
        var plusIdx = trimmed.IndexOf('+', StringComparison.Ordinal);
        if (plusIdx > 0)
        {
            trimmed = trimmed[..plusIdx];
        }

        var dashIdx = trimmed.IndexOf('-', StringComparison.Ordinal);
        if (dashIdx > 0)
        {
            trimmed = trimmed[..dashIdx];
        }

        return trimmed;
    }

    private static bool TryParseSemVer(string raw, out Version parsed)
    {
        var normalized = NormalizeVersionString(raw);
        if (Version.TryParse(normalized, out var v))
        {
            parsed = new Version(v.Major, v.Minor, Math.Max(0, v.Build), Math.Max(0, v.Revision));
            return true;
        }

        parsed = new Version(0, 0, 0, 0);
        return false;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
