using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using WinShift.Core.Updates;

namespace WinShift.Core.Tests.Updates;

public sealed class GitHubUpdateServiceTests
{
    [Theory]
    [InlineData("0.1.0", "1.0.0", true)]
    [InlineData("1.0.0", "v1.0.1", true)]
    [InlineData("1.0.0", "v1.0.0", false)]
    [InlineData("1.2.0", "1.1.9", false)]
    [InlineData("0.1.0+abc123", "v0.2.0", true)]
    public void IsNewerVersion_ComparesSemanticVersionsCorrectly(string current, string candidate, bool expected)
    {
        Assert.Equal(expected, GitHubUpdateService.IsNewerVersion(current, candidate));
    }

    [Fact]
    public async Task CheckForUpdatesAsync_DetectsNewReleaseAndParsesAssets()
    {
        const string payload = """
            {
              "tag_name": "v1.2.0",
              "html_url": "https://github.com/Proiettile77/windows-backup-/releases/tag/v1.2.0",
              "published_at": "2026-12-29T12:00:00Z",
              "body": "Bug fixes and UI improvements.",
              "assets": [
                {
                  "name": "WinShift-1.2.0-win-x64.zip",
                  "browser_download_url": "https://example.test/WinShift-1.2.0-win-x64.zip"
                },
                {
                  "name": "SHA256SUMS.txt",
                  "browser_download_url": "https://example.test/SHA256SUMS.txt"
                }
              ]
            }
            """;

        using var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json")
        });
        using var client = new HttpClient(handler);
        using var sut = new GitHubUpdateService("Proiettile77/windows-backup-", currentVersionOverride: "1.0.0", httpClient: client);

        var result = await sut.CheckForUpdatesAsync();

        Assert.True(result.IsUpdateAvailable);
        Assert.Equal("1.0.0", result.CurrentVersion);
        Assert.Equal("1.2.0", result.LatestVersion);
        Assert.Equal("WinShift-1.2.0-win-x64.zip", result.ZipAssetName);
        Assert.Equal("https://example.test/SHA256SUMS.txt", result.ChecksumsUrl);
        Assert.Null(result.ErrorMessage);
    }

    [Fact]
    public async Task CheckForUpdatesAsync_Handles404NoReleaseGracefully()
    {
        using var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        using var client = new HttpClient(handler);
        using var sut = new GitHubUpdateService("Proiettile77/windows-backup-", currentVersionOverride: "0.1.0", httpClient: client);

        var result = await sut.CheckForUpdatesAsync();

        Assert.False(result.IsUpdateAvailable);
        Assert.NotNull(result.ErrorMessage);
    }

    [Fact]
    public async Task DownloadVerifyAndApplyUpdateAsync_RejectsTamperedZipChecksumAndAcceptsValidZip()
    {
        var zipBytes = CreateSyntheticZipBytes("hello-winshift");
        var validHash = Convert.ToHexString(SHA256.HashData(zipBytes)).ToLowerInvariant();
        var badHash = new string('0', 64);

        var update = new UpdateCheckResult(
            CurrentVersion: "0.1.0",
            LatestVersion: "1.0.0",
            IsUpdateAvailable: true,
            ReleaseTag: "v1.0.0",
            ReleaseUrl: "https://example.test/release",
            ZipAssetName: "WinShift-1.0.0-win-x64.zip",
            ZipDownloadUrl: "https://example.test/WinShift-1.0.0-win-x64.zip",
            ChecksumsUrl: "https://example.test/SHA256SUMS.txt",
            PublishedAtUtc: DateTimeOffset.UtcNow,
            ReleaseNotes: "Test");

        var targetDir = Path.Combine(Path.GetTempPath(), $"winshift-upd-test-{Guid.NewGuid():N}");
        try
        {
            // 1. Tampered checksum MUST be rejected
            using (var badHandler = new StubHttpMessageHandler(req =>
                req.RequestUri!.AbsoluteUri.EndsWith("SHA256SUMS.txt", StringComparison.Ordinal)
                    ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent($"{badHash}  WinShift-1.0.0-win-x64.zip\n") }
                    : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(zipBytes) }))
            using (var client = new HttpClient(badHandler))
            using (var sut = new GitHubUpdateService("Proiettile77/windows-backup-", "0.1.0", client))
            {
                var badRes = await sut.DownloadVerifyAndApplyUpdateAsync(update, targetDir, relaunchGuiAfterUpdate: false);
                Assert.False(badRes.Succeeded);
                Assert.Contains("SHA-256", badRes.Message, StringComparison.OrdinalIgnoreCase);
            }

            // 2. Valid checksum MUST succeed
            using (var okHandler = new StubHttpMessageHandler(req =>
                req.RequestUri!.AbsoluteUri.EndsWith("SHA256SUMS.txt", StringComparison.Ordinal)
                    ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent($"{validHash}  WinShift-1.0.0-win-x64.zip\n") }
                    : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(zipBytes) }))
            using (var client = new HttpClient(okHandler))
            using (var sut = new GitHubUpdateService("Proiettile77/windows-backup-", "0.1.0", client))
            {
                var okRes = await sut.DownloadVerifyAndApplyUpdateAsync(update, targetDir, relaunchGuiAfterUpdate: false);
                Assert.True(okRes.Succeeded, okRes.Message);
                Assert.Equal("1.0.0", okRes.TargetVersion);
            }
        }
        finally
        {
            if (Directory.Exists(targetDir))
            {
                Directory.Delete(targetDir, recursive: true);
            }
        }
    }

    private static byte[] CreateSyntheticZipBytes(string content)
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry("README.txt");
            using var writer = new StreamWriter(entry.Open(), Encoding.UTF8);
            writer.Write(content);
        }

        return ms.ToArray();
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }
}
