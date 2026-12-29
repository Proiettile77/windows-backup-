using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;
using WinShift.E2E.Tests.Harness;

namespace WinShift.E2E.Tests.SelfTests;

[Trait("Category", "HarnessSelfTest")]
public sealed class SandboxAndFixtureSelfTests
{
    [Fact]
    public void SelfTest01_WorkspaceContainmentGuard_RejectsTraversalOutsideRootAndSymlinkEscape()
    {
        using var workspace = new E2ESandboxWorkspace("containment");
        using var externalDir = new E2ESandboxWorkspace("outside");

        // Valid contained path succeeds
        var insidePath = workspace.WriteHostFile("nested/passphrase.txt", "safe-content");
        Assert.Equal(insidePath, workspace.EnsureContainedInWorkspace(insidePath));

        // Relative path escape MUST throw UnauthorizedAccessException
        Assert.Throws<UnauthorizedAccessException>(() => workspace.EnsureContainedInWorkspace("../escaped.txt"));
        Assert.Throws<UnauthorizedAccessException>(() => workspace.WriteHostFile("../sandbox/escaped.txt", "bad"));

        // Traversal outside root MUST throw UnauthorizedAccessException
        var traversalPath = Path.Combine(workspace.HostArtifactsRoot, "..", "..", "escaped.txt");
        Assert.Throws<UnauthorizedAccessException>(() => workspace.EnsureContainedInWorkspace(traversalPath));

        // Direct external path MUST throw UnauthorizedAccessException
        var externalFile = externalDir.WriteHostFile("secret.txt", "DO_NOT_READ");
        Assert.Throws<UnauthorizedAccessException>(() => workspace.EnsureContainedInWorkspace(externalFile));

        // Live symlink pointing outside workspace MUST throw UnauthorizedAccessException
        var plantedSymlink = Path.Combine(workspace.HostArtifactsRoot, "escape-link.txt");
        File.CreateSymbolicLink(plantedSymlink, externalFile);
        Assert.Throws<UnauthorizedAccessException>(() => workspace.EnsureContainedInWorkspace(plantedSymlink));
        Assert.Equal("DO_NOT_READ", File.ReadAllText(externalFile));

        // Dangling symlink pointing to non-existent external path MUST throw UnauthorizedAccessException
        var danglingSymlink = Path.Combine(workspace.HostArtifactsRoot, "dangling-escape.txt");
        File.CreateSymbolicLink(danglingSymlink, Path.Combine(externalDir.HostArtifactsRoot, "does-not-exist.txt"));
        Assert.Throws<UnauthorizedAccessException>(() => workspace.EnsureContainedInWorkspace(danglingSymlink));

        // Multi-hop symlink chain (hop1 -> hop2 -> externalFile) MUST throw UnauthorizedAccessException
        var hop2 = Path.Combine(workspace.HostArtifactsRoot, "hop2.txt");
        var hop1 = Path.Combine(workspace.HostArtifactsRoot, "hop1.txt");
        File.CreateSymbolicLink(hop2, externalFile);
        File.CreateSymbolicLink(hop1, hop2);
        Assert.Throws<UnauthorizedAccessException>(() => workspace.EnsureContainedInWorkspace(hop1));
    }

    [Fact]
    public void SelfTest02_WorkspaceDispose_DeterministicallyCleansUpOnNormalExitAndOnException()
    {
        using var externalTarget = new E2ESandboxWorkspace("symlink-target-safe");
        var externalSentinel = externalTarget.WriteHostFile("keep-me.txt", "EXTERNAL_DATA_INTACT");

        string normalRoot;
        using (var ws = new E2ESandboxWorkspace("normal-cleanup"))
        {
            normalRoot = ws.RootPath;
            var roDir = Path.Combine(ws.HostArtifactsRoot, "locked-dir");
            Directory.CreateDirectory(roDir);
            var roFile = Path.Combine(roDir, "readonly.txt");
            File.WriteAllText(roFile, "locked-attr");
            File.SetAttributes(roFile, FileAttributes.ReadOnly);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(roDir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
            }
            else
            {
                File.SetAttributes(roDir, FileAttributes.ReadOnly);
            }

            // Plant a directory symlink pointing to externalTarget.HostArtifactsRoot — Dispose MUST NOT delete external files!
            var dirSymlink = Path.Combine(ws.HostArtifactsRoot, "linked-outside-dir");
            Directory.CreateSymbolicLink(dirSymlink, externalTarget.HostArtifactsRoot);

            Assert.True(Directory.Exists(normalRoot));
        }

        Assert.False(Directory.Exists(normalRoot), $"Workspace '{normalRoot}' should be deleted on normal Dispose().");
        Assert.True(File.Exists(externalSentinel), "Dispose MUST NOT follow directory symlinks to delete external targets.");
        Assert.Equal("EXTERNAL_DATA_INTACT", File.ReadAllText(externalSentinel));

        string throwingRoot = string.Empty;
        Action throwingAction = () =>
        {
            using var ws = new E2ESandboxWorkspace("exception-cleanup");
            throwingRoot = ws.RootPath;
            ws.WriteHostFile("before-crash.txt", "boom");
            Assert.True(Directory.Exists(throwingRoot));
            throw new InvalidOperationException("Simulated test failure.");
        };

        var ex = Assert.Throws<InvalidOperationException>(throwingAction);
        Assert.Equal("Simulated test failure.", ex.Message);
        Assert.False(Directory.Exists(throwingRoot), $"Workspace '{throwingRoot}' should be deleted even on exception.");
    }

    [Fact]
    public async Task SelfTest03_WorkspaceHostSafety_TracksSandboxSnapshotHashWithoutMutatingHostOrRepo()
    {
        var repoRoot = RepoArtifactInspector.ResolveRepoRoot();
        var homeDir = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        using var workspace = new E2ESandboxWorkspace("snapshot-hash");
        Assert.StartsWith(
            Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath())),
            workspace.RootPath,
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
        Assert.DoesNotContain(repoRoot, workspace.RootPath, StringComparison.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(homeDir))
        {
            Assert.DoesNotContain(
                Path.Combine(homeDir, ".gemini"),
                workspace.RootPath,
                StringComparison.OrdinalIgnoreCase);
        }

        new SandboxFixtureBuilder(workspace)
            .WithWindhawk(includeHardcodedPersonalPaths: false)
            .Build();

        var hashBefore = workspace.ComputeSandboxSnapshotHash();
        Assert.Equal(64, hashBefore.Length);
        Assert.Equal(hashBefore, workspace.ComputeSandboxSnapshotHash());

        using (var sbx = new FileBackedSandboxPlatform(workspace.SandboxRoot))
        {
            await sbx.FileSystem.WriteAllTextAsync(@"C:\ProgramData\Windhawk\mutated.txt", "changed");
        }

        var hashAfter = workspace.ComputeSandboxSnapshotHash();
        Assert.NotEqual(hashBefore, hashAfter);
    }

    [Fact]
    public async Task SelfTest04_SandboxFixtureBuilder_FullWorkstationRoundtripsThroughFreshFileBackedSandboxPlatform()
    {
        using var workspace = new E2ESandboxWorkspace("full-fixture");
        new SandboxFixtureBuilder(workspace)
            .WithFullPowerUserWorkstation()
            .Build();

        using var reloaded = new FileBackedSandboxPlatform(workspace.SandboxRoot);

        // Machine identity & environment
        Assert.Equal("WINSHIFT-WORKSTATION-A", reloaded.EnvironmentProvider.MachineName);
        Assert.Equal(SandboxFixtureBuilder.DefaultSellerUsername, reloaded.EnvironmentProvider.CurrentUserName);
        Assert.Equal(SandboxFixtureBuilder.DefaultSellerSid, reloaded.EnvironmentProvider.CurrentUserSid);
        Assert.True(reloaded.PrivilegeChecker.IsElevated());

        // Windhawk, Antigravity, Browsers, Gaming/Comms, DevTools files
        Assert.True(reloaded.FileSystem.FileExists(@"C:\ProgramData\Windhawk\engine.ini"));
        Assert.True(reloaded.FileSystem.FileExists(@"C:\ProgramData\Windhawk\Engine\Symbols\explorer.pdb"));
        Assert.True(reloaded.FileSystem.FileExists($@"C:\Users\{SandboxFixtureBuilder.DefaultSellerUsername}\.gemini\config\skills\winshift-ops\SKILL.md"));
        Assert.True(reloaded.FileSystem.FileExists($@"C:\Users\{SandboxFixtureBuilder.DefaultSellerUsername}\.gemini\antigravity\brain\conv-001\notes.md"));
        Assert.True(reloaded.FileSystem.FileExists($@"C:\Users\{SandboxFixtureBuilder.DefaultSellerUsername}\AppData\Local\BraveSoftware\Brave-Browser\User Data\Local State"));
        Assert.True(reloaded.FileSystem.FileExists($@"C:\Users\{SandboxFixtureBuilder.DefaultSellerUsername}\AppData\Roaming\PhoneBox\config.json.bak"));
        Assert.True(reloaded.FileSystem.FileExists($@"C:\Users\{SandboxFixtureBuilder.DefaultSellerUsername}\.ssh\id_ed25519"));
        Assert.True(reloaded.FileSystem.FileExists(@"C:\Users\Default\NTUSER.DAT"));

        // HKLM & HKCU registry
        Assert.Equal(0L, reloaded.RegistryService.GetValue(RegistryHive.Hklm, @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry")?.NumericValue);
        Assert.Equal(0L, reloaded.RegistryService.GetValue(RegistryHive.Hkcu, @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme")?.NumericValue);

        // 4-source apps, services, credentials, Wi-Fi, BT, event logs, VSS, BitLocker
        var apps = await reloaded.AppInventoryProvider.DetectAllAsync();
        Assert.Contains(apps, a => a.Source == AppInstallSource.WinGet);
        Assert.Contains(apps, a => a.Source == AppInstallSource.RegistryUninstall64);
        Assert.Contains(apps, a => a.Source == AppInstallSource.RegistryUninstall32);
        Assert.Contains(apps, a => a.Source == AppInstallSource.MicrosoftStore);
        Assert.Contains(apps, a => a.Source == AppInstallSource.Portable);

        Assert.NotNull(await reloaded.SystemStateProvider.GetServiceAsync("Windhawk"));
        Assert.Equal(2, await reloaded.SystemStateProvider.CountStoredCredentialsAsync());
        Assert.Contains("HomeFiber-5G", await reloaded.SystemStateProvider.ListWifiProfilesAsync());
        Assert.Contains("Marco-WH1000XM5", await reloaded.SystemStateProvider.ListBluetoothPairingsAsync());
        Assert.Contains(await reloaded.SystemStateProvider.ListEventLogsAsync(), c => c.ChannelName == "Security");
        Assert.Equal(2, await reloaded.VssIntegrationService.CountLocalShadowCopiesAsync("C:"));
        Assert.True((await reloaded.VolumeProvider.GetBitLockerStatusAsync("C:")).HasMicrosoftAccountProtector);
    }

    [Fact]
    public async Task SelfTest05_SandboxFixtureBuilder_CustomSellerReplacesDefaultProfileAndPreservesFixedClock()
    {
        var fixedTime = new DateTimeOffset(2026, 12, 25, 14, 15, 16, TimeSpan.Zero);

        using var workspace = new E2ESandboxWorkspace("custom-seller");
        new SandboxFixtureBuilder(workspace)
            .WithSellerUser("ElenaPower", "S-1-5-21-5555-6666-7777-1042", "elena@example.test", isLoaded: false)
            .WithFixedClock(fixedTime)
            .Build();

        using var reloaded = new FileBackedSandboxPlatform(workspace.SandboxRoot);

        Assert.Equal("ElenaPower", reloaded.EnvironmentProvider.CurrentUserName);
        Assert.Equal("S-1-5-21-5555-6666-7777-1042", reloaded.EnvironmentProvider.CurrentUserSid);
        Assert.Equal(fixedTime, reloaded.Clock.UtcNow);
        Assert.True(reloaded.FileSystem.DirectoryExists(@"C:\Users\ElenaPower\AppData\Roaming"));

        var profiles = await reloaded.UserProfileManager.ListProfilesAsync();
        Assert.DoesNotContain(profiles, p => string.Equals(p.Username, "Seller", StringComparison.OrdinalIgnoreCase));
        var elena = Assert.Single(profiles, p => string.Equals(p.Username, "ElenaPower", StringComparison.Ordinal));
        Assert.Equal("S-1-5-21-5555-6666-7777-1042", elena.Sid);
        Assert.False(elena.IsLoaded);
        Assert.False(await reloaded.UserProfileManager.IsProfileLoadedAsync("ElenaPower"));
    }
}
