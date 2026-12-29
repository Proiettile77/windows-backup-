using WinShift.Core.Abstractions.Models;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Core.Tests.SandboxTests;

public sealed class WindowsPathNormalizerTests
{
    [Theory]
    [InlineData(@"C:\ProgramData\Windhawk\engine.ini", @"C:\ProgramData\Windhawk\engine.ini")]
    [InlineData("c:/programdata/windhawk/engine.ini", @"C:\programdata\windhawk\engine.ini")]
    [InlineData("c:/", @"C:\")]
    [InlineData(@"C:\ProgramData\", @"C:\ProgramData")]
    [InlineData(@"C:\a\.\b\..\c", @"C:\a\c")]
    [InlineData(@"C:\\ProgramData//Windhawk\\engine.ini", @"C:\ProgramData\Windhawk\engine.ini")]
    [InlineData(@"C:\Users\Marco\.gemini\skills\s\SKILL.md", @"C:\Users\Marco\.gemini\skills\s\SKILL.md")]
    public void Normalize_DrivePaths_NormalizesSlashesAndDriveCase(string input, string expected)
    {
        var actual = WindowsPathNormalizer.Normalize(input);
        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData(@"\\NAS\backup\bundle.wshift", @"\\NAS\backup\bundle.wshift")]
    [InlineData("//nas/backup/bundle.wshift", @"\\NAS\backup\bundle.wshift")]
    [InlineData("//nas/backup/", @"\\NAS\backup")]
    [InlineData(@"\\NAS\backup\sub\..\bundle.wshift", @"\\NAS\backup\bundle.wshift")]
    public void Normalize_UncPaths_NormalizesSlashesAndServerCase(string input, string expected)
    {
        var actual = WindowsPathNormalizer.Normalize(input);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void AreEqual_IsCaseInsensitiveAcrossSlashesAndCase()
    {
        Assert.True(WindowsPathNormalizer.AreEqual(
            @"C:\ProgramData\Windhawk\engine.ini",
            "c:/programdata/windhawk/ENGINE.INI"));

        Assert.True(WindowsPathNormalizer.AreEqual(
            @"\\NAS\backup\bundle.wshift",
            "//nas/backup/BUNDLE.WSHIFT"));

        Assert.False(WindowsPathNormalizer.AreEqual(
            @"C:\ProgramData\Windhawk\engine.ini",
            @"D:\ProgramData\Windhawk\engine.ini"));
    }

    [Theory]
    [InlineData(@"C:\..\etc\passwd")]
    [InlineData(@"C:\Users\..\..\etc\passwd")]
    [InlineData("C:/a/b/../../../x")]
    [InlineData(@"\\NAS\backup\..\secret")]
    [InlineData("//nas/backup/a/../../escape")]
    public void Normalize_RejectsTraversalEscapingVolumeOrShareRoot(string maliciousPath)
    {
        Assert.False(WindowsPathNormalizer.TryNormalize(maliciousPath, out _, out var error));
        Assert.NotNull(error);
        Assert.Throws<ArgumentException>(() => WindowsPathNormalizer.Normalize(maliciousPath));
    }

    [Theory]
    [InlineData("C:relative")]
    [InlineData(@"c:foo\bar")]
    [InlineData("C:")]
    [InlineData("/etc/passwd")]
    [InlineData(@"\Windows\System32")]
    [InlineData(@"relative\path.txt")]
    [InlineData("")]
    [InlineData("   ")]
    public void Normalize_RejectsDriveRelativeAndRootlessPaths(string badPath)
    {
        Assert.False(WindowsPathNormalizer.TryNormalize(badPath, out _, out _));
        Assert.Throws<ArgumentException>(() => WindowsPathNormalizer.Normalize(badPath));
    }

    [Theory]
    [InlineData("C:\\Users\\Alice\0\\file.txt")]
    [InlineData("C:\\Users\\Alice\r\n\\file.txt")]
    [InlineData("C:\\Users\\Alice\t\\file.txt")]
    [InlineData("C:\\Users\\Alice\x1F\\file.txt")]
    [InlineData("C:\\Users\\Alice\x7F\\file.txt")]
    [InlineData("\\\\NAS\\backup\\bad\0.wshift")]
    public void Normalize_RejectsNullBytesAndControlCharacters(string badPath)
    {
        Assert.False(WindowsPathNormalizer.TryNormalize(badPath, out _, out _));
    }

    [Theory]
    [InlineData(@"\\?\C:\Windows\win.ini")]
    [InlineData("//?/C:/Windows/win.ini")]
    [InlineData(@"\\.\PhysicalDrive0")]
    [InlineData("//./pipe/test")]
    [InlineData(@"\??\C:\Windows")]
    public void Normalize_RejectsExtendedLengthAndDevicePrefixes(string devicePath)
    {
        Assert.False(WindowsPathNormalizer.TryNormalize(devicePath, out _, out _));
    }

    [Theory]
    [InlineData(@"C:\Users\Alice \a.txt")]
    [InlineData(@"C:\Users\Alice\a.txt.")]
    [InlineData(@"C:\Users\Alice\...")]
    [InlineData(@"C:\a\b:ads")]
    [InlineData(@"C:\a\b*c")]
    [InlineData(@"C:\a\b?c")]
    [InlineData(@"C:\Users\CON")]
    [InlineData(@"C:\Users\NUL.txt")]
    [InlineData(@"C:\Users\COM1")]
    [InlineData(@"C:\Users\LPT9.log")]
    [InlineData(@"\\")]
    [InlineData(@"\\NAS")]
    [InlineData(@"\\NAS\")]
    [InlineData(@"\\\NAS\backup")]
    [InlineData(@"\\.\share")]
    [InlineData(@"\\..\share")]
    [InlineData(@"\\NAS\..")]
    [InlineData(@" C:\Windows")]
    [InlineData(@"C:\Windows ")]
    public void Normalize_RejectsTrailingWhitespaceDotsIllegalCharsDosDevicesAndMalformedUnc(string invalidPath)
    {
        Assert.False(WindowsPathNormalizer.TryNormalize(invalidPath, out _, out _));
    }

    [Theory]
    [InlineData(@"C:\Users\Marco\.gemini\antigravity\brain\artifact.md")]
    [InlineData(@"C:\Users\Marco\.ssh\id_ed25519")]
    [InlineData(@"C:\Users\Marco\.gnupg\pubring.kbx")]
    [InlineData(@"C:\ProgramData\PhoneBox\config.json")]
    [InlineData(@"C:\Logs\console.log")]
    [InlineData(@"C:\Users\Marco\My Folder\report.v1.pdf")]
    public void Normalize_AllowsLegitimateDotfilesAndNonDeviceNames(string validPath)
    {
        Assert.True(WindowsPathNormalizer.TryNormalize(validPath, out var canonical, out var error), error);
        Assert.Equal(validPath, canonical);
    }

    [Fact]
    public void Helpers_ParentCombineContainedAndIsUnderDirectory_EnforceBoundaries()
    {
        Assert.Null(WindowsPathNormalizer.GetParent(@"C:\"));
        Assert.Null(WindowsPathNormalizer.GetParent(@"\\NAS\backup"));
        Assert.Equal(@"C:\", WindowsPathNormalizer.GetParent(@"C:\Users"));
        Assert.Equal(@"\\NAS\backup", WindowsPathNormalizer.GetParent(@"\\NAS\backup\bundle.wshift"));

        // Prefix collision defense: Alice2 is NOT under Alice!
        Assert.False(WindowsPathNormalizer.IsUnderDirectory(@"C:\Users\Alice2\file.txt", @"C:\Users\Alice"));
        Assert.True(WindowsPathNormalizer.IsUnderDirectory(@"C:\Users\Alice\sub\file.txt", @"C:\Users\Alice"));
        Assert.True(WindowsPathNormalizer.IsUnderDirectory(@"C:\Users\Alice", @"C:\"));

        Assert.Equal(@"C:\Users\Alice\docs\a.txt", WindowsPathNormalizer.CombineContained(@"C:\Users\Alice", @"docs\a.txt"));
        Assert.Throws<ArgumentException>(() => WindowsPathNormalizer.CombineContained(@"C:\Users\Alice", @"..\Bob\secret.txt"));
        Assert.Throws<ArgumentException>(() => WindowsPathNormalizer.Combine(@"C:\Users\Alice", @"D:\Other\file.txt"));
        Assert.Throws<ArgumentException>(() => WindowsPathNormalizer.Combine(@"C:\Users\Alice", @"\Windows\System32"));

        Assert.Equal(@"sub\file.txt", WindowsPathNormalizer.GetRelativePath(@"C:\Users\Alice", @"C:\Users\Alice\sub\file.txt"));
        Assert.Equal(".wshift", WindowsPathNormalizer.GetExtension(@"E:\Backups\bundle.wshift"));
        Assert.Equal('E', WindowsPathNormalizer.NormalizeDriveLetter("e:\\"));
        Assert.True(WindowsPathNormalizer.MatchesGlob(@"C:\ProgramData\Windhawk\Engine\Symbols\ntdll.pdb", @"C:\ProgramData\Windhawk\Engine\**\*.pdb"));
    }

    [Fact]
    public void SandboxVolumeMap_MapsDefaultAndAdditionalVolumesDeterministically()
    {
        var map = new SandboxVolumeMap();

        var cDef = map.ResolveDefinition(WindowsPathNormalizer.Parse(@"C:\Windows\win.ini"));
        Assert.Equal("C", cDef.HostFolderName);
        Assert.Equal(VolumeKind.SystemDrive, cDef.Kind);
        Assert.False(cDef.IsApprovedResaleBackupTarget);

        var dDef = map.ResolveDefinition(WindowsPathNormalizer.Parse(@"D:\Projects\app"));
        Assert.Equal("D", dDef.HostFolderName);
        Assert.Equal(VolumeKind.SecondaryFixed, dDef.Kind);
        Assert.True(dDef.IsApprovedResaleBackupTarget);

        var eDef = map.ResolveDefinition(WindowsPathNormalizer.Parse(@"E:\WinShift\snap"));
        Assert.Equal("E_External", eDef.HostFolderName);
        Assert.Equal(VolumeKind.ExternalRemovable, eDef.Kind);
        Assert.True(eDef.IsApprovedResaleBackupTarget);

        var nasDef = map.ResolveDefinition(WindowsPathNormalizer.Parse(@"\\NAS\backup\bundle.wshift"));
        Assert.Equal("NAS", nasDef.HostFolderName);
        Assert.Equal(VolumeKind.NetworkNas, nasDef.Kind);
        Assert.True(nasDef.IsApprovedResaleBackupTarget);

        var fDef = map.ResolveDefinition(WindowsPathNormalizer.Parse(@"F:\Extra\test.bin"));
        Assert.Equal("F_External", fDef.HostFolderName);
        Assert.Equal(VolumeKind.ExternalRemovable, fDef.Kind);

        var uncDef = map.ResolveDefinition(WindowsPathNormalizer.Parse(@"\\SRV\data\file.txt"));
        Assert.Equal("UNC_SRV_data", uncDef.HostFolderName);
        Assert.Equal(VolumeKind.NetworkNas, uncDef.Kind);

        Assert.True(map.TryMapFolderNameToCanonicalRoot("F_External", out var fRoot));
        Assert.Equal(@"F:\", fRoot);
        Assert.True(map.TryMapFolderNameToCanonicalRoot("UNC_SRV_data", out var uncRoot));
        Assert.Equal(@"\\SRV\data", uncRoot);
    }

    [Theory]
    [InlineData(@"C:\Users\Alice\CON .txt")]
    [InlineData(@"C:\Users\Alice\NUL   .json")]
    [InlineData(@"C:\Users\Alice\PRN  .log")]
    [InlineData(@"C:\Users\Alice\AUX .cfg")]
    [InlineData(@"C:\Users\Alice\COM1 .txt")]
    [InlineData(@"C:\Users\Alice\LPT9   .dat")]
    [InlineData("C:\\Users\\Alice\\COM\u00B9.txt")]
    [InlineData("C:\\Users\\Alice\\COM\u00B2")]
    [InlineData("C:\\Users\\Alice\\COM\u00B3 .log")]
    [InlineData("C:\\Users\\Alice\\LPT\u00B9.txt")]
    [InlineData("C:\\Users\\Alice\\LPT\u00B2")]
    [InlineData("C:\\Users\\Alice\\LPT\u00B3 .cfg")]
    public void Normalize_RejectsSpaceBeforeDotAndSuperscriptDosDeviceNames(string badDosPath)
    {
        Assert.False(WindowsPathNormalizer.TryNormalize(badDosPath, out _, out _));
        Assert.Throws<ArgumentException>(() => WindowsPathNormalizer.Normalize(badDosPath));
    }

    [Fact]
    public void SandboxVolumeMap_NormalizesDynamicUncHostFolderCaseInsensitively()
    {
        var map = new SandboxVolumeMap();

        var upper = map.ResolveDefinition(WindowsPathNormalizer.Parse(@"\\FILESERVER\MyShare\test.txt"));
        var lower = map.ResolveDefinition(WindowsPathNormalizer.Parse(@"\\fileserver\myshare\test.txt"));

        Assert.Equal(upper.HostFolderName, lower.HostFolderName, StringComparer.Ordinal);
        Assert.Equal(VolumeKind.NetworkNas, upper.Kind);
        Assert.True(upper.IsApprovedResaleBackupTarget);
    }

    [Theory]
    [InlineData(@"\\localhost\C$\WinShiftBackup")]
    [InlineData(@"\\LOCALHOST\c$\WinShiftBackup")]
    [InlineData(@"\\localhost\ADMIN$\Temp")]
    [InlineData(@"\\127.0.0.1\C$\WinShiftBackup")]
    [InlineData(@"\\127.42.99.1\c$\Backup")]
    [InlineData(@"\\127.0.0.1\admin$\Backup")]
    [InlineData(@"\\--1.ipv6-literal.net\C$\WinShiftBackup")]
    [InlineData(@"\\0-0-0-0-0-0-0-1.ipv6-literal.net\ADMIN$\Backup")]
    public void SandboxVolumeMap_ClassifiesLoopbackSystemAdminSharesAsSystemDriveNotApproved(string loopbackAdminSharePath)
    {
        var map = new SandboxVolumeMap();
        var def = map.ResolveDefinition(WindowsPathNormalizer.Parse(loopbackAdminSharePath));

        Assert.Equal(VolumeKind.SystemDrive, def.Kind);
        Assert.False(def.IsApprovedResaleBackupTarget);
    }

    [Fact]
    public void SandboxVolumeMap_ClassifiesLocalMachineAdminShareAsSystemDriveNotApproved()
    {
        var provider = new InMemoryVolumeProvider();

        var machineC = provider.GetVolumeInfo(@"\\WINSHIFT-SANDBOX\C$\Backups");
        Assert.Equal(VolumeKind.SystemDrive, machineC.Kind);
        Assert.False(machineC.IsApprovedResaleBackupTarget);

        var machineAdmin = provider.GetVolumeInfo(@"\\winshift-sandbox\admin$\Backups");
        Assert.Equal(VolumeKind.SystemDrive, machineAdmin.Kind);
        Assert.False(machineAdmin.IsApprovedResaleBackupTarget);

        // ::1 / [::1] contain ':' so normalizer rejects -> VolumeKind.Unknown & Approved=false (fail-closed)
        var ipv6Colon = provider.GetVolumeInfo(@"\\::1\C$\Backups");
        Assert.False(ipv6Colon.IsApprovedResaleBackupTarget);
        var ipv6Bracket = provider.GetVolumeInfo(@"\\[::1]\C$\Backups");
        Assert.False(ipv6Bracket.IsApprovedResaleBackupTarget);

        // Remote NAS share remains approved
        var remoteNas = provider.GetVolumeInfo(@"\\192.168.1.50\Backups\snap");
        Assert.Equal(VolumeKind.NetworkNas, remoteNas.Kind);
        Assert.True(remoteNas.IsApprovedResaleBackupTarget);
    }

    [Theory]
    [InlineData(@"\\--ffff-127.0.0.1.ipv6-literal.net\C$\WinShiftBackup")]
    [InlineData(@"\\--ffff-127.0.0.1.ipv6-literal.net\ADMIN$\Backup")]
    [InlineData(@"\\--ffff-127.0.0.2.ipv6-literal.net\C$\WinShiftBackup")]
    [InlineData(@"\\--ffff-7f00-1.ipv6-literal.net\C$\WinShiftBackup")]
    [InlineData(@"\\--ffff-7f00-2.ipv6-literal.net\ADMIN$\Backup")]
    [InlineData(@"\\--ffff-127.0.0.1s1.ipv6-literal.net\C$\WinShiftBackup")]
    [InlineData(@"\\0-0-0-0-0-ffff-127.0.0.1.ipv6-literal.net\ADMIN$\Backup")]
    public void SandboxVolumeMap_ClassifiesIpv4MappedIpv6LoopbackAdminSharesAsSystemDriveNotApproved(string mappedLoopbackPath)
    {
        var map = new SandboxVolumeMap();
        var def = map.ResolveDefinition(WindowsPathNormalizer.Parse(mappedLoopbackPath));

        Assert.Equal(VolumeKind.SystemDrive, def.Kind);
        Assert.False(def.IsApprovedResaleBackupTarget);
    }

    [Theory]
    [InlineData("::ffff:127.0.0.1", true)]
    [InlineData("[::ffff:127.0.0.1]", true)]
    [InlineData("::ffff:127.0.0.2", true)]
    [InlineData("::ffff:7f00:1", true)]
    [InlineData("::ffff:7f00:2", true)]
    [InlineData("--ffff-127.0.0.1.ipv6-literal.net", true)]
    [InlineData("--ffff-7f00-1.ipv6-literal.net", true)]
    [InlineData("--ffff-7f00-2.ipv6-literal.net", true)]
    [InlineData("::ffff:192.168.1.50", false)]
    [InlineData("[::ffff:192.168.1.50]", false)]
    [InlineData("--ffff-192.168.1.50.ipv6-literal.net", false)]
    [InlineData("--ffff-c0a8-132.ipv6-literal.net", false)]
    public void SandboxVolumeMap_IsLoopbackOrLocalMachineHost_DetectsIpv4MappedIpv6LoopbackOnly(
        string host,
        bool expectedLoopback)
    {
        Assert.Equal(expectedLoopback, SandboxVolumeMap.IsLoopbackOrLocalMachineHost(host));
    }

    [Theory]
    [InlineData(@"\\--ffff-192.168.1.50.ipv6-literal.net\C$\Backup")]
    [InlineData(@"\\--ffff-c0a8-132.ipv6-literal.net\C$\Backup")]
    public void SandboxVolumeMap_ClassifiesNonLoopbackIpv4MappedIpv6SharesAsNetworkNasApproved(string remoteMappedPath)
    {
        var map = new SandboxVolumeMap();
        var def = map.ResolveDefinition(WindowsPathNormalizer.Parse(remoteMappedPath));

        Assert.Equal(VolumeKind.NetworkNas, def.Kind);
        Assert.True(def.IsApprovedResaleBackupTarget);
    }

    [Theory]
    [InlineData(@"\\sub.localhost\C$\Backup")]
    [InlineData(@"\\backup.localhost\ADMIN$\Backup")]
    [InlineData(@"\\a.b.localhost\c$\Backup")]
    [InlineData(@"\\0.0.0.0\C$\Backup")]
    [InlineData(@"\\--.ipv6-literal.net\C$\Backup")]
    [InlineData(@"\\--ffff-0.0.0.0.ipv6-literal.net\C$\Backup")]
    public void SandboxVolumeMap_ClassifiesSubdomainLocalhostAndUnspecifiedAdminSharesAsSystemDriveNotApproved(
        string blockedAdminSharePath)
    {
        var map = new SandboxVolumeMap();
        var def = map.ResolveDefinition(WindowsPathNormalizer.Parse(blockedAdminSharePath));

        Assert.Equal(VolumeKind.SystemDrive, def.Kind);
        Assert.False(def.IsApprovedResaleBackupTarget);
    }

    [Theory]
    [InlineData("::1%1", true)]
    [InlineData("[::1%1]", true)]
    [InlineData("sub.localhost", true)]
    [InlineData("backup.localhost", true)]
    [InlineData("a.b.localhost", true)]
    [InlineData("0.0.0.0", true)]
    [InlineData("::", true)]
    [InlineData("[::]", true)]
    [InlineData("::ffff:0.0.0.0", true)]
    [InlineData("--.ipv6-literal.net", true)]
    [InlineData("--ffff-0.0.0.0.ipv6-literal.net", true)]
    [InlineData("notlocalhost", false)]
    [InlineData("localhost.example.com", false)]
    [InlineData("192.168.1.50", false)]
    [InlineData("10.0.0.5", false)]
    [InlineData("NAS", false)]
    public void SandboxVolumeMap_IsLoopbackOrLocalMachineHost_HandlesRfc6761SubdomainsIpv6ScopeIdAndUnspecifiedWithoutFalsePositives(
        string host,
        bool expectedLocal)
    {
        Assert.Equal(expectedLocal, SandboxVolumeMap.IsLoopbackOrLocalMachineHost(host));
    }

    [Theory]
    [InlineData(@"\\notlocalhost\C$\Backup")]
    [InlineData(@"\\localhost.example.com\C$\Backup")]
    [InlineData(@"\\192.168.1.50\C$\Backup")]
    [InlineData(@"\\10.0.0.5\C$\Backup")]
    [InlineData(@"\\NAS\backup\snap")]
    public void SandboxVolumeMap_AllowsNonLoopbackLookalikeAndRemoteNasShares(string remotePath)
    {
        var map = new SandboxVolumeMap();
        var def = map.ResolveDefinition(WindowsPathNormalizer.Parse(remotePath));

        Assert.Equal(VolumeKind.NetworkNas, def.Kind);
        Assert.True(def.IsApprovedResaleBackupTarget);
    }
}
