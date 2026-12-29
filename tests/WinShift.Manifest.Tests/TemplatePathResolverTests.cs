using WinShift.Core.Abstractions.Models;
using WinShift.Core.Manifests;
using WinShift.Core.Platform.Sandbox;

namespace WinShift.Manifest.Tests;

public sealed class TemplatePathResolverTests
{
    private static (InMemoryEnvironmentProvider Env, InMemoryFileSystem Fs, TemplatePathResolver Resolver) CreateFixture()
    {
        var env = new InMemoryEnvironmentProvider(currentUser: "Alice", machineName: "TEST-PC");
        var fs = new InMemoryFileSystem();
        var resolver = new TemplatePathResolver(env, fs);
        return (env, fs, resolver);
    }

    [Theory]
    [InlineData(@"%USERPROFILE%\.gemini\config", @"C:\Users\Alice\.gemini\config")]
    [InlineData(@"%APPDATA%\Windhawk\settings.json", @"C:\Users\Alice\AppData\Roaming\Windhawk\settings.json")]
    [InlineData(@"%LOCALAPPDATA%\Google\Chrome\User Data", @"C:\Users\Alice\AppData\Local\Google\Chrome\User Data")]
    [InlineData(@"%PROGRAMDATA%\Windhawk\Engine\Mods", @"C:\ProgramData\Windhawk\Engine\Mods")]
    [InlineData(@"%PROGRAMFILES%\Windhawk\windhawk.exe", @"C:\Program Files\Windhawk\windhawk.exe")]
    [InlineData(@"%PROGRAMFILES(X86)%\Steam\config", @"C:\Program Files (x86)\Steam\config")]
    [InlineData(@"%SYSTEMROOT%\System32", @"C:\Windows\System32")]
    [InlineData(@"%WINDIR%\Temp", @"C:\Windows\Temp")]
    [InlineData(@"%SYSTEMDRIVE%\ProgramData\Windhawk", @"C:\ProgramData\Windhawk")]
    public void ResolvePathTemplate_ExpandsKnownWindowsEnvVarsViaProvider(string template, string expected)
    {
        var (_, _, resolver) = CreateFixture();

        var resolved = resolver.ResolvePathTemplate(template);

        Assert.Equal(expected, resolved, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void ResolvePathTemplate_WithUserProfileOverride_DerivesAllUserScopedVars()
    {
        var (_, _, resolver) = CreateFixture();
        const string overrideProfile = @"D:\Profiles\Buyer";

        Assert.Equal(@"D:\Profiles\Buyer\.gemini", resolver.ResolvePathTemplate(@"%USERPROFILE%\.gemini", overrideProfile));
        Assert.Equal(@"D:\Profiles\Buyer\AppData\Roaming\Code", resolver.ResolvePathTemplate(@"%APPDATA%\Code", overrideProfile));
        Assert.Equal(@"D:\Profiles\Buyer\AppData\Local\Brave", resolver.ResolvePathTemplate(@"%LOCALAPPDATA%\Brave", overrideProfile));
        Assert.Equal(@"D:\Profiles\Buyer\AppData\Local\Temp\x", resolver.ResolvePathTemplate(@"%TEMP%\x", overrideProfile));
        Assert.Equal(@"D:\Profiles\Buyer\AppData\Local\Temp\y", resolver.ResolvePathTemplate(@"%TMP%\y", overrideProfile));
        Assert.Equal(@"D:\Profiles\Buyer\tag", resolver.ResolvePathTemplate(@"%HOMEDRIVE%%HOMEPATH%\tag", overrideProfile));
        Assert.Equal(@"C:\ProgramData\Buyer\info", resolver.ResolvePathTemplate(@"%PROGRAMDATA%\%USERNAME%\info", overrideProfile));
    }

    [Theory]
    [InlineData(@"%USERPROFILE%\..\OtherUser\secret.txt")]
    [InlineData(@"C:\Users\Alice\..\..\Windows\System32")]
    [InlineData(@"%NON_EXISTENT_WINSHIFT_VAR%\config.json")]
    [InlineData(@"\\?\C:\Windows\System32")]
    [InlineData(@"\\.\PhysicalDrive0")]
    [InlineData(@"C:\Users\Alice\CON\file.txt")]
    [InlineData(@"C:\Users\Alice\NUL.txt")]
    [InlineData(@"C:\Users\Alice\bad<name>\file.txt")]
    [InlineData(@"C:\Users\Alice\trailing \file.txt")]
    [InlineData("C:\\Users\\Alice\\bad\x01char")]
    public void ResolvePathTemplate_RejectsUnsafeTemplatesWithInvalidArgumentsExitCode(string badTemplate)
    {
        var (_, _, resolver) = CreateFixture();

        var ex = Assert.Throws<WinShiftException>(() => resolver.ResolvePathTemplate(badTemplate));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, ex.ExitCode);
    }

    [Fact]
    public void ResolvePathTemplate_RejectsTraversalInjectedViaEnvVar()
    {
        var (env, _, resolver) = CreateFixture();
        env.SetEnvironmentVariable("EVILDIR", @"C:\Users\Alice\..\Bob");

        var ex = Assert.Throws<WinShiftException>(() => resolver.ResolvePathTemplate(@"%EVILDIR%\secret.json"));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, ex.ExitCode);
    }

    [Fact]
    public void ResolvePathTemplate_PreservesValidWildcardTemplatesWithoutNormalizerFailure()
    {
        var (_, _, resolver) = CreateFixture();

        var glob1 = resolver.ResolvePathTemplate(@"%APPDATA%\Antigravity*\User\settings.json");
        var glob2 = resolver.ResolvePathTemplate(@"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\*\Login Data*");

        Assert.Equal(@"C:\Users\Alice\AppData\Roaming\Antigravity*\User\settings.json", glob1);
        Assert.Equal(@"C:\Users\Alice\AppData\Local\BraveSoftware\Brave-Browser\User Data\*\Login Data*", glob2);
        Assert.True(TemplatePathResolver.ContainsWildcards(glob1));
        Assert.False(TemplatePathResolver.ContainsWildcards(@"C:\ProgramData\Windhawk"));
    }

    [Fact]
    public async Task ExpandExistingPaths_SupportsLiteralAndGlobFilesAndDirectoriesSafely()
    {
        var (_, fs, resolver) = CreateFixture();

        await fs.WriteAllTextAsync(@"C:\Users\Alice\AppData\Roaming\Antigravity\User\settings.json", "{}");
        await fs.WriteAllTextAsync(@"C:\Users\Alice\AppData\Roaming\Antigravity IDE\User\settings.json", "{}");
        fs.CreateDirectory(@"C:\Users\Alice\AppData\Roaming\Antigravity\User\snippets");
        await fs.WriteAllTextAsync(@"C:\Users\Alice\AppData\Local\EpicGamesLauncher\Saved\webcache_4430\cookies", "x");
        await fs.WriteAllTextAsync(@"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Login Data", "a");
        await fs.WriteAllTextAsync(@"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Profile 1\Login Data For Account", "b");

        var settingsMatches = resolver.ExpandExistingPaths(@"C:\Users\Alice\AppData\Roaming\Antigravity*\User\settings.json");
        Assert.Equal(2, settingsMatches.Count);
        Assert.All(settingsMatches, m => Assert.False(m.IsDirectory));

        var snippetsMatches = resolver.ExpandExistingPaths(@"C:\Users\Alice\AppData\Roaming\Antigravity*\User\snippets");
        Assert.Single(snippetsMatches);
        Assert.True(snippetsMatches[0].IsDirectory);

        var webcacheMatches = resolver.ExpandExistingPaths(@"C:\Users\Alice\AppData\Local\EpicGamesLauncher\Saved\webcache*");
        Assert.Single(webcacheMatches);
        Assert.True(webcacheMatches[0].IsDirectory);

        var loginMatches = resolver.ExpandExistingPaths(@"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\*\Login Data*");
        Assert.Equal(2, loginMatches.Count);

        var missingMatches = resolver.ExpandExistingPaths(@"C:\NonExistentRoot\*\file.json");
        Assert.Empty(missingMatches);
    }

    [Fact]
    public async Task ExpandExistingPaths_SupportsRecursiveDoubleStarGlobs()
    {
        var (_, fs, resolver) = CreateFixture();

        await fs.WriteAllTextAsync(@"C:\Data\top.json", "1");
        await fs.WriteAllTextAsync(@"C:\Data\a\mid.json", "2");
        await fs.WriteAllTextAsync(@"C:\Data\a\b\deep.json", "3");
        await fs.WriteAllTextAsync(@"C:\Data\a\b\ignore.txt", "4");

        var matches = resolver.ExpandExistingPaths(@"C:\Data\**\*.json");

        Assert.Equal(3, matches.Count);
        Assert.Contains(matches, m => m.Path.Equals(@"C:\Data\top.json", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(matches, m => m.Path.Equals(@"C:\Data\a\mid.json", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(matches, m => m.Path.Equals(@"C:\Data\a\b\deep.json", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void IsExcluded_MatchesRelativeDoubleStarFilenameAndAbsolutePatterns()
    {
        var (_, _, resolver) = CreateFixture();
        string[] patterns = [@"*\SymbolCache\**", @"**\*.pdb", @"Cache\**", "*.tmp"];

        Assert.True(resolver.IsExcluded(@"C:\ProgramData\Windhawk\Engine\ModsWritable", @"C:\ProgramData\Windhawk\Engine\ModsWritable\mod1\SymbolCache\abc.bin", patterns));
        Assert.True(resolver.IsExcluded(@"C:\ProgramData\Windhawk\Engine\ModsWritable", @"C:\ProgramData\Windhawk\Engine\ModsWritable\mod1\foo.pdb", patterns));
        Assert.True(resolver.IsExcluded(@"C:\App", @"C:\App\Sub\Cache\data_0", patterns));
        Assert.True(resolver.IsExcluded(@"C:\App", @"C:\App\scratch.tmp", patterns));
        Assert.False(resolver.IsExcluded(@"C:\ProgramData\Windhawk\Engine\ModsWritable", @"C:\ProgramData\Windhawk\Engine\ModsWritable\mod1\settings.json", patterns));
        Assert.False(resolver.IsExcluded(@"C:\App", @"C:\App\file.txt", null));
        Assert.False(resolver.IsExcluded(@"C:\App", @"D:\Other\file.txt", patterns));
        Assert.True(resolver.IsExcluded(@"C:\App", @"C:\App\Cache", patterns));
        Assert.True(resolver.IsExcluded(@"C:\App", @"C:\App\secret.log", [@"C:\App\*.log"]));
    }

    [Fact]
    public async Task ResolveAndExpand_SupportsUncWildcardsTrailingDoubleStarAndSingleTargets()
    {
        var (_, fs, resolver) = CreateFixture();

        var uncResolved = resolver.ResolvePathTemplate(@"\\nas\backup\**\*.yaml");
        Assert.Equal(@"\\NAS\backup\**\*.yaml", uncResolved);

        await fs.WriteAllTextAsync(@"\\NAS\backup\sub\one.yaml", "id: one");
        var uncMatches = resolver.ExpandExistingPaths(uncResolved);
        Assert.Single(uncMatches);
        Assert.False(uncMatches[0].IsDirectory);

        await fs.WriteAllTextAsync(@"C:\Tree\a\b.txt", "hello");
        var allMatches = resolver.ExpandExistingPaths(@"C:\Tree\**");
        Assert.Contains(allMatches, m => m.IsDirectory && m.Path.Equals(@"C:\Tree\a", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(allMatches, m => !m.IsDirectory && m.Path.Equals(@"C:\Tree\a\b.txt", StringComparison.OrdinalIgnoreCase));

        var singleFile = resolver.ExpandExistingPaths(@"C:\Tree\a\b.txt");
        Assert.Single(singleFile);
        Assert.False(singleFile[0].IsDirectory);

        var singleDir = resolver.ExpandExistingPaths(@"C:\Tree\a");
        Assert.Single(singleDir);
        Assert.True(singleDir[0].IsDirectory);

        Assert.Empty(resolver.ExpandExistingPaths(@"C:\Tree\does-not-exist.txt"));
        Assert.Empty(resolver.ExpandExistingPaths(@"Z:\MissingDrive\*.txt"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(@"C:\Users\..\Admin")]
    [InlineData(@"Relative\Profile")]
    public void ResolvePathTemplate_InvalidUserProfileOverride_ThrowsInvalidArguments(string badOverride)
    {
        var (_, _, resolver) = CreateFixture();

        var ex = Assert.Throws<WinShiftException>(() =>
            resolver.ResolvePathTemplate(@"%USERPROFILE%\config.json", badOverride));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, ex.ExitCode);
    }

    [Theory]
    [InlineData(@"\\*\share\*.txt")]
    [InlineData(@"relative\*.txt")]
    [InlineData(@"C:\Dir\bad<*\file.txt")]
    [InlineData(@"C:\Dir\trailing*.\file.txt")]
    [InlineData(" C:\\Users\\Alice\\file.txt")]
    [InlineData(@"C:\Dir\CON\*.txt")]
    public void ResolvePathTemplate_RejectsMalformedWildcardRootsAndSegments(string badWildcard)
    {
        var (_, _, resolver) = CreateFixture();

        var ex = Assert.Throws<WinShiftException>(() => resolver.ResolvePathTemplate(badWildcard));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, ex.ExitCode);
    }

    [Fact]
    public void ExpandExistingPaths_RejectsInvalidNonWildcardPath()
    {
        var (_, _, resolver) = CreateFixture();

        var ex = Assert.Throws<WinShiftException>(() => resolver.ExpandExistingPaths(@"relative\path.txt"));
        Assert.Equal(WinShiftExitCode.InvalidArgumentsOrSchema, ex.ExitCode);
    }

    [Fact]
    public void ResolvePathTemplate_FallsBackToTypedEnvironmentProviderPropertiesWhenMapReturnsNull()
    {
        var fs = new InMemoryFileSystem();
        var resolver = new TemplatePathResolver(new PropertyOnlyEnvironmentProvider(), fs);

        Assert.Equal(@"C:\Users\FallbackUser\a", resolver.ResolvePathTemplate(@"%USERPROFILE%\a"));
        Assert.Equal(@"C:\Users\FallbackUser\AppData\Roaming\a", resolver.ResolvePathTemplate(@"%APPDATA%\a"));
        Assert.Equal(@"C:\Users\FallbackUser\AppData\Local\a", resolver.ResolvePathTemplate(@"%LOCALAPPDATA%\a"));
        Assert.Equal(@"C:\ProgramData\a", resolver.ResolvePathTemplate(@"%PROGRAMDATA%\a"));
        Assert.Equal(@"C:\Program Files\a", resolver.ResolvePathTemplate(@"%PROGRAMFILES%\a"));
        Assert.Equal(@"C:\Program Files (x86)\a", resolver.ResolvePathTemplate(@"%PROGRAMFILES(X86)%\a"));
        Assert.Equal(@"C:\Windows\a", resolver.ResolvePathTemplate(@"%SYSTEMROOT%\a"));
        Assert.Equal(@"C:\a", resolver.ResolvePathTemplate(@"%SYSTEMDRIVE%\a"));
        Assert.Equal(@"C:\FallbackUser\FALLBACK-PC", resolver.ResolvePathTemplate(@"C:\%USERNAME%\%COMPUTERNAME%"));
    }

    private sealed class PropertyOnlyEnvironmentProvider : WinShift.Core.Abstractions.Platform.IEnvironmentProvider
    {
        public string MachineName => "FALLBACK-PC";
        public string OsVersion => "Windows 11";
        public string CurrentUserName => "FallbackUser";
        public string CurrentUserSid => "S-1-5-21-1-2-3-1001";
        public string UserProfilePath => @"C:\Users\FallbackUser";
        public string AppDataPath => @"C:\Users\FallbackUser\AppData\Roaming";
        public string LocalAppDataPath => @"C:\Users\FallbackUser\AppData\Local";
        public string ProgramDataPath => @"C:\ProgramData";
        public string ProgramFilesPath => @"C:\Program Files";
        public string ProgramFilesX86Path => @"C:\Program Files (x86)";
        public string SystemRootPath => @"C:\Windows";
        public string SystemDrive => "C:";
        public string? GetEnvironmentVariable(string name) => null;
        public string ExpandEnvironmentVariables(string template) => template;
    }
}
