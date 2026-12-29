using WinShift.Core.Abstractions.Platform;
using WinShift.Core.Abstractions.Services;
using WinShift.Core.Audit;
using WinShift.Core.Backup;
using WinShift.Core.Discovery;
using WinShift.Core.Manifests;
using WinShift.Core.Platform.Sandbox;
using WinShift.Core.Platform.Windows;
using WinShift.Core.Planning;
using WinShift.Core.Security;

namespace WinShift.Core.Execution;

/// <summary>
/// Composition root wiring all <c>WinShift.Core</c> services against either a
/// <see cref="FileBackedSandboxPlatform"/> (for <c>--sandbox-root</c> / headless tests)
/// or native <see cref="WindowsPlatform"/> (on Windows 10/11).
/// </summary>
public sealed class WinShiftEngine : IDisposable
{
    private readonly IDisposable? _ownedPlatform;

    public WinShiftEngine(IPlatformServices platform, bool enableHostManifestSource = true, IDisposable? ownedPlatform = null)
    {
        Platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _ownedPlatform = ownedPlatform;

        LogRedactor = new LogRedactor();
        ChecksumService = new Sha256ChecksumService(platform.FileSystem);
        CryptoProvider = new CryptoProvider();
        ConfirmationTokenService = new ConfirmationTokenService(platform.Clock);
        SafetyGate = new BackupFirstSafetyGate(
            platform.FileSystem,
            platform.VolumeProvider,
            ChecksumService,
            CryptoProvider,
            LogRedactor,
            platform.EnvironmentProvider);

        var manifestSourceFs = enableHostManifestSource
            ? new HostOrVirtualManifestFileSystem(platform.FileSystem)
            : platform.FileSystem;
        ManifestEngine = new ManifestEngine(platform, validator: null, manifestSourceFileSystem: manifestSourceFs);

        ScannerService = new ScannerService(platform, ManifestEngine);
        BackupService = new BackupService(
            platform,
            CryptoProvider,
            ChecksumService,
            ConfirmationTokenService,
            LogRedactor,
            ScannerService);
        VerifyService = new VerifyService(
            platform,
            CryptoProvider,
            ChecksumService,
            SafetyGate,
            LogRedactor);

        DefaultHiveInjector = new DefaultHiveInjector(platform, LogRedactor);
        WindhawkSanitizer = new WindhawkSanitizer(platform, LogRedactor);
        PrivacyAuditor = new PrivacyAuditor(platform, LogRedactor, ChecksumService, ManifestEngine);
        AuditReportRenderer = new AuditReportRenderer(platform.FileSystem, ChecksumService, LogRedactor);

        MigrationPlanner = new MigrationPlanner(
            platform,
            CryptoProvider,
            VerifyService,
            ConfirmationTokenService,
            LogRedactor,
            ManifestEngine);
        MigrationExecutor = new MigrationExecutor(
            platform,
            CryptoProvider,
            VerifyService,
            ChecksumService,
            ConfirmationTokenService,
            LogRedactor,
            ManifestEngine);

        RevertPlanner = new RevertPlanner(
            platform,
            CryptoProvider,
            VerifyService,
            ConfirmationTokenService,
            LogRedactor,
            ManifestEngine);
        RevertExecutor = new RevertExecutor(
            platform,
            CryptoProvider,
            VerifyService,
            ChecksumService,
            ConfirmationTokenService,
            LogRedactor,
            ManifestEngine);

        ResalePlanner = new ResalePlanner(
            platform,
            SafetyGate,
            ScannerService,
            ConfirmationTokenService);
        ResaleExecutor = new ResaleExecutor(
            platform,
            ResalePlanner,
            ManifestEngine,
            DefaultHiveInjector,
            WindhawkSanitizer,
            PrivacyAuditor,
            AuditReportRenderer,
            ConfirmationTokenService,
            LogRedactor);
    }

    public IPlatformServices Platform { get; }
    public ILogRedactor LogRedactor { get; }
    public ISha256ChecksumService ChecksumService { get; }
    public ICryptoProvider CryptoProvider { get; }
    public IConfirmationTokenService ConfirmationTokenService { get; }
    public ISafetyGate SafetyGate { get; }
    public IManifestEngine ManifestEngine { get; }
    public IScannerService ScannerService { get; }
    public IBackupService BackupService { get; }
    public IVerifyService VerifyService { get; }
    public IDefaultHiveInjector DefaultHiveInjector { get; }
    public IWindhawkSanitizer WindhawkSanitizer { get; }
    public IPrivacyAuditor PrivacyAuditor { get; }
    public IAuditReportRenderer AuditReportRenderer { get; }
    public IMigrationPlanner MigrationPlanner { get; }
    public IMigrationExecutor MigrationExecutor { get; }
    public IRevertPlanner RevertPlanner { get; }
    public IRevertExecutor RevertExecutor { get; }
    public IResalePlanner ResalePlanner { get; }
    public IResaleExecutor ResaleExecutor { get; }

    public static WinShiftEngine Create(string? sandboxRoot = null)
    {
        if (!string.IsNullOrWhiteSpace(sandboxRoot))
        {
            var sandbox = new FileBackedSandboxPlatform(sandboxRoot);
            return new WinShiftEngine(sandbox, enableHostManifestSource: true, ownedPlatform: sandbox);
        }

        if (OperatingSystem.IsWindows())
        {
            var windows = new WindowsPlatform();
            return new WinShiftEngine(windows, enableHostManifestSource: true, ownedPlatform: windows);
        }

        throw new PlatformNotSupportedException(
            "Native host execution requires Windows 10/11. Pass '--sandbox-root <dir>' (or WINSHIFT_SANDBOX_ROOT) to run against an isolated sandbox on non-Windows hosts.");
    }

    public void Dispose()
    {
        _ownedPlatform?.Dispose();
    }
}
