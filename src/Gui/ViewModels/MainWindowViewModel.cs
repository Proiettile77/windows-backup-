using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Execution;
using WinShift.Gui.Services;

namespace WinShift.Gui.ViewModels;

public sealed partial class ResaleAppItemViewModel : ObservableObject
{
    private readonly Action<ResaleAppItemViewModel, string, string> _onPolicyChanged;
    private string _selectedPolicy;
    private bool _suppressCallback;

    public ResaleAppItemViewModel(
        DetectedApp app,
        Action<ResaleAppItemViewModel, string, string> onPolicyChanged)
    {
        App = app ?? throw new ArgumentNullException(nameof(app));
        _onPolicyChanged = onPolicyChanged ?? throw new ArgumentNullException(nameof(onPolicyChanged));
        _selectedPolicy = app.RecommendedResaleAction.ToString();
        ConfirmedNoPersonalData = app.AllowKeepIntactWithoutWarning || !app.ContainsPersonalData;
    }

    public DetectedApp App { get; }
    public string AppId => App.Id;
    public string AppName => App.Name;
    public string SourceBadge => App.Source.ToString();
    public string DataBadge => App.ContainsDpapiSecrets
        ? "machine-bound-dpapi"
        : (App.ContainsPersonalData ? "personal-sensitive" : "portable");
    public string RowAutomationId => $"Checklist.AppRow.{App.Id}";
    public string SelectorAutomationId => $"Checklist.PolicySelector.{App.Id}";

    public IReadOnlyList<string> PolicyOptions { get; } =
    [
        nameof(ResalePolicyChoice.KeepClean),
        nameof(ResalePolicyChoice.UninstallCompletely),
        nameof(ResalePolicyChoice.KeepIntact)
    ];

    public bool ConfirmedNoPersonalData { get; set; }

    public string SelectedPolicy
    {
        get => _selectedPolicy;
        set
        {
            if (string.IsNullOrWhiteSpace(value) || string.Equals(_selectedPolicy, value, StringComparison.Ordinal))
            {
                return;
            }

            var previous = _selectedPolicy;
            SetProperty(ref _selectedPolicy, value);
            if (!_suppressCallback)
            {
                _onPolicyChanged(this, previous, value);
            }
        }
    }

    public void ForcePolicyWithoutCallback(string policy)
    {
        _suppressCallback = true;
        try
        {
            SetProperty(ref _selectedPolicy, policy, nameof(SelectedPolicy));
        }
        finally
        {
            _suppressCallback = false;
        }
    }

    public ResaleAppDecision ToDecision()
    {
        var parsed = Enum.TryParse<ResalePolicyChoice>(SelectedPolicy, ignoreCase: true, out var policy)
            ? policy
            : ResalePolicyChoice.KeepClean;
        return new ResaleAppDecision(App.Id, App.Name, parsed, ConfirmedNoPersonalData);
    }
}

/// <summary>
/// Thin MVVM presentation ViewModel for WinShift's 3-mode dark desktop wizard.
/// Contains zero business, cryptographic, filesystem, or registry logic — delegates exclusively to <see cref="WinShiftEngine"/>.
/// </summary>
public sealed partial class MainWindowViewModel : ObservableObject, IDisposable
{
    private readonly WinShiftEngine _engine;
    private readonly IUacElevator _uacElevator;
    private readonly string? _manifestsDir;
    private ResaleAppItemViewModel? _pendingKeepIntactItem;
    private string _pendingKeepIntactPreviousPolicy = nameof(ResalePolicyChoice.KeepClean);
    private bool _disposed;

    public MainWindowViewModel(WinShiftEngine engine, string? manifestsDir = null, IUacElevator? uacElevator = null)
    {
        _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        _manifestsDir = manifestsDir;
        _uacElevator = uacElevator ?? new WindowsUacElevator();

        RefreshPrivilegeIndicator();
        UpdateStepIndicator();
    }

    // Wizard navigation
    [ObservableProperty]
    private int _selectedModeIndex; // 0 = SnapshotRevert, 1 = PersonalClone, 2 = ResaleHandover

    [ObservableProperty]
    private int _currentStepNumber = 1;

    [ObservableProperty]
    private string _stepIndicatorText = "Mode 1: Full Snapshot & Revert — Step 1 of 3";

    // UAC indicator
    [ObservableProperty]
    private bool _isElevated;

    [ObservableProperty]
    private string _privilegeBadgeText = "Standard User (asInvoker)";

    [ObservableProperty]
    private string _elevationBannerText = "Scan, Verify, and Dry-Run run as Standard User (asInvoker). UAC elevation is requested only when applying system mutations.";

    // Scan state
    [ObservableProperty]
    private string _scanStatusText = "Ready to scan workstation.";

    [ObservableProperty]
    private string _portableCountText = "0";

    [ObservableProperty]
    private string _dpapiCountText = "0";

    [ObservableProperty]
    private string _personalCountText = "0";

    public ObservableCollection<string> DpapiNotices { get; } = [];

    // Backup state
    [ObservableProperty]
    private string _backupOutputPath = @"E:\WinShift\Snapshot";

    [ObservableProperty]
    private string _backupPassphrase = string.Empty;

    [ObservableProperty]
    private bool _backupCreateTier2RestorePoint;

    [ObservableProperty]
    private string _backupStatusText = "Dry-Run required before writing encrypted backup.";

    // Revert state
    [ObservableProperty]
    private string _revertSourcePath = @"E:\WinShift\Snapshot";

    [ObservableProperty]
    private string _revertPassphrase = string.Empty;

    [ObservableProperty]
    private string _revertComponents = string.Empty;

    [ObservableProperty]
    private string _revertStatusText = "Enter snapshot path and run Dry-Run preview first.";

    // Migrate state
    [ObservableProperty]
    private string _migrateSourcePath = @"E:\WinShift\PersonalClone";

    [ObservableProperty]
    private string _migratePassphrase = string.Empty;

    [ObservableProperty]
    private string _migrateStatusText = "Plan migration to inspect portable items and DPAPI re-login guidance.";

    public ObservableCollection<string> MigrateDpapiChecklist { get; } = [];

    // Resale Safety Gate state
    [ObservableProperty]
    private string _safetyGateBackupPath = @"E:\WinShift\Snapshot";

    [ObservableProperty]
    private bool _isSafetyGatePassed;

    [ObservableProperty]
    private string _safetyGateStatusBadge = "BLOCKED (Not Verified)";

    public ObservableCollection<string> SafetyGateViolations { get; } = [];

    // 3-State App Checklist & KeepIntact Dialog
    public ObservableCollection<ResaleAppItemViewModel> AppChecklist { get; } = [];

    [ObservableProperty]
    private bool _isKeepIntactDialogVisible;

    [ObservableProperty]
    private string _keepIntactDialogMessage = "Confirm that this application contains no personal accounts, sessions, or sensitive data.";

    [ObservableProperty]
    private bool _keepIntactDialogChecked;

    // Resale options
    [ObservableProperty]
    private string _resaleNewAdmin = "Owner";

    [ObservableProperty]
    private string _resaleSellerEmails = string.Empty;

    [ObservableProperty]
    private bool _resaleEnableSsdTrim = true;

    [ObservableProperty]
    private bool _resaleEnableCipherW;

    [ObservableProperty]
    private bool _resaleAckCipherW;

    [ObservableProperty]
    private bool _resalePurgeVss;

    [ObservableProperty]
    private bool _resaleAckVss;

    [ObservableProperty]
    private string _resaleStatusText = "Verify external backup Safety Gate before planning Resale Handover.";

    // Diff & Confirmation Token panel
    [ObservableProperty]
    private string _activePlanModeLabel = "None";

    [ObservableProperty]
    private string _estimatedBytesText = "0 B";

    [ObservableProperty]
    private string _computedConfirmationToken = string.Empty;

    [ObservableProperty]
    private string _enteredConfirmationToken = string.Empty;

    public ObservableCollection<string> PlannedOperations { get; } = [];
    public ObservableCollection<string> PlanWarnings { get; } = [];

    // Privacy Audit Viewer
    [ObservableProperty]
    private string _auditVerdictBadge = "Not Run";

    [ObservableProperty]
    private string _auditReportDigest = string.Empty;

    [ObservableProperty]
    private string _auditJsonPath = string.Empty;

    [ObservableProperty]
    private string _auditHtmlPath = string.Empty;

    public ObservableCollection<string> AuditFindings { get; } = [];

    public bool IsConfirmationTokenMatched =>
        !string.IsNullOrWhiteSpace(ComputedConfirmationToken)
        && string.Equals(ComputedConfirmationToken.Trim(), EnteredConfirmationToken.Trim(), StringComparison.OrdinalIgnoreCase);

    public bool CanApplyBackup => IsConfirmationTokenMatched;
    public bool CanApplyRevert => IsConfirmationTokenMatched;
    public bool CanApplyMigrate => IsConfirmationTokenMatched;
    public bool CanApplyResale => IsSafetyGatePassed && IsConfirmationTokenMatched;

    partial void OnComputedConfirmationTokenChanged(string value) => NotifyApplyButtonsChanged();
    partial void OnEnteredConfirmationTokenChanged(string value) => NotifyApplyButtonsChanged();
    partial void OnIsSafetyGatePassedChanged(bool value) => NotifyApplyButtonsChanged();

    private void NotifyApplyButtonsChanged()
    {
        OnPropertyChanged(nameof(IsConfirmationTokenMatched));
        OnPropertyChanged(nameof(CanApplyBackup));
        OnPropertyChanged(nameof(CanApplyRevert));
        OnPropertyChanged(nameof(CanApplyMigrate));
        OnPropertyChanged(nameof(CanApplyResale));
    }

    [RelayCommand]
    private void SelectSnapshotRevertMode()
    {
        SelectedModeIndex = 0;
        CurrentStepNumber = 1;
        UpdateStepIndicator();
    }

    [RelayCommand]
    private void SelectPersonalCloneMode()
    {
        SelectedModeIndex = 1;
        CurrentStepNumber = 1;
        UpdateStepIndicator();
    }

    [RelayCommand]
    private void SelectResaleHandoverMode()
    {
        SelectedModeIndex = 2;
        CurrentStepNumber = 1;
        UpdateStepIndicator();
    }

    [RelayCommand]
    private void NextStep()
    {
        if (CurrentStepNumber < 3)
        {
            CurrentStepNumber++;
            UpdateStepIndicator();
        }
    }

    [RelayCommand]
    private void PreviousStep()
    {
        if (CurrentStepNumber > 1)
        {
            CurrentStepNumber--;
            UpdateStepIndicator();
        }
    }

    [RelayCommand]
    private void RequestElevation()
    {
        _uacElevator.TryRelaunchElevated(out var msg);
        ElevationBannerText = msg;
        RefreshPrivilegeIndicator();
    }

    [RelayCommand]
    private async Task RunScanAsync()
    {
        try
        {
            ScanStatusText = "Scanning system and manifests...";
            var result = await _engine.ScannerService.ScanAsync(new ScanRequest(manifestsDirectory: _manifestsDir));

            PortableCountText = result.Summary.PortableCount.ToString(CultureInfo.InvariantCulture);
            DpapiCountText = result.Summary.DpapiCount.ToString(CultureInfo.InvariantCulture);
            PersonalCountText = result.Summary.PersonalCount.ToString(CultureInfo.InvariantCulture);
            ScanStatusText = $"Detected {result.DetectedManifestIds.Count} ecosystem(s), {result.DetectedApps.Count} app(s) on {result.MachineName}.";

            DpapiNotices.Clear();
            foreach (var notice in result.DpapiNotices)
            {
                DpapiNotices.Add($"[{notice.ManifestId}] {notice.TargetPath}: {notice.RecommendedAction}");
            }

            AppChecklist.Clear();
            foreach (var app in result.DetectedApps.OrderBy(static a => a.Id, StringComparer.OrdinalIgnoreCase))
            {
                AppChecklist.Add(new ResaleAppItemViewModel(app, OnAppPolicyChanged));
            }
        }
        catch (Exception ex)
        {
            ScanStatusText = $"Scan failed: {_engine.LogRedactor.Redact(ex.Message)}";
        }
    }

    [RelayCommand]
    private async Task DryRunBackupAsync()
    {
        try
        {
            var req = new BackupRequest(
                outputDirectory: BackupOutputPath,
                mode: BackupKind.CombinedSnapshotAndClone,
                manifestsDirectory: _manifestsDir,
                createTier2RestorePoint: BackupCreateTier2RestorePoint);

            var plan = await _engine.BackupService.PlanBackupAsync(req);
            PopulateDiffPanel(plan);
            BackupStatusText = $"Dry-Run ready ({plan.Operations.Count} operations). Enter confirmation token to enable Apply.";
        }
        catch (Exception ex)
        {
            BackupStatusText = $"Backup dry-run error: {_engine.LogRedactor.Redact(ex.Message)}";
        }
    }

    [RelayCommand]
    private async Task ApplyBackupAsync()
    {
        var passBytes = Encoding.UTF8.GetBytes(BackupPassphrase ?? string.Empty);
        try
        {
            var req = new BackupRequest(
                outputDirectory: BackupOutputPath,
                mode: BackupKind.CombinedSnapshotAndClone,
                manifestsDirectory: _manifestsDir,
                createTier2RestorePoint: BackupCreateTier2RestorePoint);

            var res = await _engine.BackupService.ExecuteBackupAsync(req, passBytes, EnteredConfirmationToken, dryRun: false);
            BackupStatusText = res.Succeeded
                ? $"Backup succeeded: {res.BundleFilePath}"
                : $"Backup blocked ({res.ExitCode}): {res.ErrorMessage}";
        }
        catch (Exception ex)
        {
            BackupStatusText = $"Backup failed: {_engine.LogRedactor.Redact(ex.Message)}";
        }
        finally
        {
            Array.Clear(passBytes);
        }
    }

    [RelayCommand]
    private async Task DryRunRevertAsync()
    {
        var passBytes = Encoding.UTF8.GetBytes(RevertPassphrase ?? string.Empty);
        try
        {
            var comps = ParseCsv(RevertComponents);
            var req = new RevertRequest(RevertSourcePath, new RevertSelection(restoreAll: true, manifestIds: comps));
            var plan = await _engine.RevertPlanner.PlanRevertAsync(req, passBytes);
            PopulateDiffPanel(plan.Plan);
            RevertStatusText = $"Revert Dry-Run ready ({plan.TargetComponents.Count} component(s)).";
        }
        catch (Exception ex)
        {
            RevertStatusText = $"Revert dry-run error: {_engine.LogRedactor.Redact(ex.Message)}";
        }
        finally
        {
            Array.Clear(passBytes);
        }
    }

    [RelayCommand]
    private async Task ApplyRevertAsync()
    {
        var passBytes = Encoding.UTF8.GetBytes(RevertPassphrase ?? string.Empty);
        try
        {
            var comps = ParseCsv(RevertComponents);
            var req = new RevertRequest(RevertSourcePath, new RevertSelection(restoreAll: true, manifestIds: comps));
            var res = await _engine.RevertExecutor.ApplyRevertAsync(req, passBytes, EnteredConfirmationToken, dryRun: false);
            RevertStatusText = res.Succeeded
                ? $"Revert completed: {res.FilesRestoredCount} files, {res.RegistryKeysRestoredCount} registry keys restored."
                : $"Revert blocked ({res.ExitCode}): {res.ErrorMessage}";
        }
        catch (Exception ex)
        {
            RevertStatusText = $"Revert failed: {_engine.LogRedactor.Redact(ex.Message)}";
        }
        finally
        {
            Array.Clear(passBytes);
        }
    }

    [RelayCommand]
    private async Task PlanMigrateAsync()
    {
        var passBytes = Encoding.UTF8.GetBytes(MigratePassphrase ?? string.Empty);
        try
        {
            var req = new MigrationRequest(MigrateSourcePath, manifestsDirectory: _manifestsDir);
            var plan = await _engine.MigrationPlanner.PlanMigrationAsync(req, passBytes);
            PopulateDiffPanel(plan.Plan);

            MigrateDpapiChecklist.Clear();
            foreach (var item in plan.DpapiExclusions)
            {
                MigrateDpapiChecklist.Add($"[{item.ManifestId}] {item.TargetPath} -> {item.RecommendedAction}");
            }

            MigrateStatusText = $"Migration plan ready: {plan.PortableItemsToRestore.Count} portable, {plan.PersonalItemsToRestore.Count} personal, {plan.DpapiExclusions.Count} DPAPI skipped with guidance.";
        }
        catch (Exception ex)
        {
            MigrateStatusText = $"Migration plan error: {_engine.LogRedactor.Redact(ex.Message)}";
        }
        finally
        {
            Array.Clear(passBytes);
        }
    }

    [RelayCommand]
    private async Task ApplyMigrateAsync()
    {
        var passBytes = Encoding.UTF8.GetBytes(MigratePassphrase ?? string.Empty);
        try
        {
            var req = new MigrationRequest(MigrateSourcePath, manifestsDirectory: _manifestsDir);
            var res = await _engine.MigrationExecutor.ApplyMigrationAsync(req, passBytes, EnteredConfirmationToken, dryRun: false);
            MigrateStatusText = res.Succeeded
                ? $"Migration succeeded: {res.FilesRestoredCount} files, {res.AppsInstalledCount} apps installed."
                : $"Migration blocked ({res.ExitCode}): {res.ErrorMessage}";
        }
        catch (Exception ex)
        {
            MigrateStatusText = $"Migration failed: {_engine.LogRedactor.Redact(ex.Message)}";
        }
        finally
        {
            Array.Clear(passBytes);
        }
    }

    [RelayCommand]
    private async Task VerifySafetyGateAsync()
    {
        try
        {
            var gate = await _engine.SafetyGate.EvaluateResaleGateAsync(SafetyGateBackupPath);
            IsSafetyGatePassed = gate.Passed;
            SafetyGateStatusBadge = gate.Passed ? "PASSED (Verified External Backup)" : "BLOCKED (Safety Gate Failed)";

            SafetyGateViolations.Clear();
            foreach (var v in gate.Violations)
            {
                SafetyGateViolations.Add($"[{v.Code}] {v.Message}");
            }
        }
        catch (Exception ex)
        {
            IsSafetyGatePassed = false;
            SafetyGateStatusBadge = "BLOCKED (Error)";
            SafetyGateViolations.Clear();
            SafetyGateViolations.Add(_engine.LogRedactor.Redact(ex.Message));
        }
    }

    [RelayCommand]
    private async Task PlanResaleAsync()
    {
        try
        {
            var req = BuildResaleRequest();
            var plan = await _engine.ResalePlanner.PlanResaleAsync(req);

            IsSafetyGatePassed = plan.SafetyGate.Passed;
            SafetyGateStatusBadge = plan.SafetyGate.Passed ? "PASSED (Verified External Backup)" : "BLOCKED (Safety Gate Failed)";
            SafetyGateViolations.Clear();
            foreach (var v in plan.SafetyGate.Violations)
            {
                SafetyGateViolations.Add($"[{v.Code}] {v.Message}");
            }

            PopulateDiffPanel(plan.Plan);
            ResaleStatusText = plan.SafetyGate.Passed
                ? $"Resale Dry-Run ready for buyer '{plan.NewAdminUsername}'."
                : "Resale BLOCKED by Hard Safety Gate.";
        }
        catch (Exception ex)
        {
            ResaleStatusText = $"Resale plan error: {_engine.LogRedactor.Redact(ex.Message)}";
        }
    }

    [RelayCommand]
    private async Task ApplyResaleAsync()
    {
        try
        {
            var req = BuildResaleRequest();
            var res = await _engine.ResaleExecutor.ApplyResaleAsync(
                req,
                ReadOnlyMemory<char>.Empty,
                EnteredConfirmationToken,
                dryRun: false);

            ResaleStatusText = res.Succeeded
                ? $"Resale completed (Phase1={res.Phase1Completed}, Phase2={res.Phase2Completed}, Deferred={res.Phase2Deferred})."
                : $"Resale blocked ({res.ExitCode}): {res.ErrorMessage}";

            if (res.AuditReport is not null)
            {
                PopulateAuditPanel(res.AuditReport, res.AuditReportOutput);
            }
        }
        catch (Exception ex)
        {
            ResaleStatusText = $"Resale failed: {_engine.LogRedactor.Redact(ex.Message)}";
        }
    }

    [RelayCommand]
    private void ConfirmKeepIntactDialog()
    {
        if (_pendingKeepIntactItem is not null && KeepIntactDialogChecked)
        {
            _pendingKeepIntactItem.ConfirmedNoPersonalData = true;
        }

        _pendingKeepIntactItem = null;
        KeepIntactDialogChecked = false;
        IsKeepIntactDialogVisible = false;
    }

    [RelayCommand]
    private void CancelKeepIntactDialog()
    {
        if (_pendingKeepIntactItem is not null)
        {
            _pendingKeepIntactItem.ConfirmedNoPersonalData = false;
            _pendingKeepIntactItem.ForcePolicyWithoutCallback(_pendingKeepIntactPreviousPolicy);
        }

        _pendingKeepIntactItem = null;
        KeepIntactDialogChecked = false;
        IsKeepIntactDialogVisible = false;
    }

    [RelayCommand]
    private async Task RunAuditAsync()
    {
        try
        {
            var emails = ParseCsv(ResaleSellerEmails);
            var auditDir = ResaleExecutor.DefaultAuditOutputDirectory;
            var req = new AuditRequest(
                sellerUsername: _engine.Platform.EnvironmentProvider.CurrentUserName,
                sellerSid: _engine.Platform.EnvironmentProvider.CurrentUserSid,
                sellerEmails: emails,
                manifestsDirectory: _manifestsDir,
                outputDirectory: auditDir);

            var report = await _engine.PrivacyAuditor.RunAuditAsync(req);
            var output = await _engine.AuditReportRenderer.WriteReportsAsync(report, auditDir);
            PopulateAuditPanel(report, output);
        }
        catch (Exception ex)
        {
            AuditVerdictBadge = "Error";
            AuditFindings.Clear();
            AuditFindings.Add(_engine.LogRedactor.Redact(ex.Message));
        }
    }

    private void OnAppPolicyChanged(ResaleAppItemViewModel item, string previousPolicy, string newPolicy)
    {
        if (!string.Equals(newPolicy, nameof(ResalePolicyChoice.KeepIntact), StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var requiresDialog = !item.App.AllowKeepIntactWithoutWarning && item.App.ContainsPersonalData;
        if (!requiresDialog)
        {
            item.ConfirmedNoPersonalData = true;
            return;
        }

        _pendingKeepIntactItem = item;
        _pendingKeepIntactPreviousPolicy = previousPolicy;
        item.ConfirmedNoPersonalData = false;
        KeepIntactDialogChecked = false;
        KeepIntactDialogMessage = $"'{item.AppName}' may contain personal accounts or session data. Confirm that it contains zero personal data before keeping it intact on Resale.";
        IsKeepIntactDialogVisible = true;
    }

    private ResaleRequest BuildResaleRequest()
    {
        var emails = ParseCsv(ResaleSellerEmails);
        var decisions = AppChecklist.Select(static a => a.ToDecision()).ToArray();
        return new ResaleRequest(
            verifiedBackupDirectory: SafetyGateBackupPath,
            newAdminUsername: string.IsNullOrWhiteSpace(ResaleNewAdmin) ? "Owner" : ResaleNewAdmin.Trim(),
            sellerEmails: emails,
            manifestsDirectory: _manifestsDir,
            appDecisions: decisions,
            enableSsdTrim: ResaleEnableSsdTrim,
            enableFreeSpaceWipeCipherW: ResaleEnableCipherW,
            acknowledgeCipherWSsdWearWarning: ResaleAckCipherW,
            purgeLocalVssShadows: ResalePurgeVss,
            acknowledgeLocalVssPurge: ResaleAckVss,
            runPostSanitizeAudit: true,
            auditOutputDirectory: ResaleExecutor.DefaultAuditOutputDirectory);
    }

    private void PopulateDiffPanel(DryRunPlan plan)
    {
        ActivePlanModeLabel = plan.Mode.ToString();
        EstimatedBytesText = $"{plan.TotalEstimatedBytes:N0} B";
        ComputedConfirmationToken = plan.ConfirmationToken;
        EnteredConfirmationToken = string.Empty;

        PlannedOperations.Clear();
        foreach (var op in plan.Operations)
        {
            PlannedOperations.Add($"[{op.Risk}] {op.Kind}: {op.Target} — {op.Description}");
        }

        PlanWarnings.Clear();
        foreach (var w in plan.Warnings)
        {
            PlanWarnings.Add(w);
        }
    }

    private void PopulateAuditPanel(AuditReport report, AuditReportOutput? output)
    {
        AuditVerdictBadge = report.Verdict.ToString();
        AuditReportDigest = report.ReportDigestSha256;
        AuditJsonPath = output?.JsonReportPath ?? string.Empty;
        AuditHtmlPath = output?.HtmlReportPath ?? string.Empty;

        AuditFindings.Clear();
        foreach (var f in report.Findings)
        {
            AuditFindings.Add($"[{f.Severity}] {f.Category} @ {f.Location}: {f.RedactedEvidence}");
        }
    }

    private void RefreshPrivilegeIndicator()
    {
        IsElevated = _engine.Platform.PrivilegeChecker.IsElevated();
        PrivilegeBadgeText = IsElevated ? "Administrator (Elevated)" : "Standard User (asInvoker)";
    }

    private void UpdateStepIndicator()
    {
        var modeName = SelectedModeIndex switch
        {
            0 => "Mode 1: Full Snapshot & Revert",
            1 => "Mode 2: Exact Personal Clone",
            _ => "Mode 3: Resale / Sanitized Handover"
        };
        StepIndicatorText = $"{modeName} — Step {CurrentStepNumber} of 3";
    }

    private static IReadOnlyList<string> ParseCsv(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return [];
        }

        return input.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(static s => !string.IsNullOrWhiteSpace(s))
            .ToArray();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _engine.Dispose();
    }
}
