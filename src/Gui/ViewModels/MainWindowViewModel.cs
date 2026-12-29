using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using WinShift.Core.Abstractions.Models;
using WinShift.Core.Execution;
using WinShift.Core.Updates;
using WinShift.Gui.Services;

namespace WinShift.Gui.ViewModels;

public sealed class ScanItemDisplayViewModel
{
    public ScanItemDisplayViewModel(string ecosystem, string title, string detail, string categoryLabel, string sizeLabel)
    {
        Ecosystem = ecosystem;
        Title = title;
        Detail = detail;
        CategoryLabel = categoryLabel;
        SizeLabel = sizeLabel;
    }

    public string Ecosystem { get; }
    public string Title { get; }
    public string Detail { get; }
    public string CategoryLabel { get; }
    public string SizeLabel { get; }
}

public sealed partial class ResaleAppItemViewModel : ObservableObject
{
    private readonly Action<ResaleAppItemViewModel, string, string> _onPolicyChanged;
    private string _selectedPolicy;
    private bool _suppressCallback;

    [ObservableProperty]
    private bool _isVisibleInFilter = true;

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
        ? "Legata al PC (DPAPI)"
        : (App.ContainsPersonalData ? "Dati Personali" : "Portabile");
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
/// Thin MVVM presentation ViewModel for WinShift's user-friendly dark desktop wizard.
/// Contains zero business, cryptographic, filesystem, or registry logic — delegates exclusively to <see cref="WinShiftEngine"/>.
/// </summary>
public sealed partial class MainWindowViewModel : ObservableObject, IDisposable
{
    private readonly WinShiftEngine _engine;
    private readonly IUacElevator _uacElevator;
    private readonly IUpdateService _updateService;
    private readonly bool _ownsUpdateService;
    private readonly Action? _onRequestClose;
    private readonly string? _manifestsDir;
    private UpdateCheckResult? _latestUpdate;
    private ResaleAppItemViewModel? _pendingKeepIntactItem;
    private string _pendingKeepIntactPreviousPolicy = nameof(ResalePolicyChoice.KeepClean);
    private bool _disposed;

    public MainWindowViewModel(
        WinShiftEngine engine,
        string? manifestsDir = null,
        IUacElevator? uacElevator = null,
        IUpdateService? updateService = null,
        Action? onRequestClose = null)
    {
        _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        _manifestsDir = manifestsDir;
        _uacElevator = uacElevator ?? new WindowsUacElevator();
        if (updateService is not null)
        {
            _updateService = updateService;
            _ownsUpdateService = false;
        }
        else
        {
            _updateService = new GitHubUpdateService();
            _ownsUpdateService = true;
        }

        _onRequestClose = onRequestClose;
        CurrentVersionBadge = $"v{_updateService.GetCurrentVersion()}";

        RefreshPrivilegeIndicator();
        UpdateStepIndicator();
        AppendLog($"WinShift {CurrentVersionBadge} avviato in modalità sicura (sola lettura / dry-run di default).");
    }

    // Auto-update state
    [ObservableProperty]
    private string _currentVersionBadge = "v0.1.0";

    [ObservableProperty]
    private bool _isUpdateBannerVisible;

    [ObservableProperty]
    private string _updateBannerText = string.Empty;

    [ObservableProperty]
    private bool _canApplyUpdate;

    [ObservableProperty]
    private string _updateStatusText = string.Empty;

    // Navigation: -1 = Dedicated Scan Screen, 0 = Snapshot & Revert, 1 = Personal Clone, 2 = Resale Handover
    [ObservableProperty]
    private int _selectedModeIndex = -1;

    [ObservableProperty]
    private int _currentStepNumber = 1;

    [ObservableProperty]
    private string _stepIndicatorText = "Scansione PC — Panoramica";

    // Collapsible overlays: Integrated Tutorial & Technical Log Drawer
    [ObservableProperty]
    private bool _isTutorialVisible;

    [ObservableProperty]
    private bool _isLogPanelVisible;

    public bool IsScanScreenVisible => SelectedModeIndex == -1;
    public bool IsSnapshotRevertVisible => SelectedModeIndex == 0;
    public bool IsPersonalCloneVisible => SelectedModeIndex == 1;
    public bool IsResaleHandoverVisible => SelectedModeIndex == 2;

    public string TutorialButtonText => IsTutorialVisible ? "Chiudi Guida" : "? Guida & Tutorial";
    public string LogButtonText => IsLogPanelVisible ? "Nascondi Log" : $"Log Tecnico ({ActivityLog.Count})";

    partial void OnSelectedModeIndexChanged(int value)
    {
        OnPropertyChanged(nameof(IsScanScreenVisible));
        OnPropertyChanged(nameof(IsSnapshotRevertVisible));
        OnPropertyChanged(nameof(IsPersonalCloneVisible));
        OnPropertyChanged(nameof(IsResaleHandoverVisible));
    }

    partial void OnIsTutorialVisibleChanged(bool value) => OnPropertyChanged(nameof(TutorialButtonText));
    partial void OnIsLogPanelVisibleChanged(bool value) => OnPropertyChanged(nameof(LogButtonText));

    // UAC indicator
    [ObservableProperty]
    private bool _isElevated;

    [ObservableProperty]
    private string _privilegeBadgeText = "Standard User (asInvoker)";

    [ObservableProperty]
    private string _elevationBannerText = "Scansione, verifica e simulazioni (Dry-Run) girano senza privilegi Amministratore. L'elevazione UAC serve solo per applicare modifiche di sistema.";

    // Scan screen state
    [ObservableProperty]
    private bool _hasScanned;

    [ObservableProperty]
    private string _scanStatusText = "Premi 'Scansiona PC' per analizzare app, impostazioni e dati in sola lettura (nessuna modifica al PC).";

    [ObservableProperty]
    private string _scanMachineSummaryText = "Nessuna scansione eseguita";

    [ObservableProperty]
    private string _portableCountText = "0";

    [ObservableProperty]
    private string _portableSizeText = "0 B";

    [ObservableProperty]
    private string _dpapiCountText = "0";

    [ObservableProperty]
    private string _dpapiSizeText = "0 B";

    [ObservableProperty]
    private string _personalCountText = "0";

    [ObservableProperty]
    private string _personalSizeText = "0 B";

    [ObservableProperty]
    private int _scanCategoryTabIndex; // 0 = All, 1 = Portable, 2 = DPAPI, 3 = Personal

    public bool IsScanTabAll => ScanCategoryTabIndex == 0;
    public bool IsScanTabPortable => ScanCategoryTabIndex == 1;
    public bool IsScanTabDpapi => ScanCategoryTabIndex == 2;
    public bool IsScanTabPersonal => ScanCategoryTabIndex == 3;

    partial void OnScanCategoryTabIndexChanged(int value)
    {
        OnPropertyChanged(nameof(IsScanTabAll));
        OnPropertyChanged(nameof(IsScanTabPortable));
        OnPropertyChanged(nameof(IsScanTabDpapi));
        OnPropertyChanged(nameof(IsScanTabPersonal));
        RefreshDisplayedScanItems();
    }

    public ObservableCollection<string> DetectedEcosystems { get; } = [];
    public ObservableCollection<string> DpapiNotices { get; } = [];
    public ObservableCollection<ScanItemDisplayViewModel> DisplayedScanItems { get; } = [];
    private readonly List<ScanItemDisplayViewModel> _allScanItems = [];

    // Backup state
    [ObservableProperty]
    private string _backupOutputPath = @"E:\WinShift\Snapshot";

    [ObservableProperty]
    private string _backupPassphrase = string.Empty;

    [ObservableProperty]
    private bool _backupCreateTier2RestorePoint;

    [ObservableProperty]
    private string _backupStatusText = "Esegui prima una simulazione (Dry-Run) per vedere cosa verrà salvato.";

    // Revert state
    [ObservableProperty]
    private string _revertSourcePath = @"E:\WinShift\Snapshot";

    [ObservableProperty]
    private string _revertPassphrase = string.Empty;

    [ObservableProperty]
    private string _revertComponents = string.Empty;

    [ObservableProperty]
    private string _revertStatusText = "Inserisci la cartella di un backup verificato e avvia la simulazione.";

    // Migrate state
    [ObservableProperty]
    private string _migrateSourcePath = @"E:\WinShift\PersonalClone";

    [ObservableProperty]
    private string _migratePassphrase = string.Empty;

    [ObservableProperty]
    private string _migrateStatusText = "Simula la migrazione per vedere cosa si trasferisce automaticamente e dove rifare il login.";

    public ObservableCollection<string> MigrateDpapiChecklist { get; } = [];

    // Resale Safety Gate state
    [ObservableProperty]
    private string _safetyGateBackupPath = @"E:\WinShift\Snapshot";

    [ObservableProperty]
    private bool _isSafetyGatePassed;

    [ObservableProperty]
    private string _safetyGateStatusBadge = "BLOCKED (Non verificato)";

    public ObservableCollection<string> SafetyGateViolations { get; } = [];

    // 3-State App Checklist & Search & KeepIntact Dialog
    public ObservableCollection<ResaleAppItemViewModel> AppChecklist { get; } = [];

    [ObservableProperty]
    private string _appSearchQuery = string.Empty;

    [ObservableProperty]
    private string _appChecklistSummaryText = "Esegui la scansione per visualizzare le app installate.";

    partial void OnAppSearchQueryChanged(string value) => ApplyAppFilter();

    [ObservableProperty]
    private bool _isKeepIntactDialogVisible;

    [ObservableProperty]
    private string _keepIntactDialogMessage = "Conferma che questa applicazione non contiene account personali, sessioni o dati sensibili.";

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
    private string _resaleStatusText = "Passo 1: verifica il backup esterno nel Safety Gate per sbloccare la preparazione vendita.";

    // Diff & Confirmation Token panel (clean summary in main view; verbose operations in Technical Log)
    [ObservableProperty]
    private string _activePlanModeLabel = "Nessuna simulazione attiva";

    [ObservableProperty]
    private string _planSummaryText = "Avvia una simulazione (Dry-Run) in una delle modalità per ottenere il riepilogo e il codice di conferma.";

    [ObservableProperty]
    private string _estimatedBytesText = "0 B";

    [ObservableProperty]
    private string _computedConfirmationToken = string.Empty;

    [ObservableProperty]
    private string _enteredConfirmationToken = string.Empty;

    [ObservableProperty]
    private string _tokenCopyButtonText = "Copia Token";

    public bool HasConfirmationToken => !string.IsNullOrWhiteSpace(ComputedConfirmationToken);
    public bool HasPlanWarnings => PlanWarnings.Count > 0;

    public ObservableCollection<string> PlannedOperations { get; } = [];
    public ObservableCollection<string> PlanWarnings { get; } = [];
    public ObservableCollection<string> ActivityLog { get; } = [];

    // Privacy Audit Viewer
    [ObservableProperty]
    private string _auditVerdictBadge = "Non eseguito";

    [ObservableProperty]
    private string _auditSummaryText = "Esegui la Verifica Privacy per controllare che non ci siano tracce personali residue.";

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

    partial void OnComputedConfirmationTokenChanged(string value)
    {
        TokenCopyButtonText = "Copia Token";
        OnPropertyChanged(nameof(HasConfirmationToken));
        NotifyApplyButtonsChanged();
    }

    partial void OnEnteredConfirmationTokenChanged(string value) => NotifyApplyButtonsChanged();
    partial void OnIsSafetyGatePassedChanged(bool value) => NotifyApplyButtonsChanged();

    public void MarkTokenCopied()
    {
        TokenCopyButtonText = "Copiato!";
        AppendLog("Confirmation Token copiato negli appunti.");
    }

    private void NotifyApplyButtonsChanged()
    {
        OnPropertyChanged(nameof(IsConfirmationTokenMatched));
        OnPropertyChanged(nameof(CanApplyBackup));
        OnPropertyChanged(nameof(CanApplyRevert));
        OnPropertyChanged(nameof(CanApplyMigrate));
        OnPropertyChanged(nameof(CanApplyResale));
    }

    [RelayCommand]
    private void ToggleTutorial() => IsTutorialVisible = !IsTutorialVisible;

    [RelayCommand]
    private void ToggleLogPanel() => IsLogPanelVisible = !IsLogPanelVisible;

    [RelayCommand]
    private void ClearLog()
    {
        ActivityLog.Clear();
        OnPropertyChanged(nameof(LogButtonText));
    }

    [RelayCommand]
    private void SelectScanScreen()
    {
        SelectedModeIndex = -1;
        CurrentStepNumber = 1;
        UpdateStepIndicator();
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
    private void SelectScanCategory(string? tabIndex)
    {
        if (int.TryParse(tabIndex, NumberStyles.Integer, CultureInfo.InvariantCulture, out var idx))
        {
            ScanCategoryTabIndex = Math.Clamp(idx, 0, 3);
        }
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
        AppendLog($"UAC: {msg}");
        RefreshPrivilegeIndicator();
    }

    [RelayCommand]
    private async Task RunScanAsync()
    {
        try
        {
            ScanStatusText = "Scansione in corso (sola lettura)...";
            AppendLog("Avvio scansione di sistema read-only...");
            var result = await _engine.ScannerService.ScanAsync(new ScanRequest(manifestsDirectory: _manifestsDir));

            HasScanned = true;
            PortableCountText = result.Summary.PortableCount.ToString(CultureInfo.InvariantCulture);
            PortableSizeText = FormatBytes(result.Summary.PortableBytes);
            DpapiCountText = result.Summary.DpapiCount.ToString(CultureInfo.InvariantCulture);
            DpapiSizeText = FormatBytes(result.Summary.DpapiBytes);
            PersonalCountText = result.Summary.PersonalCount.ToString(CultureInfo.InvariantCulture);
            PersonalSizeText = FormatBytes(result.Summary.PersonalBytes);

            ScanMachineSummaryText = $"{result.MachineName} ({result.CurrentUser}) — {result.DetectedApps.Count} app rilevate, {result.DetectedManifestIds.Count} ecosistemi";
            ScanStatusText = $"Scansione completata: {result.DetectedApps.Count} app e {result.DetectedManifestIds.Count} ecosistemi rilevati.";

            DetectedEcosystems.Clear();
            foreach (var manifestId in result.DetectedManifestIds.OrderBy(static m => m, StringComparer.OrdinalIgnoreCase))
            {
                DetectedEcosystems.Add(manifestId);
            }

            DpapiNotices.Clear();
            foreach (var notice in result.DpapiNotices)
            {
                DpapiNotices.Add($"{notice.ManifestId}: {notice.RecommendedAction}");
            }

            _allScanItems.Clear();
            foreach (var item in result.Items.Where(static i => i.Exists))
            {
                var catLabel = item.Classification switch
                {
                    DataClassification.Portable => "Portabile",
                    DataClassification.Dpapi => "DPAPI",
                    _ => "Personale"
                };
                var friendlyTitle = string.IsNullOrWhiteSpace(item.AppId)
                    ? $"{item.ManifestId} — {item.RuleId}"
                    : $"{item.AppId} ({item.RuleId})";
                _allScanItems.Add(new ScanItemDisplayViewModel(
                    item.ManifestId,
                    friendlyTitle,
                    item.TargetPath,
                    catLabel,
                    FormatBytes(item.EstimatedBytes)));
            }

            RefreshDisplayedScanItems();

            AppChecklist.Clear();
            foreach (var app in result.DetectedApps.OrderBy(static a => a.Id, StringComparer.OrdinalIgnoreCase))
            {
                AppChecklist.Add(new ResaleAppItemViewModel(app, OnAppPolicyChanged));
            }

            ApplyAppFilter();
            AppendLog($"Scansione completata su {result.MachineName}: {result.DetectedApps.Count} app, Portable={result.Summary.PortableCount}, DPAPI={result.Summary.DpapiCount}, Personal={result.Summary.PersonalCount}.");
        }
        catch (Exception ex)
        {
            var redacted = _engine.LogRedactor.Redact(ex.Message);
            ScanStatusText = "Scansione non riuscita. Apri 'Log Tecnico' per i dettagli.";
            AppendLog($"[ERRORE Scan] {redacted}");
        }
    }

    [RelayCommand]
    private async Task DryRunBackupAsync()
    {
        try
        {
            BackupStatusText = "Calcolo simulazione backup in corso...";
            AppendLog($"Avvio simulazione Dry-Run Backup verso '{BackupOutputPath}'...");
            var req = new BackupRequest(
                outputDirectory: BackupOutputPath,
                mode: BackupKind.CombinedSnapshotAndClone,
                manifestsDirectory: _manifestsDir,
                createTier2RestorePoint: BackupCreateTier2RestorePoint);

            var plan = await _engine.BackupService.PlanBackupAsync(req);
            PopulateDiffPanel(plan, "Backup Cifrato");
            BackupStatusText = $"Simulazione pronta: {plan.Operations.Count} elementi ({FormatBytes(plan.TotalEstimatedBytes)}). Copia il Confirmation Token qui sotto per abilitare 'Esegui Backup'.";
            AppendLog($"Dry-Run Backup pronto: {plan.Operations.Count} operazioni, {plan.TotalEstimatedBytes:N0} B.");
        }
        catch (Exception ex)
        {
            var redacted = _engine.LogRedactor.Redact(ex.Message);
            BackupStatusText = "Errore nella simulazione backup. Apri 'Log Tecnico' per i dettagli.";
            AppendLog($"[ERRORE DryRunBackup] {redacted}");
        }
    }

    [RelayCommand]
    private async Task ApplyBackupAsync()
    {
        var passBytes = Encoding.UTF8.GetBytes(BackupPassphrase ?? string.Empty);
        try
        {
            BackupStatusText = "Creazione backup cifrato in corso...";
            var req = new BackupRequest(
                outputDirectory: BackupOutputPath,
                mode: BackupKind.CombinedSnapshotAndClone,
                manifestsDirectory: _manifestsDir,
                createTier2RestorePoint: BackupCreateTier2RestorePoint);

            var res = await _engine.BackupService.ExecuteBackupAsync(req, passBytes, EnteredConfirmationToken, dryRun: false);
            BackupStatusText = res.Succeeded
                ? $"Backup completato con successo in '{res.OutputDirectory}'."
                : $"Backup bloccato: {res.ErrorMessage}";
            AppendLog(res.Succeeded
                ? $"Backup creato: {res.BundleFilePath}"
                : $"Backup bloccato ({res.ExitCode}): {res.ErrorMessage}");
        }
        catch (Exception ex)
        {
            var redacted = _engine.LogRedactor.Redact(ex.Message);
            BackupStatusText = "Backup non riuscito. Apri 'Log Tecnico' per i dettagli.";
            AppendLog($"[ERRORE ApplyBackup] {redacted}");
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
            RevertStatusText = "Simulazione ripristino in corso...";
            var comps = ParseCsv(RevertComponents);
            var req = new RevertRequest(RevertSourcePath, new RevertSelection(restoreAll: true, manifestIds: comps));
            var plan = await _engine.RevertPlanner.PlanRevertAsync(req, passBytes);
            PopulateDiffPanel(plan.Plan, "Ripristino Snapshot");
            RevertStatusText = $"Simulazione pronta ({plan.TargetComponents.Count} componenti). Inserisci il Confirmation Token per confermare.";
            AppendLog($"Dry-Run Revert pronto: {plan.TargetComponents.Count} componenti, {plan.Plan.Operations.Count} operazioni.");
        }
        catch (Exception ex)
        {
            var redacted = _engine.LogRedactor.Redact(ex.Message);
            RevertStatusText = "Errore nella simulazione ripristino. Apri 'Log Tecnico' per i dettagli.";
            AppendLog($"[ERRORE DryRunRevert] {redacted}");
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
            RevertStatusText = "Ripristino in corso...";
            var comps = ParseCsv(RevertComponents);
            var req = new RevertRequest(RevertSourcePath, new RevertSelection(restoreAll: true, manifestIds: comps));
            var res = await _engine.RevertExecutor.ApplyRevertAsync(req, passBytes, EnteredConfirmationToken, dryRun: false);
            RevertStatusText = res.Succeeded
                ? $"Ripristino completato: {res.FilesRestoredCount} file e {res.RegistryKeysRestoredCount} chiavi di registro ripristinate."
                : $"Ripristino bloccato: {res.ErrorMessage}";
            AppendLog(res.Succeeded
                ? $"Revert completato: {res.FilesRestoredCount} file, {res.RegistryKeysRestoredCount} chiavi."
                : $"Revert bloccato ({res.ExitCode}): {res.ErrorMessage}");
        }
        catch (Exception ex)
        {
            var redacted = _engine.LogRedactor.Redact(ex.Message);
            RevertStatusText = "Ripristino non riuscito. Apri 'Log Tecnico' per i dettagli.";
            AppendLog($"[ERRORE ApplyRevert] {redacted}");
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
            MigrateStatusText = "Analisi bundle di migrazione in corso...";
            var req = new MigrationRequest(MigrateSourcePath, manifestsDirectory: _manifestsDir);
            var plan = await _engine.MigrationPlanner.PlanMigrationAsync(req, passBytes);
            PopulateDiffPanel(plan.Plan, "Migrazione su Nuovo PC");

            MigrateDpapiChecklist.Clear();
            foreach (var item in plan.DpapiExclusions)
            {
                MigrateDpapiChecklist.Add($"{item.ManifestId}: {item.RecommendedAction}");
            }

            MigrateStatusText = $"Piano pronto: {plan.PortableItemsToRestore.Count} portabili, {plan.PersonalItemsToRestore.Count} personali, {plan.DpapiExclusions.Count} elementi DPAPI con guida re-login.";
            AppendLog($"Plan Migrate pronto: portable={plan.PortableItemsToRestore.Count}, personal={plan.PersonalItemsToRestore.Count}, dpapi={plan.DpapiExclusions.Count}.");
        }
        catch (Exception ex)
        {
            var redacted = _engine.LogRedactor.Redact(ex.Message);
            MigrateStatusText = "Errore nel piano di migrazione. Apri 'Log Tecnico' per i dettagli.";
            AppendLog($"[ERRORE PlanMigrate] {redacted}");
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
            MigrateStatusText = "Migrazione in corso...";
            var req = new MigrationRequest(MigrateSourcePath, manifestsDirectory: _manifestsDir);
            var res = await _engine.MigrationExecutor.ApplyMigrationAsync(req, passBytes, EnteredConfirmationToken, dryRun: false);
            MigrateStatusText = res.Succeeded
                ? $"Migrazione completata: {res.FilesRestoredCount} file ripristinati, {res.AppsInstalledCount} app installate."
                : $"Migrazione bloccata: {res.ErrorMessage}";
            AppendLog(res.Succeeded
                ? $"Migrazione completata: {res.FilesRestoredCount} file, {res.AppsInstalledCount} app."
                : $"Migrazione bloccata ({res.ExitCode}): {res.ErrorMessage}");
        }
        catch (Exception ex)
        {
            var redacted = _engine.LogRedactor.Redact(ex.Message);
            MigrateStatusText = "Migrazione non riuscita. Apri 'Log Tecnico' per i dettagli.";
            AppendLog($"[ERRORE ApplyMigrate] {redacted}");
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
            SafetyGateStatusBadge = gate.Passed ? "PASSED (Backup Esterno Verificato)" : "BLOCKED (Safety Gate Fallito)";

            SafetyGateViolations.Clear();
            foreach (var v in gate.Violations)
            {
                SafetyGateViolations.Add(v.Message);
            }

            ResaleStatusText = gate.Passed
                ? "Safety Gate superato! Ora puoi configurare le app e premere 'Simula Vendita (Dry-Run)'."
                : "Safety Gate bloccato: seleziona un backup completo verificato su disco esterno o NAS (non su C:).";
            AppendLog($"Safety Gate su '{SafetyGateBackupPath}': {(gate.Passed ? "PASSED" : $"BLOCKED ({gate.Violations.Count} violazioni)")}.");
        }
        catch (Exception ex)
        {
            var redacted = _engine.LogRedactor.Redact(ex.Message);
            IsSafetyGatePassed = false;
            SafetyGateStatusBadge = "BLOCKED (Errore)";
            SafetyGateViolations.Clear();
            SafetyGateViolations.Add(redacted);
            AppendLog($"[ERRORE SafetyGate] {redacted}");
        }
    }

    [RelayCommand]
    private async Task PlanResaleAsync()
    {
        try
        {
            ResaleStatusText = "Calcolo simulazione preparazione vendita...";
            var req = BuildResaleRequest();
            var plan = await _engine.ResalePlanner.PlanResaleAsync(req);

            IsSafetyGatePassed = plan.SafetyGate.Passed;
            SafetyGateStatusBadge = plan.SafetyGate.Passed ? "PASSED (Backup Esterno Verificato)" : "BLOCKED (Safety Gate Fallito)";
            SafetyGateViolations.Clear();
            foreach (var v in plan.SafetyGate.Violations)
            {
                SafetyGateViolations.Add(v.Message);
            }

            PopulateDiffPanel(plan.Plan, "Prepara PC per Vendita");
            ResaleStatusText = plan.SafetyGate.Passed
                ? $"Simulazione pronta per il nuovo account '{plan.NewAdminUsername}'. Controlla il riepilogo e conferma col Token."
                : "Operazione BLOCCATA dal Safety Gate: serve prima un backup esterno verificato.";
            AppendLog($"Plan Resale: gate={(plan.SafetyGate.Passed ? "PASSED" : "BLOCKED")}, ops={plan.Plan.Operations.Count}.");
        }
        catch (Exception ex)
        {
            var redacted = _engine.LogRedactor.Redact(ex.Message);
            ResaleStatusText = "Errore nella simulazione vendita. Apri 'Log Tecnico' per i dettagli.";
            AppendLog($"[ERRORE PlanResale] {redacted}");
        }
    }

    [RelayCommand]
    private async Task ApplyResaleAsync()
    {
        try
        {
            ResaleStatusText = "Preparazione PC per la vendita in corso...";
            var req = BuildResaleRequest();
            var res = await _engine.ResaleExecutor.ApplyResaleAsync(
                req,
                ReadOnlyMemory<char>.Empty,
                EnteredConfirmationToken,
                dryRun: false);

            ResaleStatusText = res.Succeeded
                ? "Preparazione vendita completata! Controlla il verdetto della Verifica Privacy qui sotto prima di consegnare il PC."
                : $"Operazione bloccata: {res.ErrorMessage}";
            AppendLog(res.Succeeded
                ? $"Resale completato (Phase1={res.Phase1Completed}, Phase2={res.Phase2Completed}, Deferred={res.Phase2Deferred})."
                : $"Resale bloccato ({res.ExitCode}): {res.ErrorMessage}");

            if (res.AuditReport is not null)
            {
                PopulateAuditPanel(res.AuditReport, res.AuditReportOutput);
            }
        }
        catch (Exception ex)
        {
            var redacted = _engine.LogRedactor.Redact(ex.Message);
            ResaleStatusText = "Preparazione vendita non riuscita. Apri 'Log Tecnico' per i dettagli.";
            AppendLog($"[ERRORE ApplyResale] {redacted}");
        }
    }

    [RelayCommand]
    private void ConfirmKeepIntactDialog()
    {
        if (_pendingKeepIntactItem is not null && KeepIntactDialogChecked)
        {
            _pendingKeepIntactItem.ConfirmedNoPersonalData = true;
            AppendLog($"Confermato 'KeepIntact' per '{_pendingKeepIntactItem.AppName}'.");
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
            AppendLog($"Annullato 'KeepIntact' per '{_pendingKeepIntactItem.AppName}' (ripristinato {_pendingKeepIntactPreviousPolicy}).");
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
            AuditVerdictBadge = "Verifica in corso...";
            AppendLog("Avvio Post-Sanitize Privacy Audit (17 vettori forensi)...");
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
            AppendLog($"Privacy Audit terminato: Verdict={report.Verdict}, Findings={report.Findings.Count}, Digest={report.ReportDigestSha256[..12]}...");
        }
        catch (Exception ex)
        {
            var redacted = _engine.LogRedactor.Redact(ex.Message);
            AuditVerdictBadge = "Errore";
            AuditSummaryText = "Errore durante la Verifica Privacy. Apri 'Log Tecnico' per i dettagli.";
            AuditFindings.Clear();
            AuditFindings.Add(redacted);
            AppendLog($"[ERRORE Audit] {redacted}");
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
        KeepIntactDialogMessage = $"'{item.AppName}' potrebbe contenere account personali o sessioni salvate. Conferma esplicitamente che non contiene dati privati prima di mantenerla intatta.";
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

    private void PopulateDiffPanel(DryRunPlan plan, string friendlyModeLabel)
    {
        ActivePlanModeLabel = friendlyModeLabel;
        EstimatedBytesText = FormatBytes(plan.TotalEstimatedBytes);
        ComputedConfirmationToken = plan.ConfirmationToken;
        EnteredConfirmationToken = string.Empty;
        PlanSummaryText = $"{friendlyModeLabel}: {plan.Operations.Count} operazioni pianificate ({FormatBytes(plan.TotalEstimatedBytes)}), {plan.Warnings.Count} avvisi. I dettagli completi sono disponibili in 'Log Tecnico'.";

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

        OnPropertyChanged(nameof(HasPlanWarnings));
    }

    private void PopulateAuditPanel(AuditReport report, AuditReportOutput? output)
    {
        AuditVerdictBadge = report.Verdict.ToString();
        AuditSummaryText = report.Findings.Count == 0
            ? "Nessuna traccia personale rilevata! Il PC è pronto per la consegna."
            : $"Rilevati {report.Findings.Count} elementi da verificare (esito: {report.Verdict}).";
        AuditReportDigest = report.ReportDigestSha256;
        AuditJsonPath = output?.JsonReportPath ?? string.Empty;
        AuditHtmlPath = output?.HtmlReportPath ?? string.Empty;

        AuditFindings.Clear();
        foreach (var f in report.Findings)
        {
            AuditFindings.Add($"[{f.Severity}] {f.Category}: {f.Location}");
        }
    }

    private void RefreshDisplayedScanItems()
    {
        DisplayedScanItems.Clear();
        foreach (var item in _allScanItems)
        {
            var include = ScanCategoryTabIndex switch
            {
                1 => string.Equals(item.CategoryLabel, "Portabile", StringComparison.Ordinal),
                2 => string.Equals(item.CategoryLabel, "DPAPI", StringComparison.Ordinal),
                3 => string.Equals(item.CategoryLabel, "Personale", StringComparison.Ordinal),
                _ => true
            };

            if (include)
            {
                DisplayedScanItems.Add(item);
            }
        }
    }

    private void ApplyAppFilter()
    {
        var query = AppSearchQuery?.Trim() ?? string.Empty;
        var visibleCount = 0;
        foreach (var app in AppChecklist)
        {
            var matches = string.IsNullOrEmpty(query)
                || app.AppName.Contains(query, StringComparison.OrdinalIgnoreCase)
                || app.AppId.Contains(query, StringComparison.OrdinalIgnoreCase)
                || app.DataBadge.Contains(query, StringComparison.OrdinalIgnoreCase);
            app.IsVisibleInFilter = matches;
            if (matches)
            {
                visibleCount++;
            }
        }

        AppChecklistSummaryText = AppChecklist.Count == 0
            ? "Esegui 'Scansiona PC' per caricare le app installate."
            : (string.IsNullOrEmpty(query)
                ? $"{AppChecklist.Count} app rilevate. Scegli per ciascuna cosa fare in caso di vendita."
                : $"Visualizzate {visibleCount} di {AppChecklist.Count} app per \"{query}\".");
    }

    private void AppendLog(string message)
    {
        var timestamp = DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        ActivityLog.Insert(0, $"[{timestamp}] {message}");
        while (ActivityLog.Count > 200)
        {
            ActivityLog.RemoveAt(ActivityLog.Count - 1);
        }

        OnPropertyChanged(nameof(LogButtonText));
    }

    private void RefreshPrivilegeIndicator()
    {
        IsElevated = _engine.Platform.PrivilegeChecker.IsElevated();
        PrivilegeBadgeText = IsElevated ? "Administrator (Elevated)" : "Standard User (asInvoker)";
    }

    private void UpdateStepIndicator()
    {
        StepIndicatorText = SelectedModeIndex switch
        {
            -1 => "Scansione PC — Panoramica & Classificazione Dati",
            0 => $"Modalità 1: Backup Totale & Ripristino — Passo {CurrentStepNumber} di 3",
            1 => $"Modalità 2: Clona su Nuovo PC — Passo {CurrentStepNumber} di 3",
            _ => $"Modalità 3: Prepara PC per Vendita — Passo {CurrentStepNumber} di 3"
        };
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes <= 0)
        {
            return "0 B";
        }

        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double value = bytes;
        var unitIndex = 0;
        while (value >= 1024.0 && unitIndex < units.Length - 1)
        {
            value /= 1024.0;
            unitIndex++;
        }

        return unitIndex == 0
            ? $"{bytes:N0} B"
            : $"{value:0.##} {units[unitIndex]}";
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

    public Task CheckForUpdatesSilentAsync() => CheckForUpdatesCoreAsync(silentIfUpToDate: true);

    [RelayCommand]
    private Task CheckForUpdatesAsync() => CheckForUpdatesCoreAsync(silentIfUpToDate: false);

    private async Task CheckForUpdatesCoreAsync(bool silentIfUpToDate)
    {
        try
        {
            if (!silentIfUpToDate)
            {
                UpdateStatusText = "Controllo aggiornamenti su GitHub...";
                AppendLog("Controllo aggiornamenti su GitHub Releases...");
            }

            var result = await _updateService.CheckForUpdatesAsync();
            _latestUpdate = result;

            if (result.IsUpdateAvailable && !string.IsNullOrWhiteSpace(result.LatestVersion))
            {
                IsUpdateBannerVisible = true;
                CanApplyUpdate = !string.IsNullOrWhiteSpace(result.ZipDownloadUrl) && !string.IsNullOrWhiteSpace(result.ChecksumsUrl);
                UpdateBannerText = $"Nuova versione disponibile: v{result.LatestVersion} (attuale: v{result.CurrentVersion}).";
                UpdateStatusText = CanApplyUpdate
                    ? "Premi 'Aggiorna Ora' per scaricare, verificare SHA-256 e installare automaticamente."
                    : "Apri GitHub Releases per scaricare l'aggiornamento.";
                AppendLog($"Aggiornamento disponibile: v{result.LatestVersion} ({result.ReleaseUrl}).");
            }
            else if (!silentIfUpToDate)
            {
                IsUpdateBannerVisible = true;
                CanApplyUpdate = false;
                UpdateBannerText = string.IsNullOrWhiteSpace(result.ErrorMessage)
                    ? $"WinShift è già aggiornato all'ultima versione (v{result.CurrentVersion})."
                    : result.ErrorMessage;
                UpdateStatusText = string.Empty;
                AppendLog(UpdateBannerText);
            }
        }
        catch (Exception ex)
        {
            if (!silentIfUpToDate)
            {
                var redacted = _engine.LogRedactor.Redact(ex.Message);
                IsUpdateBannerVisible = true;
                CanApplyUpdate = false;
                UpdateBannerText = "Impossibile verificare aggiornamenti in questo momento.";
                AppendLog($"[ERRORE UpdateCheck] {redacted}");
            }
        }
    }

    [RelayCommand]
    private async Task ApplyUpdateAsync()
    {
        if (_latestUpdate is null || !_latestUpdate.IsUpdateAvailable)
        {
            return;
        }

        try
        {
            CanApplyUpdate = false;
            UpdateStatusText = $"Download e verifica SHA-256 di v{_latestUpdate.LatestVersion} in corso...";
            AppendLog($"Avvio download e verifica SHA-256 per v{_latestUpdate.LatestVersion}...");

            var res = await _updateService.DownloadVerifyAndApplyUpdateAsync(
                _latestUpdate,
                AppContext.BaseDirectory,
                relaunchGuiAfterUpdate: true);

            UpdateStatusText = res.Message;
            AppendLog($"Update: {res.Message}");

            if (res.Succeeded && res.RestartScheduled)
            {
                _onRequestClose?.Invoke();
            }
            else if (!res.Succeeded)
            {
                CanApplyUpdate = true;
            }
        }
        catch (Exception ex)
        {
            CanApplyUpdate = true;
            var redacted = _engine.LogRedactor.Redact(ex.Message);
            UpdateStatusText = "Aggiornamento non riuscito. Apri 'Log Tecnico' per i dettagli.";
            AppendLog($"[ERRORE ApplyUpdate] {redacted}");
        }
    }

    [RelayCommand]
    private void DismissUpdateBanner() => IsUpdateBannerVisible = false;

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_ownsUpdateService && _updateService is IDisposable disposableUpdate)
        {
            disposableUpdate.Dispose();
        }

        _engine.Dispose();
    }
}
