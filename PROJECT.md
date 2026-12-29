# Project: WinShift

**Repository**: `/home/antigravity/Proiettile77/windows-backup-` (`Proiettile77/windows-backup-`)  
**Authoritative Request**: `/home/antigravity/Proiettile77/windows-backup-/.agents/teamwork/ORIGINAL_REQUEST.md`  
**Survey Evidence**:
- Repo, Toolchain & Empirical Stack Probe: `.agents/teamwork/explorer_survey_1/handoff.md`
- Complete Requirements & Feature Map: `.agents/teamwork/explorer_survey_2/handoff.md`
- Windows 10/11, DPAPI, Manifests, Crypto & Packaging Specs: `.agents/teamwork/spec_miner_survey_3/handoff.md`

---

## Architecture

**WinShift** is an open-source, Engine-First Windows 10/11 PC lifecycle application (MIT license) providing three coordinated, safe modes:
1. **Full Snapshot & Revert** — Versioned, authenticated encrypted backup of Windows optimizations (`HKLM`/`HKCU`, services, power plans, startup, scheduled tasks), Windhawk mods/configs, installed app inventory (`WinGet`, Registry Uninstall, Microsoft Store, portable), and the full Antigravity ecosystem (`%USERPROFILE%\.gemini\`), paired with a 2-tier rollback strategy (Tier 1 selective/bulk app & config revert + Tier 2 Windows VSS / System Restore Point / `wbadmin` / `DISM` WIM hook & recovery runbook).
2. **Exact Personal Clone** — Portable encrypted bundle (`.wshift` using RFC 9106 Argon2id + chunked streaming AES-256-GCM + `SHA256SUMS.txt`) for migrating an environment to a new PC (including different hardware) with honest 3-way Windows DPAPI classification (`portable` / `dpapi` [`machine-bound-dpapi`] / `personal` [`personal-sensitive`]) and guided export/re-login instructions for DPAPI-bound secrets (never bypassing Chromium ABE v20 `IElevator` or copying raw DPAPI blobs across machines).
3. **Resale / Sanitized Handover** — Clean-Profile Inheritance + Post-Sanitize Forensic Privacy Audit:
   - **Hard Safety Gate (Non-Bypassable)**: Core Engine hard-blocks `apply-resale` unless a verified revert snapshot AND personal clone bundle exist with matching recomputed `SHA-256` on an external or approved non-`C:` volume AND an explicit dry-run plan confirmation token matches.
   - **Clean-Profile Inheritance (2-Phase)**: Preserves `HKLM` tweaks; injects allowlisted, path-sanitized `HKCU` tweaks into `C:\Users\Default\NTUSER.DAT` via `RegLoadKeyW`/`RegUnLoadKeyW` (`SeBackupPrivilege` + `SeRestorePrivilege`, deterministic handle disposal + GC finalizer flush + retry); exports/imports clean default app associations via `DISM` (avoiding `UCPD.sys`/`UserChoice` blocks); preserves & scrubs `C:\ProgramData\Windhawk` and `HKLM\SOFTWARE\Windhawk` of hardcoded personal paths; applies 3-state per-app Resale decisions (`KeepClean` / `UninstallCompletely` / `KeepIntact` with explicit personal-data confirmation); creates clean local admin via localized Administrators SID `S-1-5-32-544`; kills & unlinks OneDrive FIRST before deletion; removes old seller profile (`Win32_UserProfile.Delete()` / `DeleteProfileW`, never deprecated `wmic.exe`), Credential Manager, Windows OpenSSH `HKCU\Software\OpenSSH\Agent\Keys`, Wi-Fi, Bluetooth `BTHPORT`, Event Logs, Windows Search Index (`Windows.edb` + Win11 `Windows.db*`), Temp, Prefetch, Recent, Jump Lists, ShellBags, Thumbcache, WebView2, Delivery Optimization, WER/CrashDumps, `%USERPROFILE%\.gemini\`, `.ssh`, `.gnupg`, browsers, Discord, Steam, Epic, PhoneBox (including `config.json.bak`), and custom keys; warns on local VSS shadow copies on `C:`; supports optional SSD TRIM (`Optimize-Volume -ReTrim`) and strictly opt-in `cipher /w` with mandatory SSD wear warning; concludes with automated Privacy Auditor producing redacted `audit-report.html` + `audit-report.json`.

### Tech Stack (Locked)
- **Language & Runtime**: **C# 12 / .NET 8 LTS (`net8.0`)**, pinned via `global.json` (`8.0.100`, `rollForward: latestFeature` -> `8.0.134` on devbox, `8.0.x` in CI).
- **Build Discipline**: `Directory.Build.props` (`Nullable=enable`, `TreatWarningsAsErrors=true`, `AnalysisLevel=latest`), `Directory.Packages.props` (Central Package Management — 100% MIT/Apache-2.0).
- **CLI**: `Spectre.Console.Cli 0.57.2` + `Spectre.Console 0.57.2` (MIT) — thin wrapper over `WinShift.Core`, `--json` output, deterministic exit codes `0..7`.
- **Desktop GUI**: `Avalonia 11.3.24` (`Avalonia.Desktop`, `Avalonia.Themes.Fluent` dark default) + `CommunityToolkit.Mvvm 8.4.2`, headless tested via `Avalonia.Headless.XUnit 11.3.24` — **zero business logic** (invokes `WinShift.Core` exclusively).
- **Crypto**: .NET 8 BCL `AesGcm` + `HKDF` + `SHA256` + `CryptographicOperations.ZeroMemory` + **`BouncyCastle.Cryptography 2.7.0`** (MIT, RFC 9106 `Argon2BytesGenerator`).
- **Manifests & Validation**: `YamlDotNet 18.1.2` (MIT) + **`JsonSchema.Net 8.0.5`** (STRICTLY PINNED `< 9.0.0` to stay MIT — `9.x` changed to proprietary `OSMFEULA.txt`!).
- **Platform Abstraction Layer (PAL) & Host-Safe Testing**:
  - **CRITICAL**: Do NOT use `TestableIO.System.IO.Abstractions.TestingHelpers.MockFileSystem` (mangles Windows `\` paths on Linux). Use custom Windows-path-normalizing `IFileSystem` (`\`/`/` normalized, case-insensitive Windows drive/UNC roots `C:\`, `D:\`, `E:\`, `\\NAS\share`).
  - **3 Implementations**: `InMemoryPlatform` (unit tests), `SandboxPlatform` (`--sandbox-root <dir>` file-backed simulator for opaque-box CLI & E2E tests on Linux/Windows with zero host OS mutation), and `WindowsPlatform` (`[SupportedOSPlatform("windows")]` + `OperatingSystem.IsWindows()` native Win32/WMI/ServiceController/DPAPI/VSS adapters).
- **UAC Separation**: Both `WinShift.Cli` and `WinShift.Gui` embed `app.manifest` with `requestedExecutionLevel level="asInvoker"`; elevation is enforced/requested ONLY for system mutations (`apply-resale`, `revert`, elevated `apply-migrate`, `Default\NTUSER.DAT`).
- **Testing & Coverage**: `xunit 2.9.3`, `xunit.runner.visualstudio 3.1.5`, `Microsoft.NET.Test.Sdk 17.14.1`, `coverlet.collector 6.0.4`, `Avalonia.Headless.XUnit 11.3.24`. Core coverage gate: **>= 80% line coverage on `[WinShift.Core]*`**.
- **Distribution**: Compressed self-contained single-file `win-x64` binaries (`winshift.exe`, `WinShift.Gui.exe`), `SHA256SUMS.txt`, GitHub Release, and WinGet Schema `1.10.0` multi-file manifest (`Proiettile77.WinShift`).

---

## Code Layout

```text
/home/antigravity/Proiettile77/windows-backup-/
├── global.json                                 # SDK 8.0.100 rollForward=latestFeature
├── Directory.Build.props                       # net8.0, Nullable=enable, TreatWarningsAsErrors=true
├── Directory.Packages.props                    # Central Package Management (all MIT/Apache-2.0 pinned)
├── .editorconfig
├── .gitignore                                  # Excludes .agents/, bin/, obj/, TestResults/, *.user
├── WinShift.sln                                # All projects pre-registered in M1
├── LICENSE                                     # MIT
├── README.md                                   # Architecture, Mermaid flow, DPAPI & Resale warnings
├── ARCHITECTURE.md                             # Engine-First design, PAL, .wshift crypto, Clean-Profile, 2-tier Revert
├── SECURITY.md                                 # Crypto spec, Safety Gate, zero-plaintext rule, disclosure policy
├── CONTRIBUTING.md                             # Dev setup, TDD, sandbox rules, community manifest guide
├── PROJECT.md                                  # Living project index (orchestrator)
├── docs/
│   ├── adr/0001-tech-stack.md                  # C# .NET 8 + Avalonia vs WPF vs Rust + Tauri/egui/iced
│   ├── THREAT_MODEL_RESALE.md                  # 15+ Windows forensic leak vectors, SSD/VSS/Amcache limits & Auditor coverage
│   ├── DPAPI_AND_MIGRATION.md                  # Honest 3-way DPAPI / ABE v20 / Electron / OpenSSH migration guide
│   └── RECOVERY_GUIDE.md                       # Tier 1 + Tier 2 (VSS, Restore Point, wbadmin, DISM, WinRE) runbook
├── schemas/
│   └── manifest.schema.json                    # JSON Schema Draft 2020-12 ($defs, unevaluatedProperties: false, DPAPI if/then)
├── manifests/
│   ├── windows-tweaks.yaml
│   ├── windhawk.yaml
│   ├── antigravity.yaml
│   ├── browsers.yaml
│   ├── gaming-comms.yaml
│   └── dev-tools.yaml
├── packaging/
│   └── winget/
│       ├── Proiettile77.WinShift.yaml
│       ├── Proiettile77.WinShift.installer.yaml
│       └── Proiettile77.WinShift.locale.en-US.yaml
├── .github/
│   └── workflows/
│       ├── ci.yml                              # ubuntu-latest + windows-latest: build, format, schema validation, tests, >=80% Core coverage
│       └── release.yml                         # Tag v*: win-x64 single-file CLI+GUI, zip, SHA256SUMS.txt, GitHub Release, WinGet manifests
├── src/
│   ├── Core/                                   # WinShift.Core.csproj (net8.0)
│   │   ├── Abstractions/
│   │   │   ├── Models/                         # Immutable DTOs, enums, plans, reports, manifest models
│   │   │   ├── Platform/                       # PAL interfaces (IFileSystem, IRegistryService, IRegistryHiveManager, IVolumeProvider, IUserProfileManager, IAppInventoryProvider, ISystemStateProvider, IVssIntegrationService, IPrivilegeChecker, IProcessRunner, IEnvironmentProvider, IClock)
│   │   │   └── Services/                       # Core service interfaces
│   │   ├── Security/                           # CryptoProvider (.wshift Argon2id+AES-256-GCM), Sha256ChecksumService, LogRedactor, ConfirmationTokenService, BackupFirstSafetyGate
│   │   ├── Backup/                             # BackupService, VerifyService, SnapshotIndexSerializer
│   │   ├── Manifests/                          # ManifestLoader, ManifestSchemaValidator, TemplatePathResolver, ManifestEngine
│   │   ├── Discovery/                          # ScannerService, AppDetector, DpapiClassifier
│   │   ├── Planning/                           # MigrationPlanner, ResalePlanner, RevertPlanner, DryRunDiffBuilder
│   │   ├── Execution/                          # MigrationExecutor, ResaleExecutor, RevertExecutor, DefaultHiveInjector, WindhawkSanitizer, EngineRegistration
│   │   ├── Audit/                              # PrivacyAuditor, JsonAuditReportRenderer, HtmlAuditReportRenderer
│   │   └── Platform/
│   │       ├── Sandbox/                        # File-Backed Sandbox (--sandbox-root) + InMemory fakes
│   │       └── Windows/                        # [SupportedOSPlatform("windows")] native Win32/WMI/VSS/Service/DPAPI adapters
│   ├── Cli/                                    # WinShift.Cli.csproj (net8.0, Spectre.Console.Cli, app.manifest asInvoker)
│   │   ├── Program.cs
│   │   ├── app.manifest
│   │   ├── Commands/                           # scan, backup, verify, plan-migrate, apply-migrate, plan-resale, apply-resale, audit, revert
│   │   └── Formatting/                         # Diff/table renderers & --json output
│   └── Gui/                                    # WinShift.Gui.csproj (net8.0, Avalonia 11.3.24 Dark Fluent, app.manifest asInvoker)
│       ├── Program.cs / App.axaml
│       ├── app.manifest
│       ├── ViewModels/                         # 3-mode wizard, 3-state app checklist, diff preview, safety gate, audit viewer
│       ├── Views/                              # AXAML views
│       └── Services/                           # IUacElevator, IFileDialogService
└── tests/
    ├── WinShift.Core.Tests/                    # ContractTests/, SandboxTests/, Security/, Backup/, Discovery/, Platform/, Planning/, Execution/, Audit/
    ├── WinShift.Manifest.Tests/                # Schema validation + realistic Windhawk, Antigravity & all-6 fixtures
    ├── WinShift.Cli.Tests/                     # CLI integration tests via Sandbox Platform
    ├── WinShift.Gui.Tests/                     # Avalonia.Headless.XUnit wizard/checklist + zero-business-logic boundary tests
    └── WinShift.E2E.Tests/                     # Owned EXCLUSIVELY by E2E Testing Track (Tiers 1–4 + Tier 5 in FM)
```

---

## Feature Inventory

Every feature from `ORIGINAL_REQUEST.md` (`F-01`–`F-65`) and every spec discovery is assigned an implementation milestone (`M1`–`M7`) AND an opaque-box E2E User Capability Group (`U-01`–`U-10`). **Cross-check verified: 0 unassigned features.**

| # | Feature | Description | Milestone | E2E Group | Source |
|---|---------|-------------|-----------|-----------|--------|
| F-01 | OSS Windows 10/11 App Identity (`WinShift`) | Memorable OSS identity, Engine-First low-overhead architecture targeting Windows 10/11 power users | M1, M6 | U-10 | ORIGINAL L5–7, L67 |
| F-02 | Mode 1 — Full Snapshot & Revert | Save complete verified Windows/Windhawk/apps/Antigravity state for selective or full rollback anytime | M2, M5, M6 | U-02, U-03 | ORIGINAL L9, L45–48 |
| F-03 | Mode 2 — Exact Personal Clone | Portable encrypted bundle on external drive/NAS to faithfully rebuild environment on new/different-hardware PC | M2, M5, M6 | U-04 | ORIGINAL L10, L21–24 |
| F-04 | Mode 3 — Resale / Sanitized Handover | Buyer-ready PC keeping optimized Windows, Windhawk & chosen apps while irreversibly removing personal data/accounts | M5, M6 | U-06 | ORIGINAL L11, L26–44 |
| F-05 | Hard Safety Gate (Backup-First Gate) | Non-bypassable Core block on `apply-resale` without SHA-256 verified revert snapshot + personal clone on external/non-`C:` volume | M2, M5, M6 | U-05 | ORIGINAL L18, L87, L92 |
| F-06 | Dry-Run by Default & Plan Confirmation Token | All mutating flows default to detailed dry-run plan (files, reg keys, apps, profiles, size, warnings) + SHA-256 plan-bound confirmation token | M2, M5, M6 | U-05 | ORIGINAL L19, L87, L92 |
| F-07 | Authenticated Encryption at Rest (`.wshift`) | RFC 9106 Argon2id (`m=64MiB, t=3, p=4`, DoS bounds) + streaming chunked AES-256-GCM (deterministic nonces, header+index+final AAD) | M2 | U-02 | ORIGINAL L20, L86, L91; spec_miner §E.1 |
| F-08 | Zero Plaintext Secrets & Log Redaction | Zero passphrases/tokens/private keys in plaintext backups, stdout/stderr, logs, reports; `ILogRedactor` + `ZeroMemory` | M2, M5, M6 | U-02, U-07 | ORIGINAL L20; spec_miner §D.2, §E.1 |
| F-09 | Honest 3-Way DPAPI Classification | Explicit `portable`, `dpapi` (`machine-bound-dpapi`: DPAPI, Chromium ABE v20, Electron safeStorage, CredMan, OpenSSH Agent\Keys, Steam local.vdf, Epic RememberMe), `personal` (`personal-sensitive`) | M1, M3 | U-04 | ORIGINAL L21–24, L61, L94; spec_miner §B |
| F-10 | DPAPI Guided Export / Re-Login Workflow | Never raw-copy `dpapi` blobs across PCs; emit explicit guided export/sync or clean re-login checklist during `plan-migrate`/`apply-migrate` | M3, M5, M6 | U-04 | ORIGINAL L23, L94; spec_miner §B.2 |
| F-11 | UAC Least-Privilege Separation | `asInvoker` manifest; scan/plan/verify/audit/user-backup run unprivileged; UAC required only for system mutations (`apply-resale`, `revert`, `NTUSER.DAT`, `HKLM`) | M4, M5, M6 | U-05, U-09 | ORIGINAL L70; explorer_survey_1 §3.5 |
| F-12 | Host-Safe Sandboxed Execution Guarantee | Custom Windows-path-normalizing `IFileSystem`, PAL interfaces, `InMemory` fakes & `--sandbox-root` simulator; tests never mutate host OS | M1 | U-01..U-10 | ORIGINAL L76, L91; explorer_survey_1 §1.5 |
| F-13 | HKLM System Tweaks Preservation | Preserve machine-wide `HKLM` optimizations (services, power plans, policies, network/gaming/telemetry) intact on Resale | M3, M5 | U-06 | ORIGINAL L29; spec_miner §A.2 |
| F-14 | HKCU Export & `Default\NTUSER.DAT` Injection | Allowlisted `HKCU` export (stripping personal paths/MRU/ShellBags), `RegLoadKeyW`/`RegUnLoadKeyW` (`SeBackup`/`SeRestore` + handle disposal/GC flush) + `DISM` OEM default app associations (handling `UCPD.sys`) | M4, M5 | U-06 | ORIGINAL L30, L87; spec_miner §A.1–A.2 |
| F-15 | Windhawk Preservation & Path Scrubbing | Preserve `C:\ProgramData\Windhawk` (`ModsSource`, compiled mods) & `HKLM\SOFTWARE\Windhawk`, exclude `Engine\Symbols` on migrate, scrub hardcoded personal paths on Resale | M3, M5 | U-06, U-08 | ORIGINAL L31; spec_miner §C.2 |
| F-16 | Multi-Source App Discovery | Detect apps across all 4 sources: `WinGet`, Registry Uninstall (64-bit & `WOW6432Node`, `HKLM` & `HKCU`), Microsoft Store (`AppxPackage`), and portable apps | M3, M4 | U-01 | ORIGINAL L33, L47; spec_miner §A.2 |
| F-17 | 3-State Selective App Selector | Per-app Resale policy: `KeepClean`, `UninstallCompletely` (incl. AppData/ProgramData/service/hidden Appx leftovers like `SignalRgb.Service`), `KeepIntact` (gated on explicit no-personal-data confirmation) | M1, M5, M6 | U-06, U-09 | ORIGINAL L32–36, L88; spec_miner §C.5 |
| F-18 | Clean Buyer Local Admin Creation | Create clean local admin (`Owner` or custom name) via `NetUserAdd` + localized Administrators SID `S-1-5-32-544` (`LookupAccountSidW`) inheriting `Default\NTUSER.DAT` | M4, M5 | U-06 | ORIGINAL L38, L87; spec_miner §A.3 |
| F-19 | Old Personal Profile Complete Removal | 2-phase handover removing seller account & profile via `Win32_UserProfile.Delete()` / `DeleteProfileW` (no `wmic.exe`) + `C:\Users\<old>` + `ProfileList\<SID>` (single-pass in sandbox/alt-admin; deferred SYSTEM task when active user) | M4, M5 | U-06 | ORIGINAL L27, L39; spec_miner §A.3 |
| F-20 | Account, Cloud & Wireless Identity Wipe | Kill & unlink OneDrive BEFORE local deletion (avoid cloud-delete footgun), unlink MSA, purge Credential Manager & Web Vault, OpenSSH `Agent\Keys`, Wi-Fi profiles, Bluetooth pairings (`BTHPORT`) | M4, M5 | U-06 | ORIGINAL L39; spec_miner §A.3, Edge Case #20 |
| F-21 | OS Forensic Artifact & Cache Cleanup | Clear Event Logs (`wevtutil`), reset Search Index (`Windows.edb` AND Win11 `Windows.db*`), Temp, Prefetch, Recent/Jump Lists, ShellBags, Thumbcache, WebView2, Delivery Optimization, WER/CrashDumps, `bam\State` | M4, M5 | U-06 | ORIGINAL L27, L39; spec_miner §D.1 |
| F-22 | Guaranteed Personal Ecosystem Destruction | Guaranteed removal of `%USERPROFILE%\.gemini\` (`antigravity`, `config`, `brain`, `mcp_oauth_tokens.json`), `.ssh` + `OpenSSH\Agent\Keys`, `.gnupg`, browsers, Discord, Steam, Epic, PhoneBox (incl. `config.json.bak`), and custom sensitive keys/paths | M3, M5 | U-06, U-07 | ORIGINAL L40; spec_miner §C.3–C.6 |
| F-23 | Optional SSD TRIM, VSS Warning & Opt-In `cipher /w` | Default/optional SSD TRIM (`Optimize-Volume -ReTrim`); explicit warning on local VSS shadow copies on `C:` (opt-in purge after external backup); strictly opt-in `cipher /w` gated by explicit SSD wear warning | M4, M5, M6 | U-05, U-06 | ORIGINAL L41; spec_miner §A.3, Edge Cases #14–15 |
| F-24 | Post-Sanitize Forensic Privacy Auditor | Automated scanner verifying absence of seller username, emails, `.gemini`, `.ssh`, `.gnupg`, Discord/Steam/Epic/Brave/Chrome/Edge/PhoneBox leftovers, `Default\NTUSER.DAT` & Windhawk path leaks, Search Index/Prefetch/WER artifacts, and non-backtracking secret token regexes | M5 | U-07 | ORIGINAL L42–43, L87; spec_miner §D.1–D.2 |
| F-25 | Dual-Format Audit Report (`HTML` + `JSON`) | Emit verifiable `audit-report.html` + `audit-report.json` with redacted findings, severity, pass/fail verdict, and SHA-256 report digest | M5, M6 | U-07 | ORIGINAL L43 |
| F-26 | Tier 1 App & Configuration Snapshot | Versioned snapshot manifest + encrypted archive capturing `HKLM`/`HKCU` hives, services, power plans, startup/tasks, Windhawk, Antigravity, and exact app versions | M2, M3 | U-02 | ORIGINAL L47; spec_miner §A.4 |
| F-27 | Tier 1 Selective & Bulk Revert | Restore full Tier 1 snapshot or selected components (registry, services, Windhawk, Antigravity, app list/configs) via `revert` after mandatory dry-run & confirmation | M5, M6 | U-03 | ORIGINAL L9, L47, L87 |
| F-28 | Tier 2 VSS / System Image Integration | Windows System Restore Point (`SRSetRestorePointW` with `SystemRestorePointCreationFrequency=0`) + `wbadmin` / `DISM` differential WIM hooks | M4, M5 | U-03 | ORIGINAL L48; spec_miner §A.4 |
| F-29 | Tier 2 Full-Disk Image Hook & Recovery Guide | Configurable pre-resale external image hook + `docs/RECOVERY_GUIDE.md` WinRE recovery runbook | M1, M4, M5 | U-03, U-10 | ORIGINAL L48; spec_miner §A.4 |
| F-30 | Declarative Manifest Engine | Zero hardcoded app paths in Core; loads YAML/JSON from `manifests/` + custom dirs, validates JSON Schema, expands env vars/probes | M3 | U-08 | ORIGINAL L52–53 |
| F-31 | Manifest JSON Schema (`schemas/manifest.schema.json`) | Draft 2020-12 schema enforcing required `id`, `detect`, `paths`, `registryKeys`, `classification` (`portable`\|`dpapi`\|`personal`), `backupRules`, `migrateRules`, `sanitizeRules` + `$defs`, `unevaluatedProperties: false`, DPAPI `if/then` guardrails | M1 | U-08 | ORIGINAL L53, L61, L75, L85, L93; spec_miner §E.3 |
| F-32 | `manifests/windows-tweaks.yaml` | `HKLM`/`HKCU` tweaks, services, power plans, startup, scheduled tasks, `DISM` associations, `Default\NTUSER.DAT` flags | M3 | U-08 | ORIGINAL L54, L86; spec_miner §C.1 |
| F-33 | `manifests/windhawk.yaml` | `C:\ProgramData\Windhawk` (`ModsSource`, compiled mods, `Engine\Symbols` excluded), `HKLM\SOFTWARE\Windhawk`, mod settings, personal-path scrubbing | M3 | U-08 | ORIGINAL L55, L86, L93; spec_miner §C.2 |
| F-34 | `manifests/antigravity.yaml` | `%USERPROFILE%\.gemini\` (`antigravity/`, `config/plugins/`, `config/skills/`, `config/rules/`, `brain/` conversations & artifacts, `mcp_config.json`, `mcp_oauth_tokens.json`, `antigravity-cli/`, `%APPDATA%\Antigravity*`), separating reusable configs from auth tokens/history | M3 | U-08 | ORIGINAL L56, L86, L93; spec_miner §C.3 |
| F-35 | `manifests/browsers.yaml` | Brave, Chrome, Edge (`Default` & `Profile *`): portable extensions/prefs/bookmarks vs DPAPI `Local State` (`v10`/`v20` ABE), `Cookies`, `Login Data`, `Web Data`, `Secure Preferences` | M3 | U-08 | ORIGINAL L57, L86; spec_miner §C.4 |
| F-36 | `manifests/gaming-comms.yaml` | Steam (`local.vdf` DPAPI, `loginusers.vdf`), Epic (`[RememberMe]`, `webcache*`), Discord (`Local State`+`leveldb`), SignalRGB (`SignalRgb.Service`+hidden Appx), PhoneBox (`config.json`+`config.json.bak`+`wifi-adb-phones.json`), LibreHardwareMonitor | M3 | U-08 | ORIGINAL L58, L86; spec_miner §C.5 |
| F-37 | `manifests/dev-tools.yaml` | Git (`.gitconfig`, GCM, `.git-credentials`), SSH (`.ssh` + `HKCU\Software\OpenSSH\Agent\Keys`), GPG, VS Code (`state.vscdb` `secret://`), PowerShell 5.1/7 (`PSReadLine\ConsoleHost_history.txt`), Windows Terminal (Store & Unpackaged) | M3 | U-08 | ORIGINAL L59, L86; spec_miner §C.6 |
| F-38 | Thin Scriptable CLI & Deterministic Exit Codes | `src/Cli/` (`Spectre.Console.Cli`), `--manifests-dir`, `--sandbox-root`, `--json`, hidden/env/file passphrase input (never logged), exit codes `0..7` | M6 | U-01..U-08 | ORIGINAL L67, L73 |
| F-39 | CLI `scan` | Scans system/sandbox with manifests + 4-source app discovery; prints classification summary & DPAPI notices; non-elevated | M6 | U-01 | ORIGINAL L73, L86 |
| F-40 | CLI `backup` | Dry-run default + `--apply --confirm-token` to write encrypted `.wshift` snapshot/personal clone + `bundle-meta.json` + `SHA256SUMS.txt` + optional Tier 2 VSS trigger | M6 | U-02 | ORIGINAL L73, L86 |
| F-41 | CLI `verify` | Verifies `SHA256SUMS.txt`, header/KDF bounds, optional deep authenticated decryption & inner file hashes, and Resale Safety Gate eligibility | M6 | U-02, U-05 | ORIGINAL L73, L86 |
| F-42 | CLI `plan-migrate` | Dry-run migration plan from verified personal clone bundle (files, reg, apps, DPAPI exclusions + guided re-login checklist, size, confirmation token) | M6 | U-04 | ORIGINAL L73, L86 |
| F-43 | CLI `apply-migrate` | Applies confirmed migration plan on target PC and outputs DPAPI guided sync/re-login checklist | M6 | U-04 | ORIGINAL L73, L87 |
| F-44 | CLI `plan-resale` | Evaluates Hard Safety Gate, reads 3-state app choices, outputs detailed Resale dry-run plan + warnings + confirmation token | M6 | U-05, U-06 | ORIGINAL L73, L86 |
| F-45 | CLI `apply-resale` | Enforces Hard Safety Gate + confirmation token + UAC elevation; runs Clean-Profile Inheritance & radical wipe; auto-runs Privacy Auditor (`audit-report.html`/`.json`) | M6 | U-05, U-06 | ORIGINAL L73, L87, L92 |
| F-46 | CLI `audit` | Standalone Post-Sanitize Privacy Auditor with seller identifiers; writes `audit-report.html` + `audit-report.json`; exit code `7` if traces remain | M6 | U-07 | ORIGINAL L73, L87 |
| F-47 | CLI `revert` | Dry-run default + confirmed Tier 1 selective/bulk rollback from verified snapshot + Tier 2 VSS/`wbadmin`/`DISM` hooks | M6 | U-03 | ORIGINAL L73, L87 |
| F-48 | Modern Dark Thin Desktop GUI | Avalonia 11.3.24 Dark Fluent UI with **zero business logic** (invokes `WinShift.Core` exclusively; enforced by automated boundary test) | M6 | U-09 | ORIGINAL L67, L69, L74, L88 |
| F-49 | 3-Mode Guided Wizard | Step-by-step GUI wizard for Mode 1 (Snapshot & Revert), Mode 2 (Exact Personal Clone), and Mode 3 (Resale Handover) | M6 | U-09 | ORIGINAL L74, L88 |
| F-50 | Interactive 3-State App Checklist | GUI app checklist with DPAPI/personal badges and `KeepClean` / `UninstallCompletely` / `KeepIntact` toggles + personal-data warning dialog | M6 | U-09 | ORIGINAL L33–36, L74, L88 |
| F-51 | Dry-Run Diff Preview & Gate Status UI | Visual diff/action preview, live Backup-First Safety Gate lock badge, and explicit dry-run confirmation control | M6 | U-09 | ORIGINAL L19, L74 |
| F-52 | On-Demand UAC Prompt & Audit Viewer | Unprivileged scan/plan/verify, on-demand UAC elevation for apply, integrated Privacy Audit viewer & HTML report opener | M6 | U-09 | ORIGINAL L43, L70 |
| F-53 | `ARCHITECTURE.md` | Complete architecture doc covering Engine-First layers, PAL, `.wshift` container, Clean-Profile Inheritance, 2-tier Revert, DPAPI honesty | M1 | U-10 | ORIGINAL L85 |
| F-54 | `docs/adr/0001-tech-stack.md` | ADR justifying C# .NET 8 + Avalonia UI 11.3.24 vs WPF vs Rust (+ Tauri v2/egui/iced), package license audit (`JsonSchema.Net 8.0.5`), custom `IFileSystem` | M1 | U-10 | ORIGINAL L68, L85; explorer_survey_1 |
| F-55 | Resale Threat Model (`docs/THREAT_MODEL_RESALE.md`) | All 15+ Windows forensic leak vectors, SSD wear/wear-leveling, local VSS shadows, BitLocker/Amcache honest limitations, and Privacy Auditor mitigations | M1 | U-10 | ORIGINAL L85; spec_miner §D.1 |
| F-56 | `README.md` | GitHub landing doc with architecture overview, Mermaid 3-mode flow diagram, DPAPI vs portable comparison matrix, Resale warnings, quickstart | M6 | U-10 | ORIGINAL L78, L94, L95 |
| F-57 | `SECURITY.md` | Security policy, Argon2id+AES-256-GCM spec, Safety Gate invariants, zero-plaintext rule, responsible disclosure | M6 | U-10 | ORIGINAL L78, L95 |
| F-58 | `CONTRIBUTING.md` | Dev setup, TDD & sandbox rules, community manifest authoring + JSON Schema validation workflow | M6 | U-10 | ORIGINAL L78 |
| F-59 | `LICENSE` (MIT) | Standard MIT License at repository root | M6 | U-10 | ORIGINAL L78, L95 |
| F-60 | Sandboxed Core Unit/Integration Tests (>=80% Coverage) | TDD tests for critical Core logic achieving >=80% line coverage on `[WinShift.Core]*`, zero host OS mutation | M1–M5, M7 | U-01..U-10 | ORIGINAL L76, L84, L91 |
| F-61 | Realistic Windhawk, Antigravity & All-6 Manifest Fixtures | Realistic sandbox fixtures testing `windhawk.yaml`, `antigravity.yaml` (`skills`, `rules`, `plugins`, `brain/`, tokens), and all other 4 manifests | M3 | U-08 | ORIGINAL L86, L93 |
| F-62 | CI Workflow (`.github/workflows/ci.yml`) | Build, lint/format check, JSON Schema validation of `manifests/*.yaml`, tests, >=80% Core coverage gate on `ubuntu-latest` & `windows-latest` | M6 | U-10 | ORIGINAL L77, L91, L95 |
| F-63 | Release Workflow (`.github/workflows/release.yml`) | Tag-triggered `win-x64` single-file self-contained CLI + GUI build, ZIP packaging, `SHA256SUMS.txt`, automated GitHub Release | M6 | U-10 | ORIGINAL L77, L95 |
| F-64 | WinGet Manifest Template (`packaging/winget/`) | Multi-file WinGet Schema `1.10.0` YAML set (`version`, `installer` with `zip`+`portable` `NestedInstallerFiles` & `elevatesSelf`, `defaultLocale`) rendered in `release.yml` | M6 | U-10 | ORIGINAL L77; spec_miner §E.2 |
| F-65 | Acceptance Criteria 1–5 End-to-End Verification | Full verified pass of AC-1..AC-5, Tiers 1–4 opaque-box E2E (>=121 tests), >=80% Core coverage, and Tier 5 adversarial hardening | M7 | U-01..U-10 | ORIGINAL L90–95 |

---

## Milestones

### Implementation Track (7 Top-Level Milestones)

| # | Name | Scope | Dependencies | Exclusive Write Ownership | Status | Sub-Orch Conv ID |
|---|------|-------|--------------|---------------------------|--------|------------------|
| **M1** | Foundation, Design Docs, Threat Model, Manifest Schema, Core Contracts & Sandbox Platform | `global.json`, `Directory.Build.props`, `Directory.Packages.props`, `.editorconfig`, `.gitignore`, `WinShift.sln`, all `.csproj` shells (compilable baseline), `ARCHITECTURE.md`, `docs/adr/0001-tech-stack.md`, `docs/THREAT_MODEL_RESALE.md`, `docs/DPAPI_AND_MIGRATION.md`, `docs/RECOVERY_GUIDE.md`, `schemas/manifest.schema.json`, `src/Core/Abstractions/**`, `src/Core/Platform/Sandbox/**`, `tests/WinShift.Core.Tests/ContractTests/**` & `SandboxTests/**` | none | Root solution/props/gitignore, `ARCHITECTURE.md`, `docs/**`, `schemas/**`, all `.csproj` files (initial shell), `src/Core/Abstractions/**`, `src/Core/Platform/Sandbox/**`, `tests/WinShift.Core.Tests/{ContractTests,SandboxTests}/**` | DONE (`379/379`, `0W/0E`, 5/5 Gate PASS) | `74ce97b9a7e20978277f506f897ad0bc` |
| **M2** | Security Core, Streaming `.wshift` Crypto, Safety Gate & Backup/Verify Engine | TDD `src/Core/Security/**` (Argon2id+AES-256-GCM `.wshift`, `HKDF`, DoS bounds, `Sha256ChecksumService`, `LogRedactor`, `ConfirmationTokenService`, `BackupFirstSafetyGate`) & `src/Core/Backup/**` (`BackupService`, `VerifyService`, `SnapshotIndexSerializer`) + comprehensive unit tests | M1 *(parallel w/ M3, M4)* | `src/Core/Security/**`, `src/Core/Backup/**`, `tests/WinShift.Core.Tests/{Security,Backup}/**` | IN_PROGRESS | `e4fc9842e9c4af868ef2ed3da12e1f3b` |
| **M3** | Manifest Engine, 6 Production Manifests & Discovery/DPAPI Scanner | TDD `src/Core/Manifests/**` (`ManifestLoader`, `ManifestSchemaValidator` via `JsonSchema.Net 8.0.5`, `TemplatePathResolver`, `ManifestEngine`), `src/Core/Discovery/**` (`ScannerService`, 4-source `AppDetector`, `DpapiClassifier`), all 6 `manifests/*.yaml`, realistic Windhawk/Antigravity/all-6 fixture tests | M1 *(parallel w/ M2, M4)* | `src/Core/Manifests/**`, `src/Core/Discovery/**`, `manifests/**`, `tests/WinShift.Manifest.Tests/**`, `tests/WinShift.Core.Tests/Discovery/**` | IN_PROGRESS | `94ab979a3f2f86ee035300c357da3176` |
| **M4** | Windows 10/11 Native Platform Adapters & Tier 2 VSS/Image Hooks | Production `[SupportedOSPlatform("windows")]` adapters in `src/Core/Platform/Windows/**` (Win32 `RegLoadKeyW`/`RegUnLoadKeyW`/`RegSaveKeyExW`/`RegRestoreKeyW`, `SeBackup`/`SeRestore` + `ERROR_NOT_ALL_ASSIGNED`, `LookupAccountSidW(S-1-5-32-544)` + `NetUserAdd`, `Win32_UserProfile`/`DeleteProfileW`, `DISM` OEM associations, `WSearch` `Windows.edb`+`Windows.db*`, CredMan, OpenSSH `Agent\Keys`, Wi-Fi, Bluetooth `BTHPORT`, EventLogs, TRIM/opt-in `cipher /w`, VSS/RestorePoint/`wbadmin`/`DISM` hooks, UAC helper) + mock-based unit tests | M1 *(parallel w/ M2, M3)* | `src/Core/Platform/Windows/**`, `tests/WinShift.Core.Tests/Platform/**` | IN_PROGRESS | `82f4800341e7a5fc85a4b0cd1905cbf0` |
| **M5** | Planners, Safe Executors (`apply-migrate`, `apply-resale`, `revert`) & Forensic Privacy Auditor | TDD `src/Core/Planning/**`, `src/Core/Execution/**` (2-phase Clean-Profile Inheritance, `Default\NTUSER.DAT` injection, Windhawk path scrub, 3-state app selector, clean admin, old profile/identity/OS wipe, Tier 1+2 Revert), `src/Core/Audit/**` (15 forensic vectors, redacted non-backtracking secret regexes, `audit-report.html` + `audit-report.json`), DI wiring (`EngineRegistration`) + unit tests pushing `WinShift.Core` coverage >= 80% | M2, M3 | `src/Core/Planning/**`, `src/Core/Execution/**`, `src/Core/Audit/**`, `tests/WinShift.Core.Tests/{Planning,Execution,Audit}/**` | PLANNED | — |
| **M6** | Compound Phase 4 — Scriptable CLI (`M6A`) + Dark Desktop GUI, OSS Docs & CI/CD Release Packaging (`M6B`) | Compound sub-orchestrator delegating in parallel: **M6A**: `src/Cli/**` (all 9 commands, `--sandbox-root`, `--json`, exit codes `0..7`, `app.manifest asInvoker`) + `tests/WinShift.Cli.Tests/**`; **M6B**: `src/Gui/**` (Avalonia 11.3.24 dark 3-mode wizard, 3-state app checklist, diff preview, Safety Gate indicator, Audit viewer, zero business logic, `app.manifest asInvoker`) + `tests/WinShift.Gui.Tests/**` + `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE`, `.github/workflows/{ci,release}.yml`, `packaging/winget/**` | M4, M5 | **M6A**: `src/Cli/**`, `tests/WinShift.Cli.Tests/**`; **M6B**: `src/Gui/**`, `tests/WinShift.Gui.Tests/**`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE`, `.github/workflows/**`, `packaging/winget/**` | PLANNED | — |
| **M7** | **Final Milestone** — Full E2E Pass (Tiers 1–4) & Tier 5 Adversarial Coverage Hardening | **Phase 1**: Poll `TEST_READY.md`, execute Tiers 1–4 sequentially (Tier 1 -> 2 -> 3 -> 4) until 100% pass, verify `[WinShift.Core]*` >= 80% coverage, validate `win-x64` publish & all 5 Acceptance Criteria. **Phase 2 (Tier 5)**: Dedicated Tier-5 adversarial sub-orchestrator (2 Challengers initiate white-box audit -> Worker integrates tests & fixes -> Reviewer verifies -> whole-project Forensic Audit). | M6 + `TEST_READY.md` | Scoped defect fixes + `tests/WinShift.E2E.Tests/Tier5_Adversarial/**` | PLANNED | — |

### Parallel E2E Testing Track (Independent, Requirement-Driven, Opaque-Box)

| Track | Scope | Dependencies | Exclusive Write Ownership | Status | Sub-Orch Conv ID |
|-------|-------|--------------|---------------------------|--------|------------------|
| **E2E Testing Track** | Independent opaque-box test suite organized by User Capability Areas (`U-01`–`U-10`) across Tiers 1–4 (Tier 1 >= 50, Tier 2 >= 50, Tier 3 >= 15, Tier 4 >= 6; Total >= 121 tests) using real compiled `winshift` binary against isolated `--sandbox-root` dirs + Avalonia Headless GUI & repo/schema/workflow validators. Publishes `TEST_INFRA.md` and `TEST_READY.md`. | M1 *(contracts & `.csproj` shell frozen)* | `TEST_INFRA.md`, `TEST_READY.md`, `tests/WinShift.E2E.Tests/**` *(excluding Tier 5)* | IN_PROGRESS | `381465811be1aab4d716496be1045d64` |

**Dependency DAG:**
```text
             ┌──► E2E Testing Track ──────────────────────────────► TEST_READY.md ──┐
             │                                                                       │
M1 ──────────┼──► M2 ──┐                                                             ▼
             ├──► M3 ──┼──► M5 ──► M6 (M6A: CLI || M6B: GUI+Docs+CI/CD) ──► M7 (Final Milestone)
             └──► M4 ──┼──────────► (M6A wires Windows+Sandbox DI)
```

---

## Interface Contracts

### 1. Manifest JSON Schema Contract (`schemas/manifest.schema.json`, Draft 2020-12)
- `"$schema": "https://json-schema.org/draft/2020-12/schema"`
- Uses `"$defs"`, `"unevaluatedProperties": false`, `"dependentRequired"`, explicit `"pattern"` regexes alongside any `"format"`.
- **Mandatory top-level properties** (matching `ORIGINAL_REQUEST.md` L61 verbatim):
  - `schemaVersion`: `"1.0"`
  - `id`: slug matching `^[a-z0-9]+(?:-[a-z0-9]+)*$`
  - `name`: non-empty display name
  - `description`: non-empty string
  - `category`: `"system" | "customization" | "ai-ecosystem" | "browser" | "gaming-comms" | "dev-tools" | "custom"`
  - `detect`: `{ paths?: string[], registryKeys?: string[], wingetIds?: string[], appxPackages?: string[], services?: string[] }` (at least one detection probe or `alwaysPresent: true`)
  - `classification`: default classification enum `"portable" | "dpapi" | "personal"` (mapped in UI/docs/JSON output to `portable` / `machine-bound-dpapi` / `personal-sensitive`)
  - `paths`: array of `ManifestPathRule`:
    - `id` (required slug), `path` (required Windows path with env vars like `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%`, `C:\...`), `kind` (`"file" | "directory" | "glob"`), optional `classification` override (`"portable" | "dpapi" | "personal"`), `excludeGlobs?: string[]`, `optional?: bool`, `containsSecretsRisk?: bool`, `personalPathSanitize?: bool`, `backupAction?: "include" | "exclude"`, `migrateAction?: "copy" | "skipDpapiWithGuidance" | "exclude"`, `sanitizeAction?: "delete" | "preserveClean" | "preserveIntact" | "scrubPersonalPaths"`, `dpapiGuidance?: string`
  - `registryKeys`: array of `ManifestRegistryRule`:
    - `id` (required slug), `hive` (`"HKLM" | "HKCU"`), `subKey` (required), `valueNames?: string[]`, `excludeValuePatterns?: string[]`, `inheritToDefaultUser?: bool`, `personalPathSanitize?: bool`, `classification?: "portable" | "dpapi" | "personal"`, `backupAction?: "include" | "exclude"`, `migrateAction?: "copy" | "skipDpapiWithGuidance" | "exclude"`, `sanitizeAction?: "delete" | "preserveClean" | "preserveIntact" | "scrubPersonalPaths" | "injectToDefaultHive"`, `dpapiGuidance?: string`
  - `backupRules`: `{ includeInSnapshot: bool, includeInPersonalClone: bool, encryptRequired: bool, excludeCaches?: string[] }`
  - `migrateRules`: `{ autoRestore: bool, wingetId?: string, dpapiGuidance?: string, crossMachineWarnings?: string[] }`
  - `sanitizeRules`: `{ defaultResaleAction: "KeepClean" | "UninstallCompletely" | "KeepIntact", allowKeepIntactWithoutWarning?: bool, stopProcesses?: string[], stopAndDeleteServicesOnUninstall?: string[], removeAppxPatternsOnUninstall?: string[], verifyAbsentOnAudit?: string[], notes?: string }`
  - Optional top-level extensions for system/app manifests: `services`, `powerPlans`, `scheduledTasks`, `startupEntries`, `auditRules`.
- **Schema `if/then` DPAPI Guardrail**: Whenever any `paths[]` or `registryKeys[]` item has `classification: "dpapi"`, `migrateAction` MUST NOT be `"copy"` (must be `"skipDpapiWithGuidance"` or `"exclude"`).

### 2. Encrypted `.wshift` Container Contract
- **Binary Header (Fixed Little-Endian)**:
  - `[0..8)` Magic `"WSHFT\x00\x01\x00"` (8 bytes)
  - `[8..10)` FormatVersion `uint16 LE = 1`
  - `[10]` KdfId `0x01` = Argon2id v0x13
  - `[11]` CipherId `0x01` = AES-256-GCM Chunked
  - `[12..16)` Argon2MemoryKiB `uint32 LE` (default `65536` [64 MiB]; paranoid `262144`; DoS bounds `[19456..1048576]`)
  - `[16..20)` Argon2Iterations `uint32 LE` (default `3`; DoS bounds `[2..64]`)
  - `[20..24)` Argon2Parallelism `uint32 LE` (default `4`; DoS bounds `[1..16]`, must satisfy `m >= 8 * p`)
  - `[24..28)` ChunkSizeBytes `uint32 LE` (default `65536`; allowed `[4096..16777216]`)
  - `[28..60)` Salt (32 random bytes)
  - `[60..64)` NoncePrefix (4 random bytes)
  - `[64..68)` PublicMetadataLength `uint32 LE` (max `65536`)
  - `[68..68+N)` PublicMetadataJson (UTF-8, ZERO PII/secrets/usernames: `bundleId`, `createdAtUtc`, `mode`, `capabilities`, `formatVersion`)
- **Key Separation & Chunk AEAD**:
  - `MK = Argon2id(passphraseUtf8, salt, m, t, p, 32)` -> `CEK = HKDF-SHA256(MK, salt, "winshift-v1-aead-key", 32)`
  - Each chunk `i` (`uint64 BE`): `nonce = NoncePrefix[4B] || chunkIndex[8B BE]`, `AAD = SHA256(raw_header_bytes) || chunkIndex[8B BE] || isFinalByte[0x00|0x01]`
  - Chunk frame: `[uint32 LE plaintextLen][ciphertext (plaintextLen B)][gcmTag (16 B)]`
  - Sensitive buffers zeroed via `CryptographicOperations.ZeroMemory`.
- **Sidecars in Bundle Directory**:
  - `bundle.wshift` (encrypted ZIP/archive stream containing `snapshot-index.json`, files, registry exports, services/power plans/app inventory)
  - `bundle-meta.json` (plaintext non-sensitive metadata ONLY: `bundleId`, `createdAtUtc`, `capabilities: { revertSnapshot, personalClone }`, `archiveFileName`, `archiveSha256`, `cipher`, `kdf`, `classificationCounts` — **ZERO usernames, emails, paths, or secrets**)
  - `SHA256SUMS.txt` (`<lowercase-64-hex>  bundle.wshift` and `bundle-meta.json`).

### 3. Platform Abstraction Layer (`src/Core/Abstractions/Platform/`) & Sandbox Contract
- **PAL Interfaces**: `IFileSystem` (Windows-path-normalizing), `IVolumeProvider`, `IRegistryService`, `IRegistryHiveManager` (`IMountedHive : IDisposable`), `IUserProfileManager`, `IAppInventoryProvider`, `ISystemStateProvider`, `IVssIntegrationService`, `IPrivilegeChecker`, `IProcessRunner`, `IEnvironmentProvider`, `IClock`.
- **File-Backed Sandbox (`--sandbox-root <dir>`) Layout**:
  - `<root>/drives/C/...` -> `C:\...` (`VolumeKind.SystemDrive`)
  - `<root>/drives/D/...` -> `D:\...` (`VolumeKind.SecondaryFixed`)
  - `<root>/drives/E_External/...` -> `E:\...` (`VolumeKind.ExternalRemovable`)
  - `<root>/drives/NAS/...` -> `\\NAS\backup\...` (`VolumeKind.NetworkNas`)
  - `<root>/registry/hklm.json`, `hkcu.json`, `default-ntuser.json`
  - `<root>/system/profiles.json`, `apps.json`, `state.json` (services, power plans, Wi-Fi, Bluetooth, CredMgr, EventLogs, SearchIndex, DeliveryOpt, VSS restore points, `isElevated`, `currentUser`, `sellerSid`, `bitLockerEnabled`, `localVssShadowCount`).

### 4. Hard Safety Gate & Dry-Run Confirmation Contract
- **`ISafetyGate.EvaluateResaleGateAsync(backupDir)`** MUST block (`Passed = false`, CLI exit code `3`) if ANY holds:
  1. `backupDir` missing or `bundle.wshift` / `bundle-meta.json` / `SHA256SUMS.txt` missing;
  2. `IVolumeProvider.GetVolumeInfo(backupDir).Kind == VolumeKind.SystemDrive` (i.e. `C:\` or unresolved system drive);
  3. `bundle-meta.json` does NOT attest BOTH `capabilities.revertSnapshot == true` AND `capabilities.personalClone == true`;
  4. Recomputed `SHA-256` of `bundle.wshift` fails to match `bundle-meta.json` OR `SHA256SUMS.txt` (or `bundle-meta.json` hash mismatch in `SHA256SUMS.txt`).
- **`IConfirmationTokenService`**: Deterministic `SHA-256` hex token over canonical JSON of the dry-run plan (mode, target paths, operations, app decisions, opt-in flags). Every mutating command (`backup --apply`, `apply-migrate`, `apply-resale`, `revert --apply`) MUST recompute and match `--confirm-token <token>` before writing/deleting; missing or mismatched token returns exit code `4` with ZERO mutations.

### 5. CLI Opaque-Box Contract (`winshift`)
- **Subcommands**: `scan`, `backup`, `verify`, `plan-migrate`, `apply-migrate`, `plan-resale`, `apply-resale`, `audit`, `revert`.
- **Common Options**: `--manifests-dir <dir>`, `--sandbox-root <dir>`, `--json`, `--verbose`.
- **Passphrase Input**: `--passphrase-env <VAR>` or `--passphrase-file <path>` or interactive masked stdin prompt (never echoed, never written to logs/reports, immediately registered with `ILogRedactor`).
- **Deterministic Exit Codes**:
  - `0` — Success (or Dry-Run plan generated cleanly)
  - `1` — Unhandled runtime / I/O error
  - `2` — Invalid arguments or Manifest / JSON Schema validation error
  - `3` — Hard Safety Gate blocked (e.g., Resale without verified external SHA-256 snapshot + personal bundle)
  - `4` — Dry-Run confirmation missing, token mismatch, or required explicit warning ack missing (`KeepIntact` / `cipher /w` SSD wear ack)
  - `5` — Cryptographic authentication / wrong passphrase / SHA-256 integrity failure
  - `6` — UAC Administrator elevation required for system mutation
  - `7` — Post-Sanitize Privacy Audit FAILED (residual PII, profile artifacts, or secret tokens detected)

### 6. GUI Zero-Business-Logic Contract (`src/Gui/`)
- `WinShift.Gui` depends ONLY on `WinShift.Core` service interfaces & DI wiring.
- Automated reflection/reference architecture test in `tests/WinShift.Gui.Tests/` enforces that `WinShift.Gui` does NOT directly call `Microsoft.Win32.Registry`, `System.Security.Cryptography.AesGcm`, `BouncyCastle`, or direct destructive `System.IO.File.Delete`/`Directory.Delete` on user/system targets.
