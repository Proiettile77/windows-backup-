# WinShift Opaque-Box End-to-End Test Infrastructure Specification (`TEST_INFRA.md`)

> **Status**: Phase 1 Baseline Specification — Authoritative Opaque-Box Contract for Milestones M6A (`WinShift.Cli`), M6B (`WinShift.Gui`), and M7 (Full E2E Execution & Verification)
> **Scope**: `tests/WinShift.E2E.Tests/` (`net8.0`, xUnit `2.9.3`, `Avalonia.Headless.XUnit 11.3.24`, `JsonSchema.Net 8.0.5`, `YamlDotNet 18.1.2`)
> **Integrity Policy**: 100% genuine opaque-box testing, zero host OS mutation, zero internal M2..M6 type coupling, `0 warnings / 0 errors` (`TreatWarningsAsErrors=true`, `Nullable=enable`, `AnalysisLevel=latest`, zero suppressions).

---

## 1. Opaque-Box E2E Philosophy & Architecture

WinShift's E2E test suite is **requirement-driven** and organized strictly by the **10 User Capability Areas (`U-01..U-10`)** derived from `.agents/teamwork/ORIGINAL_REQUEST.md` and `PROJECT.md` — never mirroring internal implementation milestones (`M2..M6`).

### 1.1 Strict Opaque-Box Interaction Surfaces

`WinShift.E2E.Tests` NEVER references unimplemented internal classes, planners, executors, crypto internals, or ViewModel types. Every E2E test interacts exclusively through public, user-observable boundaries:

| Surface | Opaque-Box Interface Used by E2E Tests |
|---|---|
| **CLI Binary** | Real compiled `winshift` executable (`src/Cli/bin/<Configuration>/net8.0/winshift.dll` invoked via `dotnet <dll>`) with `--sandbox-root`, `--manifests-dir`, `--json`, exit codes `0..7`, stdout/stderr streams, and child-isolated environment variables. |
| **Desktop GUI** | Real `WinShift.Gui.App` + `WinShift.Gui.MainWindow` launched headlessly via `Avalonia.Headless.XUnit 11.3.24` (`UseHeadlessDrawing = true`), bound to sandbox state via `WINSHIFT_SANDBOX_ROOT` / `WINSHIFT_MANIFESTS_DIR`, and driven exclusively through visual/logical tree queries on `AutomationProperties.AutomationId` and `AutomationProperties.Name`. |
| **Sandboxed Windows State** | Frozen M1 public `FileBackedSandboxPlatform` APIs and frozen public DTOs (`WinShift.Core.Abstractions.Models.*`) to seed realistic pre-operation machine states and verify post-operation filesystem, registry (`HKLM`, `HKCU`, `C:\Users\Default\NTUSER.DAT`), profile, app, service, and system-state mutations. |
| **Persisted Artifacts** | Real binary `.wshift` v1 containers (68+N byte fixed header), zero-PII `bundle-meta.json`, `SHA256SUMS.txt`, `audit-report.json`, `audit-report.html`, and generated `RECOVERY_GUIDE.md` files. |
| **Repository Deliverables** | Real `schemas/manifest.schema.json`, `manifests/*.yaml`, `ARCHITECTURE.md`, `docs/**`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE`, `.github/workflows/{ci,release}.yml`, `packaging/winget/*.yaml`, `Directory.Packages.props`, `global.json`, and `app.manifest` files. |

### 1.2 Host-Safety & Zero-Leakage Guarantee

1. **Isolated Workspace Root**: Every E2E test instantiates `using var workspace = new E2ESandboxWorkspace();`, which allocates a unique directory under `Path.Combine(Path.GetTempPath(), $"winshift-e2e-{Guid.NewGuid():N}")` containing `sandbox/`, `host-artifacts/`, and `work/`.
2. **Containment Guard**: `E2ESandboxWorkspace.EnsureContainedInWorkspace(hostPath)` resolves canonical paths, rejects `..` traversal, rejects live/dangling symlinks escaping the workspace root, and throws `UnauthorizedAccessException` on any escape attempt.
3. **Zero Host OS Mutation**: No E2E test ever writes to the host OS registry, host user profile (`$HOME` / `%USERPROFILE%`), host `C:\`, or the Git repository working tree.
4. **Deterministic Cleanup**: `E2ESandboxWorkspace.Dispose()` clears read-only attributes if set, retries transient file locks cleanly, and deletes the entire `winshift-e2e-<guid>` root unconditionally — even when a test fails or throws. Zero `/tmp/winshift-e2e-*` directories may remain after any test run.

---

## 2. Complete Feature Inventory (`F-01..F-65` -> `U-01..U-10`, 0 Unassigned)

Every one of the 65 requirements (`F-01..F-65`) in `PROJECT.md` (derived from `ORIGINAL_REQUEST.md`) maps to exactly **one primary User Capability Area (`U-01..U-10`)** with **0 unassigned** and **0 duplicates**.

### 2.1 Canonical Capability Bucket Summary

| Group | User Capability Area | Primary Features |
|---|---|---:|
| **U-01** | System Discovery, Multi-Source App Inventory, Host-Safe Sandbox & CLI Foundation (`scan`) | 4 |
| **U-02** | Encrypted Backup, `.wshift` Argon2id+AES-256-GCM Container, Zero-Plaintext Hygiene & Verify (`backup`, `verify`) | 5 |
| **U-03** | Two-Tier Full Snapshot Rollback & Bare-Metal Recovery (`revert`, Tier 1 + Tier 2 VSS/`wbadmin`/`DISM`) | 5 |
| **U-04** | Exact Personal Clone Cross-PC Migration & Honest 3-Way DPAPI Workflow (`plan-migrate`, `apply-migrate`) | 5 |
| **U-05** | Hard Safety Gate (Backup-First), Dry-Run Confirmation Tokens, Least-Privilege UAC & Opt-In Guardrails (`plan-resale`) | 5 |
| **U-06** | Resale / Sanitized Handover — Clean-Profile Inheritance, Selective 3-State Apps & Radical Wipe (`apply-resale`) | 11 |
| **U-07** | Post-Sanitize Forensic Privacy Auditor, Token Redaction & Dual-Format Reports (`audit`) | 3 |
| **U-08** | Declarative Community Manifest Engine, Draft 2020-12 Schema & 6 Production Ecosystems (`manifests/*.yaml`) | 9 |
| **U-09** | Dark Thin Desktop GUI Wizard, 3-State Checklist, Gate Status UI & Zero-Business-Logic Boundary (`WinShift.Gui`) | 5 |
| **U-10** | OSS Documentation, Threat Model, DPAPI/Recovery Guides, CI/CD, WinGet Packaging & AC Verification | 13 |
| **Total** | **All 65 Features Covered (`0` Unassigned)** | **65** |

### 2.2 Authoritative 65-Feature Mapping Table (`F-01..F-65`)

| ID | Feature | Primary `U-xx` | Secondary Tags | Authoritative Sources |
|---|---|---|---|---|
| **F-01** | OSS Windows 10/11 App Identity (`WinShift`) | **U-10** | — | `ORIGINAL_REQUEST.md` L5–7, L67; `PROJECT.md` L14, L119; `docs/adr/0001-tech-stack.md` L6 |
| **F-02** | Mode 1 — Full Snapshot & Revert | **U-03** | `U-02` | `ORIGINAL_REQUEST.md` L9, L45–48; `PROJECT.md` L15, L120; `ARCHITECTURE.md` L5 |
| **F-03** | Mode 2 — Exact Personal Clone | **U-04** | — | `ORIGINAL_REQUEST.md` L10, L21–24; `PROJECT.md` L16, L121; `ARCHITECTURE.md` L6 |
| **F-04** | Mode 3 — Resale / Sanitized Handover | **U-06** | — | `ORIGINAL_REQUEST.md` L11, L26–44; `PROJECT.md` L17–19, L122; `ARCHITECTURE.md` L7 |
| **F-05** | Hard Safety Gate (Backup-First Gate) | **U-05** | — | `ORIGINAL_REQUEST.md` L18, L87, L92; `PROJECT.md` L18, L123, L276–280; `ARCHITECTURE.md` L92–98 |
| **F-06** | Dry-Run by Default & Plan Confirmation Token | **U-05** | — | `ORIGINAL_REQUEST.md` L19, L87, L92; `PROJECT.md` L124, L281; `ARCHITECTURE.md` L100–103 |
| **F-07** | Authenticated Encryption at Rest (`.wshift` Argon2id + chunked AES-256-GCM) | **U-02** | — | `ORIGINAL_REQUEST.md` L20, L86, L91; `PROJECT.md` L125, L241–263; `ARCHITECTURE.md` L113–148 |
| **F-08** | Zero Plaintext Secrets & Log Redaction (`ILogRedactor` + `ZeroMemory`) | **U-02** | `U-07` | `ORIGINAL_REQUEST.md` L20; `PROJECT.md` L126, L254, L259, L262; `ARCHITECTURE.md` L105–109; `docs/THREAT_MODEL_RESALE.md` L101 |
| **F-09** | Honest 3-Way DPAPI Classification (`portable` / `dpapi` / `personal`) | **U-04** | — | `ORIGINAL_REQUEST.md` L21–24, L61, L94; `PROJECT.md` L127, L230; `ARCHITECTURE.md` L163–171; `docs/DPAPI_AND_MIGRATION.md` L33–65 |
| **F-10** | DPAPI Guided Export / Re-Login Workflow (Never raw-copy DPAPI/ABE v20) | **U-04** | — | `ORIGINAL_REQUEST.md` L23, L94; `PROJECT.md` L16, L128; `docs/DPAPI_AND_MIGRATION.md` L14–29, L69–91 |
| **F-11** | UAC Least-Privilege Separation (`asInvoker` + on-demand elevation) | **U-05** | `U-09` | `ORIGINAL_REQUEST.md` L70; `PROJECT.md` L31, L129; `ARCHITECTURE.md` L83–86; `src/Cli/app.manifest` L7; `src/Gui/app.manifest` L7 |
| **F-12** | Host-Safe Sandboxed Execution Guarantee (PAL + `--sandbox-root`) | **U-01** | `U-01..U-10` | `ORIGINAL_REQUEST.md` L76, L91; `PROJECT.md` L28–30, L130, L265–273; `ARCHITECTURE.md` L233–273 |
| **F-13** | `HKLM` System Tweaks Preservation on Resale | **U-06** | — | `ORIGINAL_REQUEST.md` L29; `PROJECT.md` L19, L131; `docs/THREAT_MODEL_RESALE.md` L9 |
| **F-14** | `HKCU` Export, `Default\NTUSER.DAT` Injection & `DISM` OEM Associations | **U-06** | — | `ORIGINAL_REQUEST.md` L30, L87; `PROJECT.md` L19, L132; `ARCHITECTURE.md` L194–197, L218; `docs/THREAT_MODEL_RESALE.md` L37–38, L75 |
| **F-15** | Windhawk Preservation & Hardcoded Personal Path Scrubbing | **U-06** | `U-08` | `ORIGINAL_REQUEST.md` L31; `PROJECT.md` L19, L133; `ARCHITECTURE.md` L157, L198; `docs/THREAT_MODEL_RESALE.md` L60 |
| **F-16** | Multi-Source App Discovery (WinGet, Reg 64/32, Store Appx, Portable) | **U-01** | — | `ORIGINAL_REQUEST.md` L33, L47; `PROJECT.md` L15, L134; `ARCHITECTURE.md` L5, L244 |
| **F-17** | 3-State Selective App Selector (`KeepClean` / `UninstallCompletely` / `KeepIntact`) | **U-06** | `U-09` | `ORIGINAL_REQUEST.md` L32–36, L88; `PROJECT.md` L19, L135; `docs/THREAT_MODEL_RESALE.md` L73 |
| **F-18** | Clean Buyer Local Admin Creation (`NetUserAdd` + SID `S-1-5-32-544`) | **U-06** | — | `ORIGINAL_REQUEST.md` L38, L87; `PROJECT.md` L19, L136; `ARCHITECTURE.md` L202; `docs/THREAT_MODEL_RESALE.md` L39, L76 |
| **F-19** | Old Personal Profile Complete Removal (`Win32_UserProfile`/`DeleteProfileW`, 2-phase) | **U-06** | — | `ORIGINAL_REQUEST.md` L27, L39; `PROJECT.md` L19, L137; `ARCHITECTURE.md` L207–209; `docs/THREAT_MODEL_RESALE.md` L40, L48, L77 |
| **F-20** | Account, Cloud & Wireless Identity Wipe (OneDrive unlink FIRST, MSA, CredMan, OpenSSH `Agent\Keys`, Wi-Fi, BT `BTHPORT`) | **U-06** | — | `ORIGINAL_REQUEST.md` L39; `PROJECT.md` L19, L138; `ARCHITECTURE.md` L200–201; `docs/THREAT_MODEL_RESALE.md` L63, L74 |
| **F-21** | OS Forensic Artifact & Cache Cleanup (`WSearch` `Windows.edb`+`Windows.db*`, EventLogs, Prefetch, Recent/JumpLists, ShellBags, Thumbcache, WebView2, DeliveryOpt, WER, `bam\State`) | **U-06** | — | `ORIGINAL_REQUEST.md` L27, L39; `PROJECT.md` L19, L139; `ARCHITECTURE.md` L210–211; `docs/THREAT_MODEL_RESALE.md` L49–58, L64 |
| **F-22** | Guaranteed Personal Ecosystem Destruction (`.gemini`, `.ssh`, `.gnupg`, browsers, Discord, Steam, Epic, PhoneBox `.bak`, custom keys) | **U-06** | `U-07` | `ORIGINAL_REQUEST.md` L40; `PROJECT.md` L19, L140; `docs/THREAT_MODEL_RESALE.md` L61 |
| **F-23** | Optional SSD TRIM, Local VSS Shadow Warning & Opt-In `cipher /w` (SSD wear ack) | **U-05** | `U-06` | `ORIGINAL_REQUEST.md` L41; `PROJECT.md` L19, L141; `ARCHITECTURE.md` L103, L212; `docs/THREAT_MODEL_RESALE.md` L62, L114–115 |
| **F-24** | Post-Sanitize Forensic Privacy Auditor (17 vectors + `RegexOptions.NonBacktracking` secret suite) | **U-07** | — | `ORIGINAL_REQUEST.md` L42–43, L87; `PROJECT.md` L142; `docs/THREAT_MODEL_RESALE.md` L81–104 |
| **F-25** | Dual-Format Audit Report (`audit-report.html` + `audit-report.json` + SHA-256 digest) | **U-07** | — | `ORIGINAL_REQUEST.md` L43; `PROJECT.md` L143; `ARCHITECTURE.md` L40–41, L214; `docs/THREAT_MODEL_RESALE.md` L83, L101 |
| **F-26** | Tier 1 App & Configuration Snapshot (versioned manifest, hives, services, power plans, Windhawk, Antigravity, app versions) | **U-02** | — | `ORIGINAL_REQUEST.md` L47; `PROJECT.md` L144; `ARCHITECTURE.md` L228; `docs/RECOVERY_GUIDE.md` L9–15, L50 |
| **F-27** | Tier 1 Selective & Bulk Revert (`revert` after dry-run & confirmation) | **U-03** | — | `ORIGINAL_REQUEST.md` L9, L47, L87; `PROJECT.md` L145; `ARCHITECTURE.md` L228; `docs/RECOVERY_GUIDE.md` L48–68 |
| **F-28** | Tier 2 VSS / System Image Integration (`SRSetRestorePointW` throttle bypass + `wbadmin`/`DISM` `.wim` hooks) | **U-03** | — | `ORIGINAL_REQUEST.md` L48; `PROJECT.md` L146; `ARCHITECTURE.md` L229; `docs/RECOVERY_GUIDE.md` L71–156 |
| **F-29** | Tier 2 Full-Disk Image Hook & Recovery Guide (`docs/RECOVERY_GUIDE.md` WinRE runbook) | **U-03** | `U-10` | `ORIGINAL_REQUEST.md` L48; `PROJECT.md` L57, L147; `docs/RECOVERY_GUIDE.md` L1–188 |
| **F-30** | Declarative Manifest Engine (zero hardcoded app paths; YAML/JSON + custom `--manifests-dir`) | **U-08** | — | `ORIGINAL_REQUEST.md` L52–53; `PROJECT.md` L148; `ARCHITECTURE.md` L151–154 |
| **F-31** | Manifest JSON Schema (`schemas/manifest.schema.json`, Draft 2020-12) | **U-08** | — | `ORIGINAL_REQUEST.md` L53, L61, L75, L85, L93; `PROJECT.md` L149, L220–239; `schemas/manifest.schema.json` L1–780 |
| **F-32** | `manifests/windows-tweaks.yaml` | **U-08** | — | `ORIGINAL_REQUEST.md` L54, L86; `PROJECT.md` L61, L150; `ARCHITECTURE.md` L156 |
| **F-33** | `manifests/windhawk.yaml` | **U-08** | — | `ORIGINAL_REQUEST.md` L55, L86, L93; `PROJECT.md` L62, L151; `ARCHITECTURE.md` L157 |
| **F-34** | `manifests/antigravity.yaml` | **U-08** | — | `ORIGINAL_REQUEST.md` L56, L86, L93; `PROJECT.md` L63, L152; `ARCHITECTURE.md` L158 |
| **F-35** | `manifests/browsers.yaml` | **U-08** | — | `ORIGINAL_REQUEST.md` L57, L86; `PROJECT.md` L64, L153; `ARCHITECTURE.md` L159 |
| **F-36** | `manifests/gaming-comms.yaml` | **U-08** | — | `ORIGINAL_REQUEST.md` L58, L86; `PROJECT.md` L65, L154; `ARCHITECTURE.md` L160 |
| **F-37** | `manifests/dev-tools.yaml` | **U-08** | — | `ORIGINAL_REQUEST.md` L59, L86; `PROJECT.md` L66, L155; `ARCHITECTURE.md` L161 |
| **F-38** | Thin Scriptable CLI & Deterministic Exit Codes `0..7` | **U-01** | `U-01..U-08` | `ORIGINAL_REQUEST.md` L67, L73; `PROJECT.md` L24, L156, L283–295; `ARCHITECTURE.md` L277–288 |
| **F-39** | CLI `scan` | **U-01** | — | `ORIGINAL_REQUEST.md` L73, L86; `PROJECT.md` L157 |
| **F-40** | CLI `backup` | **U-02** | — | `ORIGINAL_REQUEST.md` L73, L86; `PROJECT.md` L158 |
| **F-41** | CLI `verify` | **U-02** | `U-05` | `ORIGINAL_REQUEST.md` L73, L86; `PROJECT.md` L159; `docs/RECOVERY_GUIDE.md` L26, L186 |
| **F-42** | CLI `plan-migrate` | **U-04** | — | `ORIGINAL_REQUEST.md` L73, L86; `PROJECT.md` L160; `docs/DPAPI_AND_MIGRATION.md` L71 |
| **F-43** | CLI `apply-migrate` | **U-04** | — | `ORIGINAL_REQUEST.md` L73, L87; `PROJECT.md` L161; `docs/DPAPI_AND_MIGRATION.md` L71 |
| **F-44** | CLI `plan-resale` | **U-05** | `U-06` | `ORIGINAL_REQUEST.md` L73, L86; `PROJECT.md` L162 |
| **F-45** | CLI `apply-resale` | **U-06** | `U-05` | `ORIGINAL_REQUEST.md` L73, L87, L92; `PROJECT.md` L163 |
| **F-46** | CLI `audit` | **U-07** | — | `ORIGINAL_REQUEST.md` L73, L87; `PROJECT.md` L164; `docs/THREAT_MODEL_RESALE.md` L83 |
| **F-47** | CLI `revert` | **U-03** | — | `ORIGINAL_REQUEST.md` L73, L87; `PROJECT.md` L165; `docs/RECOVERY_GUIDE.md` L55–65 |
| **F-48** | Modern Dark Thin Desktop GUI (`Avalonia 11.3.24` Dark Fluent, zero business logic) | **U-09** | — | `ORIGINAL_REQUEST.md` L67, L69, L74, L88; `PROJECT.md` L25, L166, L297–299; `ARCHITECTURE.md` L79–81 |
| **F-49** | 3-Mode Guided GUI Wizard | **U-09** | — | `ORIGINAL_REQUEST.md` L74, L88; `PROJECT.md` L167 |
| **F-50** | Interactive 3-State GUI App Checklist + `KeepIntact` Warning Dialog | **U-09** | — | `ORIGINAL_REQUEST.md` L33–36, L74, L88; `PROJECT.md` L168 |
| **F-51** | GUI Dry-Run Diff Preview & Live Safety Gate Status UI | **U-09** | — | `ORIGINAL_REQUEST.md` L19, L74; `PROJECT.md` L169 |
| **F-52** | GUI On-Demand UAC Prompt & Integrated Privacy Audit Viewer | **U-09** | — | `ORIGINAL_REQUEST.md` L43, L70; `PROJECT.md` L170 |
| **F-53** | `ARCHITECTURE.md` | **U-10** | — | `ORIGINAL_REQUEST.md` L85; `PROJECT.md` L49, L171; `ARCHITECTURE.md` L1–289 |
| **F-54** | `docs/adr/0001-tech-stack.md` | **U-10** | — | `ORIGINAL_REQUEST.md` L68, L85; `PROJECT.md` L54, L172; `docs/adr/0001-tech-stack.md` L1–99 |
| **F-55** | Resale Threat Model (`docs/THREAT_MODEL_RESALE.md`) | **U-10** | — | `ORIGINAL_REQUEST.md` L85; `PROJECT.md` L55, L173; `docs/THREAT_MODEL_RESALE.md` L1–119 |
| **F-56** | `README.md` (Mermaid 3-mode flow, DPAPI matrix, Resale warnings, quickstart) | **U-10** | — | `ORIGINAL_REQUEST.md` L78, L94, L95; `PROJECT.md` L48, L174 |
| **F-57** | `SECURITY.md` | **U-10** | — | `ORIGINAL_REQUEST.md` L78, L95; `PROJECT.md` L50, L175 |
| **F-58** | `CONTRIBUTING.md` | **U-10** | — | `ORIGINAL_REQUEST.md` L78; `PROJECT.md` L51, L176 |
| **F-59** | `LICENSE` (MIT) | **U-10** | — | `ORIGINAL_REQUEST.md` L78, L95; `PROJECT.md` L47, L177 |
| **F-60** | Sandboxed Core Unit/Integration Tests (`>=80%` `[WinShift.Core]*` Coverage) | **U-10** | `U-01..U-10` | `ORIGINAL_REQUEST.md` L76, L84, L91; `PROJECT.md` L32, L178 |
| **F-61** | Realistic Windhawk, Antigravity & All-6 Manifest Fixtures | **U-08** | — | `ORIGINAL_REQUEST.md` L86, L93; `PROJECT.md` L105, L179 |
| **F-62** | CI Workflow (`.github/workflows/ci.yml`) | **U-10** | — | `ORIGINAL_REQUEST.md` L77, L91, L95; `PROJECT.md` L74, L180 |
| **F-63** | Release Workflow (`.github/workflows/release.yml`) | **U-10** | — | `ORIGINAL_REQUEST.md` L77, L95; `PROJECT.md` L75, L181 |
| **F-64** | WinGet Manifest Template (`packaging/winget/`, Schema `1.10.0`) | **U-10** | — | `ORIGINAL_REQUEST.md` L77; `PROJECT.md` L33, L67–71, L182 |
| **F-65** | Acceptance Criteria 1–5 End-to-End Verification | **U-10** | `U-01..U-10` | `ORIGINAL_REQUEST.md` L90–95; `PROJECT.md` L183 |

---

## 3. Unambiguous Public CLI Opaque-Box Contract (Authoritative for `M6A`)

### 3.1 Executable, Manifest & Binary Resolution

- **Assembly / Binary Name**: `winshift` (`src/Cli/WinShift.Cli.csproj` sets `<AssemblyName>winshift</AssemblyName>`, `<OutputType>Exe</OutputType>`).
- **UAC Manifest**: `src/Cli/app.manifest` declares `<requestedExecutionLevel level="asInvoker" uiAccess="false" />`, Windows 10/11 `<supportedOS>`, and `<longPathAware>true</longPathAware>`.
- **E2E Invocation Path**: `WinShiftCliRunner` MUST locate `<repoRoot>/src/Cli/bin/<Configuration>/<TFM>/winshift.dll` (built via the `ReferenceOutputAssembly="false"` build-order dependency in `WinShift.E2E.Tests.csproj`) and invoke `dotnet <winshift.dll> <args...>`.
  - **CRITICAL**: Never invoke `<AppContext.BaseDirectory>/winshift`; MSBuild copies an orphan apphost without `winshift.dll` or `Spectre.Console*.dll`.

### 3.2 Common Options (Available on All 9 Subcommands)

| Option | Argument | Semantics |
|---|---|---|
| `--manifests-dir <host-dir>` | Host filesystem path | Overrides default `manifests/` discovery directory. Resolved on the **host** filesystem. |
| `--sandbox-root <host-dir>` | Host filesystem path | Binds `WinShift.Cli` to `FileBackedSandboxPlatform(<host-dir>)` instead of the real host OS. |
| `--json` | Boolean flag | Emits a **single valid camelCase JSON object** on stdout with string enums and zero ANSI/banners/spinners. Diagnostics/logs go to stderr only. |
| `--verbose` | Boolean flag | Enables verbose diagnostic output on stderr (never pollutes `--json` stdout; never logs secrets). |

### 3.3 Host-Path vs Virtual Sandbox-Path Routing Rules (When `--sandbox-root` Is Set)

| Path Class | CLI Flags / Positional Args | Resolution Target |
|---|---|---|
| **Host Filesystem Paths** | `--sandbox-root <dir>`, `--manifests-dir <dir>`, `--passphrase-file <path>`, `--app-policies-file <path>` | Resolved on the **host OS filesystem** (Linux or Windows). |
| **Virtual Windows Sandbox Paths** | `--output <vdir>`, `--from <vdir>`, `--backup-dir <vdir>`, `--audit-output-dir <vdir>`, `--output-dir <vdir>` (on `audit`), `--tier2-target <vpath>`, `--write-recovery-guide <vdir>`, `--custom-forbidden-path <vpath>`, positional `verify <bundle-vdir>` | Resolved strictly as **virtual Windows paths** (`C:\...`, `D:\...`, `E:\...`, `\\NAS\backup\...`) through `FileBackedSandboxPlatform.FileSystem` (`WindowsPathNormalizer` + `SandboxPathGuard`). |

### 3.4 Exact Command-Line Contract for All 9 Subcommands

1. **`scan`** — Discover ecosystems, 4-source app inventory, 3-way classification counts, and DPAPI notices (read-only, unprivileged):
   ```text
   winshift scan [--manifests-dir <host-dir>] [--sandbox-root <host-dir>] [--json] [--verbose]
   ```
   - `--json` stdout: `ScanResult` (camelCase).

2. **`backup`** — Create encrypted `.wshift` snapshot and/or personal clone (dry-run by default without `--apply`):
   ```text
   winshift backup --output <vdir>
     [--mode <snapshot|clone|full>]
     [--passphrase-env <VAR> | --passphrase-file <host-path>]
     [--apply --confirm-token <hex>]
     [--paranoid]
     [--create-restore-point]
     [--tier2-hook <none|wbadmin|dism>]
     [--tier2-target <vpath>]
     [--allow-system-drive]
     [--manifests-dir <host-dir>] [--sandbox-root <host-dir>] [--json] [--verbose]
   ```
   - Default `--mode`: `full` (`BackupKind.CombinedSnapshotAndClone`, setting BOTH `capabilities.revertSnapshot: true` AND `capabilities.personalClone: true`).
     - `snapshot` -> `BackupKind.FullSnapshot` (`revertSnapshot: true, personalClone: false`)
     - `clone` -> `BackupKind.PersonalClone` (`revertSnapshot: false, personalClone: true`)
     - `full` -> `BackupKind.CombinedSnapshotAndClone` (`revertSnapshot: true, personalClone: true`)
   - Default `--tier2-hook`: `none`.
   - Without `--apply`: runs Dry-Run (`wasDryRun: true`), emits `BackupResult` with full `plan` + deterministic `confirmationToken`, writes **zero** files, exits `0`.
   - With `--apply`: requires valid matching `--confirm-token <hex>` (else exit `4`) and non-empty passphrase via `--passphrase-env`, `--passphrase-file`, or stdin (else exit `2`).
   - `--paranoid`: selects `Argon2Parameters.Paranoid` (`262144 KiB`, `4` iterations, `4` parallelism); default is `Argon2Parameters.Standard` (`65536 KiB`, `3`, `4`).
   - `--json` stdout: `BackupResult` (camelCase).

3. **`verify`** — Verify bundle integrity (`SHA256SUMS.txt`, `.wshift` v1 header, optional `--deep` AEAD decrypt + inner hashes, and Resale Safety Gate status):
   ```text
   winshift verify <bundle-vdir>
     [--deep --passphrase-env <VAR> | --passphrase-file <host-path>]
     [--check-resale-gate]
     [--sandbox-root <host-dir>] [--json] [--verbose]
   ```
   - Without `--deep`: validates `SHA256SUMS.txt`, `bundle-meta.json`, `.wshift` v1 fixed header & KDF bounds, and (when `--check-resale-gate` is set, default `true`) `ISafetyGate` eligibility.
   - With `--deep`: additionally derives keys and authenticates/decrypts every `.wshift` AEAD chunk and verifies inner entry SHA-256 hashes. Wrong passphrase or tampered ciphertext/header returns exit `5`.
   - `--json` stdout: `VerifyResult` (camelCase). On integrity/crypto failure, returns exit `5` and still emits valid `VerifyResult` JSON when `--json` is set.

4. **`plan-migrate`** — Compute dry-run cross-PC migration plan with explicit DPAPI exclusions and guided re-login notices (read-only):
   ```text
   winshift plan-migrate --from <bundle-vdir>
     [--passphrase-env <VAR> | --passphrase-file <host-path>]
     [--components <csv>]
     [--manifests-dir <host-dir>] [--sandbox-root <host-dir>] [--json] [--verbose]
   ```
   - `--components <csv>`: optional comma-separated manifest IDs (e.g., `windhawk,antigravity`). Empty/omitted = all manifests in bundle.
   - `--json` stdout: `MigrationPlan` (camelCase, containing `plan` = `DryRunPlan` with `confirmationToken`).

5. **`apply-migrate`** — Apply confirmed cross-PC personal clone migration (never raw-copies DPAPI stores):
   ```text
   winshift apply-migrate --from <bundle-vdir> --confirm-token <hex>
     [--passphrase-env <VAR> | --passphrase-file <host-path>]
     [--components <csv>]
     [--manifests-dir <host-dir>] [--sandbox-root <host-dir>] [--json] [--verbose]
   ```
   - Requires matching `--confirm-token <hex>` from `plan-migrate` (else exit `4`) and valid passphrase (wrong passphrase/tampered bundle = exit `5`).
   - `--json` stdout: `MigrationResult` (camelCase).

6. **`plan-resale`** — Evaluate Hard Safety Gate and compute dry-run Resale / Sanitized Handover plan (read-only, unprivileged):
   ```text
   winshift plan-resale --backup-dir <vdir>
     [--new-admin <name>]
     [--seller-user <name>]
     [--seller-email <email>]...
     [--custom-marker <text>]...
     [--app-policy <appId=KeepClean|UninstallCompletely|KeepIntact>]...
     [--app-policies-file <host-json>]
     [--confirm-keep-intact <appId>]...
     [--enable-trim | --no-trim]
     [--enable-cipher-w] [--ack-ssd-wear]
     [--purge-vss-shadows] [--ack-vss-purge]
     [--audit-output-dir <vdir>]
     [--manifests-dir <host-dir>] [--sandbox-root <host-dir>] [--json] [--verbose]
   ```
   - Defaults: `--new-admin Owner`, `--enable-trim` = `true`, `--enable-cipher-w` = `false`, `--purge-vss-shadows` = `false`, `--audit-output-dir C:\Users\Public\WinShift\Audit`.
   - Repeatable options: `--seller-email`, `--custom-marker`, `--app-policy`, `--confirm-keep-intact`.
   - `--app-policies-file <host-json>`: JSON array of `{ "appId": "...", "appName": "...", "policy": "KeepClean|UninstallCompletely|KeepIntact", "confirmedNoPersonalData": false }` (matching `ResaleAppDecision`).
   - If the Hard Safety Gate fails, `plan-resale` returns exit code **`3`** (`SafetyGateBlocked`) and emits the full `ResalePlan` JSON (with `safetyGate.passed == false` and populated `safetyGate.violations`) when `--json` is set.
   - If the Hard Safety Gate passes, returns exit `0` and emits `ResalePlan` JSON with deterministic `plan.confirmationToken`, `localVssShadowCount`, `hasBitLockerWarning`, `requiresDeferredPhase2`, `requiresKeepIntactConfirmation`, and `requiresCipherWWearAcknowledgement`.

7. **`apply-resale`** — Execute confirmed, elevated 2-Phase Clean-Profile Inheritance Resale + automatic Post-Sanitize Privacy Audit:
   ```text
   winshift apply-resale --backup-dir <vdir> --confirm-token <hex>
     [--new-admin <name>]
     [--new-admin-password-env <VAR>]
     [--seller-user <name>]
     [--seller-email <email>]...
     [--custom-marker <text>]...
     [--app-policy <appId=KeepClean|UninstallCompletely|KeepIntact>]...
     [--app-policies-file <host-json>]
     [--confirm-keep-intact <appId>]...
     [--enable-trim | --no-trim]
     [--enable-cipher-w] [--ack-ssd-wear]
     [--purge-vss-shadows] [--ack-vss-purge]
     [--audit-output-dir <vdir>]
     [--manifests-dir <host-dir>] [--sandbox-root <host-dir>] [--json] [--verbose]
   ```
   - Defaults: `--new-admin Owner`, `--audit-output-dir C:\Users\Public\WinShift\Audit`.
   - **Non-Bypassable Safety Gate**: No `--force` or `--skip-gate` flag exists; passing any unknown bypass flag returns exit `2`.
   - `--json` stdout: `ResaleResult` (camelCase, including embedded `auditReport` and `auditReportOutput`). If post-sanitize audit verdict is `Fail`, returns exit `7` (`AuditFailed`) while still emitting the full `ResaleResult` JSON and writing redacted reports.

8. **`audit`** — Run standalone Post-Sanitize Forensic Privacy Auditor across all 17 vectors and optionally render dual-format reports:
   ```text
   winshift audit
     [--seller-user <name>]
     [--seller-sid <sid>]
     [--seller-email <email>]...
     [--custom-marker <text>]...
     [--custom-forbidden-path <vpath>]...
     [--output-dir <vdir>]
     [--manifests-dir <host-dir>] [--sandbox-root <host-dir>] [--json] [--verbose]
   ```
   - `--json` stdout:
     ```json
     {
       "report": { /* exact camelCase AuditReport DTO */ },
       "output": { /* exact camelCase AuditReportOutput DTO, or null if --output-dir omitted */ }
     }
     ```
   - Exit code: `0` when `report.verdict` is `"Pass"` or `"PassWithWarnings"`; **`7`** (`AuditFailed`) when `report.verdict` is `"Fail"` (any `High` or `Critical` finding). On exit `7`, stdout MUST still emit the complete valid JSON object and write redacted `audit-report.json` + `audit-report.html` when `--output-dir` is specified.

9. **`revert`** — Roll back Tier 1 system/application state from an encrypted snapshot (dry-run by default without `--apply`):
   ```text
   winshift revert --from <bundle-vdir>
     [--passphrase-env <VAR> | --passphrase-file <host-path>]
     [--components <csv>]
     [--apply --confirm-token <hex>]
     [--write-recovery-guide <vdir>]
     [--manifests-dir <host-dir>] [--sandbox-root <host-dir>] [--json] [--verbose]
   ```
   - Without `--apply`: dry-run preview (`wasDryRun: true`, zero mutations, exit `0`, emits `RevertResult` whose `plan` is `RevertPlan` containing `plan.confirmationToken`).
   - With `--apply`: requires matching `--confirm-token <hex>` (exit `4`), Administrator elevation (exit `6`), and valid passphrase (exit `5` on wrong passphrase/tampered archive).
   - `--write-recovery-guide <vdir>`: writes `RECOVERY_GUIDE.md` into `<vdir>` and sets `recoveryGuidePath` in `RevertResult`.
   - `--json` stdout: `RevertResult` (camelCase).

### 3.5 Passphrase Input & Secret Hygiene Contract

1. Allowed passphrase sources: `--passphrase-env <VAR>`, `--passphrase-file <host-path>`, or masked interactive stdin.
2. `--passphrase-file <host-path>` reads UTF-8 text and strips at most **one** trailing `\r\n` or `\n` (preserving intentional leading/trailing spaces inside a passphrase, while rejecting empty or whitespace-only passphrases).
3. Raw CLI argument `--passphrase <value>` MUST be rejected with exit code **`2`** (`InvalidArgumentsOrSchema`).
4. Missing, empty, or whitespace-only passphrases (or unset env var / missing passphrase file) MUST be rejected with exit code **`2`**.
5. Passphrases, `--new-admin-password-env` values, and canary secrets MUST be registered with `ILogRedactor` and MUST NEVER appear in stdout, stderr, logs, `bundle-meta.json`, `.wshift` public header JSON, `audit-report.json`, or `audit-report.html`.

### 3.6 `--json` Serialization & Error Envelope Contract

- JSON serialization options across ALL CLI commands:
  - `PropertyNamingPolicy = JsonNamingPolicy.CamelCase`
  - `Converters = { new JsonStringEnumConverter() }` (PascalCase enum tokens matching frozen M1 enum member names, e.g., `"Success"`, `"KeepClean"`, `"Fail"`, `"ExternalRemovable"`).
  - Exactly **one** root JSON object on stdout, zero ANSI escape sequences, zero progress bars/banners on stdout.
- Error JSON envelope (emitted on stdout when `--json` is set and a command fails before producing a typed domain result, such as exit `2`, `4`, `6`, or unhandled `1`):
  ```json
  {
    "exitCode": 2,
    "errorCode": "INVALID_ARGUMENTS",
    "message": "Human-readable redacted diagnostic message."
  }
  ```
  *(When a command has a typed failure DTO — e.g., `plan-resale` exit `3` with `ResalePlan`, `verify` exit `5` with `VerifyResult`, `audit` exit `7` with `{ report, output }`, `apply-resale` exit `7` with `ResaleResult` — it emits that typed DTO directly on stdout.)*

### 3.7 Deterministic Exit Codes (`WinShiftExitCode` `0..7`) & Precedence Order

| Code | Enum Member | Meaning |
|---:|---|---|
| `0` | `Success` | Operation succeeded, dry-run plan generated with zero mutations, or audit `Pass` / `PassWithWarnings` |
| `1` | `UnhandledError` | Unexpected runtime or I/O error |
| `2` | `InvalidArgumentsOrSchema` | Unknown subcommand/option, malformed arguments, raw `--passphrase`, empty passphrase, or Manifest JSON Schema failure |
| `3` | `SafetyGateBlocked` | Hard Safety Gate blocked Resale (missing/C:-resident/loopback/unverified/single-capability backup) |
| `4` | `ConfirmationRequired` | Missing/mismatched `--confirm-token`, unconfirmed `KeepIntact`, unacknowledged `--enable-cipher-w` (`--ack-ssd-wear`), or unacknowledged `--purge-vss-shadows` (`--ack-vss-purge`) |
| `5` | `CryptoOrIntegrityFailure` | Wrong passphrase, AEAD tag failure, malformed `.wshift` header/KDF DoS bounds, or SHA-256 mismatch on verify/migrate/revert |
| `6` | `ElevationRequired` | UAC Administrator elevation required for system-mutating action (`apply-resale`, `revert --apply`, elevated `apply-migrate`) |
| `7` | `AuditFailed` | Post-Sanitize Privacy Audit detected `High` or `Critical` residual PII, profile, or secret token findings |

**Authoritative Exit-Code Precedence Order (e.g., on `apply-resale`)**:
`2` (Argument/Schema validation) -> `3` (Hard Safety Gate) -> `4` (Confirmation Token & Opt-In Risk Acknowledgements) -> `6` (UAC Elevation Check) -> `5` (Crypto/Integrity) -> `0` / `7` (Execution & Post-Sanitize Audit Verdict).

---

## 4. Unambiguous Public GUI `AutomationId` / `Name` Visual-Tree Contract (Authoritative for `M6B`)

### 4.1 Headless Sandbox Binding (Zero ViewModel Coupling)

`WinShift.E2E.Tests` NEVER references M6B ViewModel classes or internal DI containers. Instead, `WinShift.Gui.MainWindow` (via its parameterless constructor `public MainWindow()`) MUST read two optional environment variables when bootstrapping its Core service host:

- **`WINSHIFT_SANDBOX_ROOT`**: When non-empty, `MainWindow` binds its `WinShift.Core` container to `new FileBackedSandboxPlatform(Environment.GetEnvironmentVariable("WINSHIFT_SANDBOX_ROOT")!)` instead of the real host OS.
- **`WINSHIFT_MANIFESTS_DIR`**: When non-empty, `MainWindow` configures `ScanRequest` / planner / auditor manifest loading to use that host directory.

This allows `GuiHeadlessDriver` to open `new MainWindow()` cleanly in `[AvaloniaFact]` tests against both M1 and M6B with zero code changes!

### 4.2 Authoritative `AutomationProperties.AutomationId` Control Contract

Every interactive and verification-critical control in `WinShift.Gui` MUST set the exact `AutomationProperties.AutomationId` below:

| Area | `AutomationId` | Control Type | Purpose / Contract |
|---|---|---|---|
| **Wizard** | `Wizard.Root` | `Control` / `Panel` | Root wizard container |
| | `Wizard.ModeSelector` | `Control` (`TabControl`/`ListBox`/`ItemsControl`) | 3-mode selector container |
| | `Wizard.Mode.SnapshotRevert` | `Button` / `ToggleButton` / `RadioButton` | Selects Mode 1 (Full Snapshot & Revert) |
| | `Wizard.Mode.PersonalClone` | `Button` / `ToggleButton` / `RadioButton` | Selects Mode 2 (Exact Personal Clone) |
| | `Wizard.Mode.ResaleHandover` | `Button` / `ToggleButton` / `RadioButton` | Selects Mode 3 (Resale / Sanitized Handover) |
| | `Wizard.StepIndicator` | `TextBlock` | Current step title/progress text |
| | `Wizard.NextButton` | `Button` | Advances wizard step |
| | `Wizard.BackButton` | `Button` | Returns to previous wizard step |
| **UAC** | `Uac.PrivilegeBadge` | `TextBlock` | Displays current privilege level (`Standard User (asInvoker)` vs `Administrator (Elevated)`) |
| | `Uac.ElevateButton` | `Button` | On-demand elevation action (visible/enabled when non-elevated and entering elevated steps) |
| | `Uac.ElevationBanner` | `Control` | Explains why elevation is needed only for system-mutating steps |
| **Scan** | `Scan.RunButton` | `Button` | Triggers `IScannerService.ScanAsync` |
| | `Scan.StatusText` | `TextBlock` | Displays scan status / completion summary |
| | `Scan.Count.Portable` | `TextBlock` | Displays detected `portable` item count |
| | `Scan.Count.Dpapi` | `TextBlock` | Displays detected `machine-bound-dpapi` item count |
| | `Scan.Count.Personal` | `TextBlock` | Displays detected `personal-sensitive` item count |
| | `Scan.DpapiNoticesList` | `ItemsControl` | Lists honest DPAPI guidance notices |
| **Backup** | `Backup.OutputPathInput` | `TextBox` | Virtual/target backup output directory |
| | `Backup.PassphraseInput` | `TextBox` | Masked passphrase input (`PasswordChar` set) |
| | `Backup.Tier2RestorePointToggle` | `CheckBox` | Optional Tier 2 VSS Restore Point toggle |
| | `Backup.DryRunButton` | `Button` | Computes backup dry-run preview |
| | `Backup.ApplyButton` | `Button` | Executes backup (disabled until dry-run token confirmed) |
| | `Backup.StatusText` | `TextBlock` | Backup status & artifact summary |
| **Revert** | `Revert.SourcePathInput` | `TextBox` | Snapshot directory to revert from |
| | `Revert.PassphraseInput` | `TextBox` | Masked passphrase input |
| | `Revert.ComponentsInput` | `TextBox` | Optional CSV components filter |
| | `Revert.DryRunButton` | `Button` | Computes revert dry-run diff |
| | `Revert.ApplyButton` | `Button` | Executes revert (gated by confirmation + elevation) |
| **Migrate** | `Migrate.SourcePathInput` | `TextBox` | Encrypted clone bundle directory |
| | `Migrate.PassphraseInput` | `TextBox` | Masked passphrase input |
| | `Migrate.PlanButton` | `Button` | Computes cross-PC `MigrationPlan` |
| | `Migrate.ApplyButton` | `Button` | Executes `apply-migrate` (gated by confirmation) |
| | `Migrate.DpapiChecklist` | `ItemsControl` | Displays guided export / re-login checklist |
| **Safety Gate** | `SafetyGate.BackupPathInput` | `TextBox` | External backup directory path for Resale Gate |
| | `SafetyGate.VerifyButton` | `Button` | Invokes `ISafetyGate.EvaluateResaleGateAsync` |
| | `SafetyGate.StatusBadge` | `TextBlock` | Live status (`BLOCKED` vs `PASSED`) |
| | `SafetyGate.ViolationsList` | `ItemsControl` | Displays exact `SafetyGateViolation` messages |
| **3-State Checklist** | `Checklist.AppList` | `ItemsControl` | Lists detected apps for Resale disposition |
| | `Checklist.AppRow.<appId>` | `Control` | Container row for detected app `<appId>` |
| | `Checklist.PolicySelector.<appId>` | `ComboBox` | 3-state selector (`KeepClean`, `UninstallCompletely`, `KeepIntact`) |
| | `Checklist.KeepIntactDialog` | `Control` | Modal/overlay warning shown when selecting `KeepIntact` on non-whitelisted app |
| | `Checklist.KeepIntactConfirmCheckBox` | `CheckBox` | Explicit "I confirm this app holds no personal data" checkbox |
| | `Checklist.KeepIntactConfirmButton` | `Button` | Confirms `KeepIntact` choice (disabled until checkbox checked) |
| | `Checklist.KeepIntactCancelButton` | `Button` | Cancels `KeepIntact` and reverts to `KeepClean` |
| **Resale Options** | `Resale.NewAdminInput` | `TextBox` | New buyer admin username (default `Owner`) |
| | `Resale.SellerEmailInput` | `TextBox` | Comma-separated seller emails for audit |
| | `Resale.SsdTrimToggle` | `CheckBox` | SSD TRIM toggle (checked by default) |
| | `Resale.CipherWToggle` | `CheckBox` | Opt-in `cipher /w` free-space wipe (unchecked by default) |
| | `Resale.CipherWAckCheckBox` | `CheckBox` | Explicit SSD wear acknowledgement |
| | `Resale.PurgeVssToggle` | `CheckBox` | Opt-in local VSS shadow purge (unchecked by default) |
| | `Resale.PurgeVssAckCheckBox` | `CheckBox` | Explicit VSS purge acknowledgement |
| | `Resale.PlanButton` | `Button` | Computes `ResalePlan` dry-run diff |
| | `Resale.ApplyButton` | `Button` | **MUST remain `IsEnabled == false`** whenever Safety Gate is not `Passed` OR confirmation token does not match |
| **Diff & Confirm** | `Diff.PreviewPanel` | `Control` | Dry-run diff preview container |
| | `Diff.OperationsList` | `ItemsControl` | Lists planned operations (files, registry, apps, risk) |
| | `Diff.EstimatedBytesText` | `TextBlock` | Displays total estimated bytes |
| | `Diff.WarningsList` | `ItemsControl` | Displays plan warnings (BitLocker, VSS, deferred Phase 2) |
| | `Diff.ConfirmationTokenText` | `TextBlock` | Displays computed SHA-256 confirmation token |
| | `Diff.ConfirmationTokenInput` | `TextBox` | User confirmation token entry gating Apply buttons |
| **Audit Viewer** | `Audit.ViewerPanel` | `Control` | Integrated Privacy Audit Viewer container |
| | `Audit.RunButton` | `Button` | Runs `IPrivacyAuditor` on demand |
| | `Audit.VerdictBadge` | `TextBlock` | Displays `Pass`, `PassWithWarnings`, or `Fail` |
| | `Audit.FindingsList` | `ItemsControl` | Lists redacted `AuditFinding` rows |
| | `Audit.ReportDigestText` | `TextBlock` | Displays `ReportDigestSha256` |
| | `Audit.ExportJsonPathText` | `TextBlock` | Path to generated `audit-report.json` |
| | `Audit.ExportHtmlPathText` | `TextBlock` | Path to generated `audit-report.html` |

### 4.3 Theme & Zero-Business-Logic Boundary Rules

- **Theme**: `WinShift.Gui.App` sets `RequestedThemeVariant="Dark"` and loads `FluentTheme`.
- **Zero Business Logic**: `WinShift.Gui.dll` IL metadata (`PEReader`/`MetadataReader` across `AssemblyRef`, `TypeRef`, and `MemberRef`) MUST contain zero references to `Microsoft.Win32.Registry`, `System.Security.Cryptography.AesGcm`, `BouncyCastle`, `System.Management`, `System.ServiceProcess`, `TestableIO`, `System.IO.File.Delete`, `System.IO.Directory.Delete`, `System.IO.FileInfo.Delete`, or `System.IO.DirectoryInfo.Delete`.

---

## 5. Sandbox Fixture Format & Persisted Artifact Contracts

### 5.1 `FileBackedSandboxPlatform` Disk Layout (`--sandbox-root <dir>`)

```text
<sandbox-root>/
├── drives/
│   ├── C/                      # C:\...            -> SystemDrive       (IsApprovedResaleBackupTarget=false, NTFS, SSD)
│   ├── D/                      # D:\...            -> SecondaryFixed    (IsApprovedResaleBackupTarget=true,  NTFS, SSD)
│   ├── E_External/             # E:\...            -> ExternalRemovable (IsApprovedResaleBackupTarget=true,  NTFS, HDD/USB)
│   └── NAS/                    # \\NAS\backup\...  -> NetworkNas        (IsApprovedResaleBackupTarget=true,  SMB)
├── registry/
│   ├── hklm.json               # Typed HKLM tree (camelCase, string enums, binaryBase64)
│   ├── hkcu.json               # Typed HKCU tree
│   └── default-ntuser.json     # Synced C:\Users\Default\NTUSER.DAT offline hive
└── system/
    ├── profiles.json           # profiles[] + scheduledHandovers[]
    ├── apps.json               # installedApps[] + installHistory[] + uninstallHistory[]
    └── state.json              # services, powerPlans, tasks, startup, creds, wifi, bt, sshAgent, eventLogs, VSS, BitLocker, privileges, env, clock
```

- **Volume Approval Rules (`IsApprovedResaleBackupTarget`)**:
  - **Blocked (`false`)**: `C:\`, malformed/Unix paths, and local/loopback admin shares (`\\localhost\C$`, `\\*.localhost\ADMIN$`, `\\127.x.x.x\C$`, `\\0.0.0.0\C$`, `\\<localMachineName>\C$`, IPv6 loopback/mapped literals).
  - **Approved (`true`)**: `D:\`, `E:\..Z:\`, `\\NAS\backup\`, and remote UNC shares.

### 5.2 `.wshift` v1 Binary Container & Sidecar Contract

- **Bundle Directory Files**: `bundle.wshift`, `bundle-meta.json`, `SHA256SUMS.txt`.
- **Fixed Header (`68 + N` bytes, Little-Endian)**:
  - `[0..8)`: Magic `"WSHFT\x00\x01\x00"` (`57 53 48 46 54 00 01 00`)
  - `[8..10)`: `FormatVersion` (`uint16 LE = 1`)
  - `[10]`: `KdfId` (`0x01` = Argon2id)
  - `[11]`: `CipherId` (`0x01` = Streaming Chunked AES-256-GCM)
  - `[12..16)`: `Argon2MemoryKiB` (`uint32 LE`, `[19456..1048576]`)
  - `[16..20)`: `Argon2Iterations` (`uint32 LE`, `[2..64]`)
  - `[20..24)`: `Argon2Parallelism` (`uint32 LE`, `[1..16]`, `m >= 8*p`)
  - `[24..28)`: `ChunkSizeBytes` (`uint32 LE`, `[4096..16777216]`, default `65536`)
  - `[28..60)`: `Salt` (32 bytes CSPRNG)
  - `[60..64)`: `NoncePrefix` (4 bytes CSPRNG)
  - `[64..68)`: `PublicMetadataLength` (`uint32 LE`, max `65536`)
  - `[68..68+N)`: `PublicMetadataJson` (UTF-8 JSON, strictly zero PII/secrets)
- **Zero-PII Contract**: Neither `bundle-meta.json` nor `.wshift` `PublicMetadataJson` may contain seller username, SID, email, machine name, `C:\Users\`, passphrases, or canary secrets.
- **Zero-Plaintext Archive Contract**: Raw byte scans of `bundle.wshift` (both UTF-8 and UTF-16LE encodings) MUST find zero occurrences of canary secrets, private keys, or Antigravity conversation bodies.
- **`SHA256SUMS.txt` Contract**: Contains lowercase 64-hex SHA-256 lines (`<64-hex>  bundle.wshift` and `<64-hex>  bundle-meta.json`) matching live recomputed file digests.

### 5.3 Post-Sanitize Audit Report Contract

- **`audit-report.json`**: CamelCase serialization of `AuditReport` with consistent `CriticalCount`/`HighCount`/`WarningCount`/`InfoCount` matching `Findings`, non-empty `CheckedVectors` & `HonestLimitations`, and 64-hex `ReportDigestSha256`.
- **`audit-report.html`**: Non-empty self-contained HTML document containing the exact `ReportDigestSha256`, verdict badge, and redacted findings table.
- **Zero Unredacted Secrets**: Neither `audit-report.json` nor `audit-report.html` may ever contain raw matched secret tokens or unredacted sensitive credentials.

---

## 6. Test Harness Architecture, Traits, Traceability & M7 Runner Commands

### 6.1 Harness Components (`tests/WinShift.E2E.Tests/Harness/`)

| File | Responsibility |
|---|---|
| `TestAppBuilder.cs` | Registers `[assembly: AvaloniaTestApplication(typeof(TestAppBuilder))]` with `UseHeadlessDrawing = true` (leaving standard `[Fact]` tests pure xUnit without Avalonia overhead). |
| `E2ESandboxWorkspace.cs` | Manages isolated `Path.GetTempPath()/winshift-e2e-<guid>`, host-safety containment & symlink escape guard, host artifact file helpers, sandbox snapshot hashing, and deterministic exception-safe cleanup. |
| `SandboxFixtureBuilder.cs` | Fluent builder seeding realistic Windows 10/11 power-user states (`WindowsTweaks`, `Windhawk`, `Antigravity`, `Browsers`, `GamingAndComms`, `DevTools`, 4-source apps, OS forensic artifacts, clean Machine B, clean sanitized handover) strictly via public frozen M1 `FileBackedSandboxPlatform` APIs. |
| `WinShiftCliRunner.cs` | Resolves `src/Cli/bin/<Config>/net8.0/winshift.dll`, executes real `dotnet` child processes with UTF-8 encoding, deadlock-free async stdout/stderr reading, isolated env vars, process-tree kill on timeout, clean `Assert.Fail` JSON parsing, exit code assertions, and secret-leak checks. |
| `BundleArtifactInspector.cs` | Parses binary `.wshift` v1 headers, verifies `SHA256SUMS.txt` against live SHA-256 digests, enforces zero-PII on `bundle-meta.json` and public header JSON, and scans archives for plaintext UTF-8/UTF-16LE canary leaks. |
| `AuditReportParser.cs` | Parses `audit-report.json` + `audit-report.html`, verifies digest and count consistency, and enforces zero unredacted secrets/PII. |
| `RepoArtifactInspector.cs` | Resolves repo root, compiles `schemas/manifest.schema.json` using isolated `JsonSchema.Net 8.0.5` `SchemaRegistry` (`Draft202012`), validates YAML via `YamlDotNet` (`WithAttemptingUnquotedStringTypeDeserialization` + `JsonCompatible`), and inspects repo docs/workflows/packaging with clean xUnit assertions. |
| `GuiHeadlessDriver.cs` | Scoped `IDisposable` setting/restoring `WINSHIFT_SANDBOX_ROOT` + `WINSHIFT_MANIFESTS_DIR`, launching `new MainWindow()`, driving controls via `AutomationId`/`Name` and `ControlAutomationPeer` (`IInvokeProvider`/`ISelectionItemProvider`/`IToggleProvider`) + async `WaitUntil`, and auditing `WinShift.Gui.dll` PE metadata (`AssemblyRef`/`TypeRef`/`MemberRef`) for zero business-logic coupling. |

### 6.2 xUnit Trait Conventions

- `[Trait("Category", "HarnessSelfTest")]` — 15 harness & fixture verification self-tests (100% pass on M1).
- `[Trait("Tier", "Tier1")]` — 60 feature-coverage E2E tests (Phase 1; 6 tests per `U-01..U-10`).
- `[Trait("Capability", "U-01")]` .. `[Trait("Capability", "U-10")]` — Capability filter on every Tier 1..Tier 4 test.
- *(Phase 2 will add `Tier2`, `Tier3`, `Tier4` under separate folders without modifying Phase 1 harness contracts.)*

### 6.3 Tier 1 (`60`-Test) Complete Feature Traceability Matrix

| Test ID | Test Method (`tests/WinShift.E2E.Tests/Tier1_FeatureCoverage/`) | Capability | Covered Features | M1 Baseline |
|---|---|---|---|---|
| `U01_T01` | `U01_DiscoveryAndScanTests.U01_T01_ScanJson_ReturnsCompleteScanResultAndDetectsAllSixEcosystems` | `U-01` | `F-38`, `F-39` | Honest Fail (M6A) |
| `U01_T02` | `U01_DiscoveryAndScanTests.U01_T02_Scan_DiscoversAppsAcrossAllFourSources_WinGetRegistryStoreAndPortable` | `U-01` | `F-16`, `F-39` | Honest Fail (M6A) |
| `U01_T03` | `U01_DiscoveryAndScanTests.U01_T03_Scan_PopulatesThreeWayClassificationSummary_PortableDpapiPersonal` | `U-01` | `F-09`, `F-39` | Honest Fail (M6A) |
| `U01_T04` | `U01_DiscoveryAndScanTests.U01_T04_Scan_RunsUnprivilegedWithoutUacAndMutatesZeroSandboxFiles` | `U-01` | `F-11`, `F-12`, `F-39` | Honest Fail (M6A) |
| `U01_T05` | `U01_DiscoveryAndScanTests.U01_T05_SandboxRoot_IsolatesFromHostOsAndRejectsInvalidArgumentsWithExitCode2` | `U-01` | `F-12`, `F-38` | Honest Fail (M6A) |
| `U01_T06` | `U01_DiscoveryAndScanTests.U01_T06_Cli_RejectsUnknownSubcommandOrInvalidOptionWithDeterministicExitCode2AndJsonError` | `U-01` | `F-38` | Honest Fail (M6A) |
| `U02_T01` | `U02_EncryptedBackupAndVerifyTests.U02_T01_BackupDryRunDefault_EmitsPlanAndConfirmationTokenWithZeroWrites` | `U-02` | `F-06`, `F-40` | Honest Fail (M6A) |
| `U02_T02` | `U02_EncryptedBackupAndVerifyTests.U02_T02_BackupApply_CreatesValidWshiftV1HeaderZeroPiiMetadataAndSha256Sums` | `U-02` | `F-07`, `F-26`, `F-40` | Honest Fail (M6A) |
| `U02_T03` | `U02_EncryptedBackupAndVerifyTests.U02_T03_BackupParanoidMode_UsesParanoidArgon2idParametersAndIncludesFullTier1State` | `U-02` | `F-07`, `F-26`, `F-40` | Honest Fail (M6A) |
| `U02_T04` | `U02_EncryptedBackupAndVerifyTests.U02_T04_Verify_ValidatesChecksumsHeaderAndDeepDecrypt_AndRejectsTamperedBundleWithExit5` | `U-02` | `F-07`, `F-41` | Honest Fail (M6A) |
| `U02_T05` | `U02_EncryptedBackupAndVerifyTests.U02_T05_BackupAndVerify_EnforceZeroPlaintextSecretsInArchiveMetadataAndLogs` | `U-02` | `F-07`, `F-08`, `F-40` | Honest Fail (M6A) |
| `U02_T06` | `U02_EncryptedBackupAndVerifyTests.U02_T06_Backup_RejectsRawPassphraseFlagAndEmptyPassphraseWithExit2_AndSupportsPassphraseFile` | `U-02` | `F-08`, `F-40` | Honest Fail (M6A) |
| `U03_T01` | `U03_SnapshotRevertAndRecoveryTests.U03_T01_RevertDryRunDefault_ProducesRevertPlanAndDeterministicTokenWithZeroMutations` | `U-03` | `F-02`, `F-06`, `F-47` | Honest Fail (M6A) |
| `U03_T02` | `U03_SnapshotRevertAndRecoveryTests.U03_T02_RevertApply_BulkRestoresRegistryFilesServicesPowerPlansWindhawkAndAntigravity` | `U-03` | `F-02`, `F-27`, `F-47` | Honest Fail (M6A) |
| `U03_T03` | `U03_SnapshotRevertAndRecoveryTests.U03_T03_RevertApply_SelectiveComponents_RestoresOnlyRequestedWindhawkAndAntigravity` | `U-03` | `F-02`, `F-27`, `F-47` | Honest Fail (M6A) |
| `U03_T04` | `U03_SnapshotRevertAndRecoveryTests.U03_T04_RevertApply_RequiresElevationExit6_AndValidConfirmationTokenExit4` | `U-03` | `F-11`, `F-27`, `F-47` | Honest Fail (M6A) |
| `U03_T05` | `U03_SnapshotRevertAndRecoveryTests.U03_T05_BackupWithTier2RestorePointAndWbadminHook_RecordsRestorePointAndHookReceipt` | `U-03` | `F-28`, `F-29` | Honest Fail (M6A) |
| `U03_T06` | `U03_SnapshotRevertAndRecoveryTests.U03_T06_BackupWithTier2DismHookAndRevertRecoveryGuide_WritesWinReRecoveryRunbook` | `U-03` | `F-28`, `F-29`, `F-47` | Honest Fail (M6A) |
| `U04_T01` | `U04_PersonalCloneMigrationAndDpapiTests.U04_T01_PlanMigrate_ClassifiesPortablePersonalAndDpapiExclusionsWithGuidance` | `U-04` | `F-03`, `F-09`, `F-10`, `F-42` | Honest Fail (M6A) |
| `U04_T02` | `U04_PersonalCloneMigrationAndDpapiTests.U04_T02_ApplyMigrate_OnCleanMachineB_RestoresPortableAndPersonalCloneWithUserProfileRemap` | `U-04` | `F-03`, `F-43` | Honest Fail (M6A) |
| `U04_T03` | `U04_PersonalCloneMigrationAndDpapiTests.U04_T03_ApplyMigrate_NeverRawCopiesDpapiBlobs_AndEmitsGuidedReLoginChecklist` | `U-04` | `F-09`, `F-10`, `F-43` | Honest Fail (M6A) |
| `U04_T04` | `U04_PersonalCloneMigrationAndDpapiTests.U04_T04_ApplyMigrate_InstallsPortableAppInventoryViaWingetAndRestoresAntigravityAndWindhawk` | `U-04` | `F-03`, `F-43` | Honest Fail (M6A) |
| `U04_T05` | `U04_PersonalCloneMigrationAndDpapiTests.U04_T05_ApplyMigrate_RequiresConfirmationTokenExit4_AndWrongPassphraseFailsExit5` | `U-04` | `F-06`, `F-43` | Honest Fail (M6A) |
| `U04_T06` | `U04_PersonalCloneMigrationAndDpapiTests.U04_T06_ApplyMigrate_SelectiveComponents_RestoresSubsetAndPreservesMachineBIdentity` | `U-04` | `F-03`, `F-42`, `F-43` | Honest Fail (M6A) |
| `U05_T01` | `U05_SafetyGateAndConfirmationTests.U05_T01_SafetyGate_BlocksResaleOnSystemDriveC_AndLoopbackAdminSharesWithExit3` | `U-05` | `F-05`, `F-44` | Honest Fail (M6A) |
| `U05_T02` | `U05_SafetyGateAndConfirmationTests.U05_T02_SafetyGate_BlocksResaleWhenBundleMissingOrMissingDualCapabilitiesWithExit3` | `U-05` | `F-05`, `F-44` | Honest Fail (M6A) |
| `U05_T03` | `U05_SafetyGateAndConfirmationTests.U05_T03_SafetyGate_BlocksResaleWhenLiveSha256MismatchesTamperedBundleWithExit3` | `U-05` | `F-05`, `F-41`, `F-44` | Honest Fail (M6A) |
| `U05_T04` | `U05_SafetyGateAndConfirmationTests.U05_T04_ResaleConfirmation_BlocksMissingOrMismatchedTokenAndUnconfirmedKeepIntactWithExit4` | `U-05` | `F-06`, `F-17`, `F-44` | Honest Fail (M6A) |
| `U05_T05` | `U05_SafetyGateAndConfirmationTests.U05_T05_ResaleOptInGuardrails_BlocksUnacknowledgedCipherWAndVssPurgeWithExit4_AndWarnsOnShadows` | `U-05` | `F-23`, `F-44` | Honest Fail (M6A) |
| `U05_T06` | `U05_SafetyGateAndConfirmationTests.U05_T06_LeastPrivilegeUac_AllowsUnprivilegedPlanResale_AndBlocksUnprivilegedApplyResaleWithExit6` | `U-05` | `F-11`, `F-44` | Honest Fail (M6A) |
| `U06_T01` | `U06_ResaleSanitizedHandoverTests.U06_T01_ApplyResale_PreservesHklmTweaksAndInjectsSanitizedHkcuIntoDefaultNtuserAndDism` | `U-06` | `F-04`, `F-13`, `F-14`, `F-45` | Honest Fail (M6A) |
| `U06_T02` | `U06_ResaleSanitizedHandoverTests.U06_T02_ApplyResale_PreservesWindhawkAndScrubsHardcodedSellerPathsFromRegistryAndFiles` | `U-06` | `F-04`, `F-15`, `F-45` | Honest Fail (M6A) |
| `U06_T03` | `U06_ResaleSanitizedHandoverTests.U06_T03_ApplyResale_EnforcesThreeStateAppPolicies_KeepCleanUninstallCompletelyKeepIntact` | `U-06` | `F-04`, `F-17`, `F-45` | Honest Fail (M6A) |
| `U06_T04` | `U06_ResaleSanitizedHandoverTests.U06_T04_ApplyResale_CreatesCleanBuyerLocalAdminInheritingDefaultHive_AndDeletesUnloadedSellerProfile` | `U-06` | `F-04`, `F-18`, `F-19`, `F-45` | Honest Fail (M6A) |
| `U06_T05` | `U06_ResaleSanitizedHandoverTests.U06_T05_ApplyResale_DestroysIdentityCloudWirelessOsForensicsAndPersonalEcosystems` | `U-06` | `F-20`, `F-21`, `F-22`, `F-45` | Honest Fail (M6A) |
| `U06_T06` | `U06_ResaleSanitizedHandoverTests.U06_T06_ApplyResale_SchedulesDeferredPhase2WhenSellerProfileIsLoaded_AndSupportsOptionalTrimAndVssPurge` | `U-06` | `F-19`, `F-23`, `F-45` | Honest Fail (M6A) |
| `U07_T01` | `U07_PrivacyAuditorAndReportsTests.U07_T01_Audit_CleanSanitizedHandover_ReturnsPassAndWritesConsistentJsonAndHtmlReports` | `U-07` | `F-24`, `F-25`, `F-46` | Honest Fail (M6A) |
| `U07_T02` | `U07_PrivacyAuditorAndReportsTests.U07_T02_Audit_DetectsResidualSellerProfileAntigravitySshBrowserAndPhoneBoxBakWithExit7` | `U-07` | `F-24`, `F-46` | Honest Fail (M6A) |
| `U07_T03` | `U07_PrivacyAuditorAndReportsTests.U07_T03_Audit_DetectsSecretTokensAndRedactsAllEvidenceInStdoutJsonAndHtmlReports` | `U-07` | `F-08`, `F-24`, `F-25`, `F-46` | Honest Fail (M6A) |
| `U07_T04` | `U07_PrivacyAuditorAndReportsTests.U07_T04_Audit_DetectsWindhawkPersonalPathDefaultHiveLeakAndCustomForbiddenPath` | `U-07` | `F-24`, `F-46` | Honest Fail (M6A) |
| `U07_T05` | `U07_PrivacyAuditorAndReportsTests.U07_T05_Audit_ReportsLocalVssShadowsAndLockedSystemArtifactsAsExplicitWarnings` | `U-07` | `F-24`, `F-25`, `F-46` | Honest Fail (M6A) |
| `U07_T06` | `U07_PrivacyAuditorAndReportsTests.U07_T06_ApplyResale_AutomaticallyRunsPostSanitizeAuditAndWritesDefaultPublicReports` | `U-07` | `F-24`, `F-25`, `F-45`, `F-46` | Honest Fail (M6A) |
| `U08_T01` | `U08_ManifestEngineAndEcosystemsTests.U08_T01_ManifestSchema_ConformsToDraft202012AndEnforcesDpapiAndDefaultHiveGuardrails` | `U-08` | `F-31` | **PASS (M1)** |
| `U08_T02` | `U08_ManifestEngineAndEcosystemsTests.U08_T02_AllSixProductionManifests_ExistValidateAgainstSchemaAndLoadViaCliScan` | `U-08` | `F-30`, `F-31..F-37` | Honest Fail (M3/M6A) |
| `U08_T03` | `U08_ManifestEngineAndEcosystemsTests.U08_T03_WindhawkManifest_RealisticFixtureCapturesModsExcludesSymbolsAndFlagsPersonalPathScrub` | `U-08` | `F-33`, `F-61` | Honest Fail (M3/M6A) |
| `U08_T04` | `U08_ManifestEngineAndEcosystemsTests.U08_T04_AntigravityManifest_RealisticFixtureSeparatesPortableSkillsRulesFromPersonalBrainAndDpapiTokens` | `U-08` | `F-34`, `F-61` | Honest Fail (M3/M6A) |
| `U08_T05` | `U08_ManifestEngineAndEcosystemsTests.U08_T05_WindowsTweaksBrowsersGamingCommsAndDevToolsManifests_DriveMultiEcosystemScanWithoutHardcoding` | `U-08` | `F-30`, `F-32`, `F-35..F-37`, `F-61` | Honest Fail (M3/M6A) |
| `U08_T06` | `U08_ManifestEngineAndEcosystemsTests.U08_T06_CustomCommunityManifestsDir_LoadsValidCustomManifestAndRejectsSchemaViolationWithExit2` | `U-08` | `F-30`, `F-31` | Honest Fail (M3/M6A) |
| `U09_T01` | `U09_DarkDesktopGuiWizardTests.U09_T01_GuiApp_UsesDarkFluentThemeAsInvokerManifestAndZeroBusinessLogicBoundary` | `U-09` | `F-11`, `F-48` | **PASS (M1)** |
| `U09_T02` | `U09_DarkDesktopGuiWizardTests.U09_T02_GuiWizard_NavigatesThreeLifecycleModesAndDisplaysScanThreeWayCounters` | `U-09` | `F-48`, `F-49` | Honest Fail (M6B) |
| `U09_T03` | `U09_DarkDesktopGuiWizardTests.U09_T03_GuiSafetyGate_BlocksResaleApplyButtonUntilVerifiedExternalBackupPassesGate` | `U-09` | `F-05`, `F-51` | Honest Fail (M6B) |
| `U09_T04` | `U09_DarkDesktopGuiWizardTests.U09_T04_GuiAppChecklist_SupportsThreeStatesAndRequiresConfirmationDialogForKeepIntact` | `U-09` | `F-17`, `F-50` | Honest Fail (M6B) |
| `U09_T05` | `U09_DarkDesktopGuiWizardTests.U09_T05_GuiDryRunDiff_DisplaysOperationsWarningsAndGatesApplyBehindConfirmationToken` | `U-09` | `F-06`, `F-51` | Honest Fail (M6B) |
| `U09_T06` | `U09_DarkDesktopGuiWizardTests.U09_T06_GuiUacAndAuditViewer_DisplaysPrivilegeIndicatorAndRendersPrivacyAuditVerdictAndFindings` | `U-09` | `F-11`, `F-52` | Honest Fail (M6B) |
| `U10_T01` | `U10_DocsComplianceCiAndPackagingTests.U10_T01_ArchitectureAndTechStackAdr_DocumentWinShiftIdentityThreeModesAndStackDecisions` | `U-10` | `F-01`, `F-53`, `F-54` | **PASS (M1)** |
| `U10_T02` | `U10_DocsComplianceCiAndPackagingTests.U10_T02_ThreatModelDpapiAndRecoveryGuides_DocumentAll17VectorsDpapiMatrixAndTwoTierRecovery` | `U-10` | `F-09`, `F-29`, `F-55` | **PASS (M1)** |
| `U10_T03` | `U10_DocsComplianceCiAndPackagingTests.U10_T03_BuildAndDependencyCompliance_LocksNet8JsonSchemaMitPinZeroTestableIoAndAsInvoker` | `U-10` | `F-01`, `F-11`, `F-12`, `F-60` | **PASS (M1)** |
| `U10_T04` | `U10_DocsComplianceCiAndPackagingTests.U10_T04_OssRootDocs_ReadmeSecurityContributingAndMitLicenseExistWithRequiredSections` | `U-10` | `F-56`, `F-57`, `F-58`, `F-59` | Honest Fail (M6B) |
| `U10_T05` | `U10_DocsComplianceCiAndPackagingTests.U10_T05_CiAndReleaseWorkflows_ValidateBuildTestCoverage80SchemaWinX64PublishAndSha256Sums` | `U-10` | `F-60`, `F-62`, `F-63` | Honest Fail (M6B) |
| `U10_T06` | `U10_DocsComplianceCiAndPackagingTests.U10_T06_WingetPackagingAndAcceptanceCriteria_ValidateSchema110TemplateAndAllFiveAcceptanceArtifacts` | `U-10` | `F-64`, `F-65` | Honest Fail (M6B) |

### 6.4 Mandatory Sequential Runner Commands for M7 (Under `flock`)

All `dotnet` commands MUST execute under the shared build lock with build servers disabled to prevent parallel compilation contention:

```bash
# 1. Clean Release build (must achieve 0 warnings / 0 errors)
flock -o -w 300 /tmp/winshift-dotnet.lock dotnet build tests/WinShift.E2E.Tests/WinShift.E2E.Tests.csproj -c Release --no-incremental --disable-build-servers -p:UseSharedCompilation=false

# 2. Run Harness Self-Tests (15/15 MUST pass)
flock -o -w 300 /tmp/winshift-dotnet.lock dotnet test tests/WinShift.E2E.Tests/WinShift.E2E.Tests.csproj -c Release --no-build --filter "Category=HarnessSelfTest" --verbosity normal --disable-build-servers -p:UseSharedCompilation=false

# 3. Run Tier 1 Feature Coverage (60 tests) sequentially by capability or full tier
flock -o -w 300 /tmp/winshift-dotnet.lock dotnet test tests/WinShift.E2E.Tests/WinShift.E2E.Tests.csproj -c Release --no-build --filter "Tier=Tier1" --verbosity normal --disable-build-servers -p:UseSharedCompilation=false

# 4. Run individual capability slice (U-01 through U-10)
flock -o -w 300 /tmp/winshift-dotnet.lock dotnet test tests/WinShift.E2E.Tests/WinShift.E2E.Tests.csproj -c Release --no-build --filter "Tier=Tier1&Capability=U-01" --verbosity normal --disable-build-servers -p:UseSharedCompilation=false

# 5. Run Phase 2 Tiers sequentially when ready (Tier2 -> Tier3 -> Tier4)
flock -o -w 300 /tmp/winshift-dotnet.lock dotnet test tests/WinShift.E2E.Tests/WinShift.E2E.Tests.csproj -c Release --no-build --filter "Tier=Tier2" --verbosity normal --disable-build-servers -p:UseSharedCompilation=false
flock -o -w 300 /tmp/winshift-dotnet.lock dotnet test tests/WinShift.E2E.Tests/WinShift.E2E.Tests.csproj -c Release --no-build --filter "Tier=Tier3" --verbosity normal --disable-build-servers -p:UseSharedCompilation=false
flock -o -w 300 /tmp/winshift-dotnet.lock dotnet test tests/WinShift.E2E.Tests/WinShift.E2E.Tests.csproj -c Release --no-build --filter "Tier=Tier4" --verbosity normal --disable-build-servers -p:UseSharedCompilation=false
```
