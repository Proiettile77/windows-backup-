# WinShift Architecture

**WinShift** is an open-source, Engine-First Windows 10/11 PC lifecycle application (MIT license) engineered to safely coordinate three power-user workflows without bloat, silent data corruption, or accidental secret leakage:

1. **Mode 1 — Full Snapshot & Revert**: Captures a versioned, authenticated encrypted snapshot of Windows optimizations (`HKLM`/`HKCU`, services, power plans, startup entries, scheduled tasks, default app associations), **Windhawk** mods and configurations, installed applications (`WinGet`, Registry Uninstall 64/32-bit, Microsoft Store Appx, portable), and the full **Antigravity** ecosystem (`%USERPROFILE%\.gemini\`), paired with a two-tier rollback architecture (Tier 1 selective/bulk rollback + Tier 2 VSS System Restore Point / `wbadmin` / `DISM` `.wim` bare-metal hooks).
2. **Mode 2 — Exact Personal Clone**: Produces a portable encrypted `.wshift` bundle (on an external drive or NAS) to rebuild a faithful personal environment on a new Windows PC — including different hardware — while enforcing honest 3-way Windows DPAPI separation (`portable` vs `machine-bound-dpapi` vs `personal-sensitive`) and emitting guided export/re-login checklists instead of corrupting target stores with raw DPAPI blobs.
3. **Mode 3 — Resale / Sanitized Handover**: Transforms the PC into a buyer-ready machine that preserves Windows optimizations, sanitized Windhawk mods, and explicitly chosen applications while irreversibly destroying all seller identities, accounts, credentials, histories, Antigravity data, SSH/GPG keys, and forensic caches using **Clean-Profile Inheritance** (`C:\Users\Default\NTUSER.DAT`) and an automated **Post-Sanitize Privacy Auditor** (`audit-report.html` + `audit-report.json`).

---

## 1. End-to-End Lifecycle & Safety Flow

```mermaid
flowchart TD
    User["Power User (CLI or Dark Avalonia GUI)"] --> Modes{"Select Lifecycle Mode"}
    Modes --> M1["Mode 1: Full Snapshot & Revert"]
    Modes --> M2["Mode 2: Exact Personal Clone"]
    Modes --> M3["Mode 3: Resale / Sanitized Handover"]

    M1 --> Engine["Declarative Manifest Engine + 4-Source App Detector"]
    M2 --> Engine
    M3 --> Gate["Hard Safety Gate (Backup-First Gate)"]

    Gate -->|"FAIL: C: target / missing snapshot+clone / SHA-256 mismatch"| Block3["HARD BLOCK (Exit Code 3)"]
    Gate -->|"PASS: External verified SHA-256 snapshot + clone"| Engine

    Engine --> Planner["Dry-Run Planner + Canonical SHA-256 Confirmation Token"]
    Planner --> Review["Detailed Diff Preview (Files, Registry, Apps, Sizes, Warnings, DPAPI Notices)"]
    Review -->|"Dry-Run Default (No --apply)"| Exit0["Exit 0 (Zero Mutations)"]
    Review -->|"Apply + Matching Token"| UAC{"System Mutation Requires UAC Admin?"}

    UAC -->|"No (Scan / Verify / User-Scope Backup / Audit)"| Exec["Safe Core Executor"]
    UAC -->|"Yes & Not Elevated"| Block6["UAC Elevation Required (Exit Code 6)"]
    UAC -->|"Yes & Elevated"| Exec

    Exec -->|"Mode 1 / 2 Backup"| Crypto["Encrypted .wshift + bundle-meta.json + SHA256SUMS.txt"]
    Exec -->|"Mode 2 Migrate"| MigrateOut["Restored Environment + DPAPI Guided Re-Login Checklist"]
    Exec -->|"Mode 3 Resale"| Auditor["Post-Sanitize Forensic Privacy Auditor"]

    Auditor -->|"PASS / PASS WITH WARNINGS"| Reports["Redacted audit-report.html + audit-report.json (Exit 0)"]
    Auditor -->|"FAIL: Residual PII, Profile, or Token Trace"| Exit7["Audit Failed + Redacted Reports (Exit Code 7)"]
```

---

## 2. Engine-First Layered Architecture & Dependency Boundaries

WinShift strictly enforces an **Engine-First** architecture where all security invariants, cryptographic primitives, manifest evaluation, safety gates, planning, execution, and forensic auditing live exclusively inside `WinShift.Core`. Both `WinShift.Cli` and `WinShift.Gui` are thin presentation frontends.

```mermaid
flowchart LR
    subgraph Frontends["Thin Presentation Layer (asInvoker UAC)"]
        CLI["WinShift.Cli (winshift / Spectre.Console.Cli)"]
        GUI["WinShift.Gui (Avalonia 11.3.24 Dark Fluent — ZERO Business Logic)"]
    end

    subgraph Core["WinShift.Core (net8.0 — Authoritative Engine)"]
        Abs["Abstractions (Models, PAL, 19 Service Interfaces)"]
        Sec["Security (.wshift Crypto, SHA-256, Redactor, Token, SafetyGate)"]
        Man["Manifests & Discovery (Draft 2020-12 Schema, YAML, 4-Source Detector, DPAPI Classifier)"]
        Plan["Planning & Execution (Dry-Run Planners, Migrate/Resale/Revert Executors, DefaultHiveInjector, WindhawkSanitizer)"]
        Aud["Audit (PrivacyAuditor, HTML & JSON Redacted Renderers)"]
    end

    subgraph PAL["Platform Abstraction Layer (12 Interfaces + IMountedHive)"]
        Win["WindowsPlatform ([SupportedOSPlatform windows] — Win32/WMI/VSS/DISM)"]
        Sbx["FileBackedSandboxPlatform (--sandbox-root DIR — Disk-Persisted Simulator)"]
        Mem["InMemoryPlatform (Deterministic Unit & Contract Tests)"]
    end

    CLI --> Core
    GUI --> Core
    Core --> Abs
    Abs --> Win
    Abs --> Sbx
    Abs --> Mem
```

### 2.1 GUI Zero-Business-Logic Contract
- `WinShift.Gui` depends **only** on `WinShift.Core` service interfaces and DI registration.
- An automated architecture boundary test in `tests/WinShift.Gui.Tests/` inspects `WinShift.Gui` via reflection/assembly references and fails CI if `WinShift.Gui` ever directly touches `Microsoft.Win32.Registry`, `System.Security.Cryptography.AesGcm`, `BouncyCastle`, or destructive `System.IO.File.Delete`/`Directory.Delete` against user or system targets.

### 2.2 UAC Least-Privilege Separation
- Both `src/Cli/app.manifest` and `src/Gui/app.manifest` declare `<requestedExecutionLevel level="asInvoker" uiAccess="false" />` alongside Windows 10/11 `<supportedOS>` and `<longPathAware>true</longPathAware>`.
- **Unprivileged (`asInvoker`) operations**: `scan`, `verify`, `plan-migrate`, `plan-resale`, `audit`, dry-run `backup`/`revert`, and user-scope `backup` run with standard user privileges.
- **Elevated operations**: Only system-mutating operations (`apply-resale`, `revert --apply`, elevated `apply-migrate` touching `HKLM`/services/DISM, `C:\Users\Default\NTUSER.DAT` mounting, Tier 2 VSS/`wbadmin`/`DISM`) enforce administrator elevation via `IPrivilegeChecker`, returning deterministic exit code `6` (`WinShiftExitCode.ElevationRequired`) in CLI or triggering an explicit on-demand UAC prompt (`runas`) in GUI.

---

## 3. Core Safety & Security Invariants

### 3.1 Hard Safety Gate (Non-Bypassable Backup-First Gate)
Enforced inside `ISafetyGate.EvaluateResaleGateAsync(backupDirectory)` in `WinShift.Core` — **no CLI flag (`--force`) or GUI checkbox can bypass it**. `apply-resale` is hard-blocked (`Passed = false`, CLI exit code `3`) if **any** of the four conditions fails:

1. **Presence**: `backupDirectory` does not exist, or any required artifact (`bundle.wshift`, `bundle-meta.json`, `SHA256SUMS.txt`) is missing.
2. **Volume Isolation**: `IVolumeProvider.GetVolumeInfo(backupDirectory).Kind` is `VolumeKind.SystemDrive` (e.g., `C:\`) or `VolumeKind.Unknown` (`IsApprovedResaleBackupTarget == false`). Backups must reside on an external removable disk (`E:\`), secondary non-system volume (`D:\`), or approved network/NAS share (`\\NAS\backup`).
3. **Dual Capability Attestation**: `bundle-meta.json` does not explicitly attest **both** `capabilities.revertSnapshot == true` AND `capabilities.personalClone == true`.
4. **Recomputed Cryptographic Integrity**: Live recomputed `SHA-256` of `bundle.wshift` fails to match `bundle-meta.json.archiveSha256` OR `SHA256SUMS.txt`, or `bundle-meta.json` fails its entry in `SHA256SUMS.txt`.

### 3.2 Dry-Run by Default & Deterministic Plan Confirmation Token
- Every mutating command (`backup`, `apply-migrate`, `apply-resale`, `revert`) computes and displays a full `DryRunPlan` (target files, registry keys, app policies, profiles, estimated bytes, risk levels, DPAPI notices, and warnings) before making any change.
- `IConfirmationTokenService.ComputeToken(DryRunPlan)` computes a deterministic `SHA-256` hex token over canonical JSON of **only** deterministic plan fields (`Mode`, deterministically ordered `Operations`, and `DeterministicParameters` such as `NewAdminUsername`, serialized 3-state app choices, `EnableSsdTrim`, `EnableFreeSpaceWipeCipherW`, `PurgeLocalVssShadows`). Volatile fields (`PlanId`, `CreatedAtUtc`) are excluded so separate CLI invocations (`plan-*` followed by `apply-*`) recompute the identical token.
- `ValidateToken` uses constant-time comparison; a missing/mismatched token or missing explicit acknowledgement (such as `KeepIntact` personal-data acknowledgement or `cipher /w` SSD wear warning acknowledgement) aborts with exit code `4` (`ConfirmationRequired`) and **zero mutations**.

### 3.3 Zero Plaintext Secrets & Log Redaction
- Passphrases are accepted **only** via `--passphrase-env <VAR>`, `--passphrase-file <path>`, or masked interactive stdin — never as CLI positional/flag values exposed in process listings.
- All passphrases and sensitive markers are immediately registered with `ILogRedactor`, which scrubs stdout, stderr, logs, and audit reports.
- Cryptographic buffers (`passphraseUtf8`, Argon2id Master Key `MK`, HKDF Content Encryption Key `CEK`, decrypted scratch buffers) are deterministically zeroed via `CryptographicOperations.ZeroMemory`.
- Plaintext sidecar metadata (`bundle-meta.json` and the `.wshift` public metadata header) strictly forbid PII, usernames, SIDs, emails, machine names, local paths, or secrets (verified by reflection contract tests).

---

## 4. Encrypted Bundle Container Specification (`.wshift` v1)

Personal backups and clones are written atomically (temp file + rename) into a bundle directory containing three files:
- `bundle.wshift` — Streaming authenticated encrypted archive containing `snapshot-index.json`, captured files, registry exports, service/power-plan/task snapshots, DISM associations, and installed app inventory.
- `bundle-meta.json` — Plaintext, strictly **zero-PII** metadata (`formatVersion`, `bundleId`, `createdAtUtc`, `mode`, `capabilities`, `archiveFileName`, `archiveSha256`, `archiveSizeBytes`, `cipher`, `kdf`, KDF parameters, `classificationCounts`, Tier 2 summary).
- `SHA256SUMS.txt` — Standard `<lowercase-64-hex>  <filename>` entries for `bundle.wshift` and `bundle-meta.json`.

### 4.1 Fixed Little-Endian Binary Header (68 Bytes + Authenticated Public Metadata)

| Byte Offset | Size (B) | Field | Specification / DoS Safety Bounds |
|---|---|---|---|
| `0..8` | `8` | `Magic` | Exact ASCII + marker bytes `"WSHFT\x00\x01\x00"` (`57 53 48 46 54 00 01 00`) |
| `8..10` | `2` | `FormatVersion` | `uint16 LE = 1` |
| `10` | `1` | `KdfId` | `0x01` = Argon2id v0x13 (RFC 9106) |
| `11` | `1` | `CipherId` | `0x01` = Streaming Chunked AES-256-GCM (NIST SP 800-38D) |
| `12..16` | `4` | `Argon2MemoryKiB` | `uint32 LE`; default `65536` (64 MiB), paranoid `262144` (256 MiB); DoS bounds `[19456..1048576]` |
| `16..20` | `4` | `Argon2Iterations` | `uint32 LE`; default `3`, paranoid `4`; DoS bounds `[2..64]` |
| `20..24` | `4` | `Argon2Parallelism` | `uint32 LE`; default `4`; DoS bounds `[1..16]`, must satisfy `m >= 8 * p` |
| `24..28` | `4` | `ChunkSizeBytes` | `uint32 LE`; default `65536` (64 KiB); allowed `[4096..16777216]` |
| `28..60` | `32` | `Salt` | CSPRNG 256-bit salt unique per bundle |
| `60..64` | `4` | `NoncePrefix` | CSPRNG 32-bit prefix for deterministic chunk nonces |
| `64..68` | `4` | `PublicMetadataLength` | `uint32 LE`; max `65536` bytes |
| `68..68+N` | `N` | `PublicMetadataJson` | UTF-8 JSON (zero PII/secrets), authenticated as part of every chunk's AAD |

### 4.2 Key Separation & Streaming Chunk AEAD
- **Key Derivation**:
  - `MK = Argon2id(passphraseUtf8, Salt, m, t, p, outLen = 32)` via `BouncyCastle.Cryptography 2.7.0` (`Argon2BytesGenerator`).
  - `CEK = HKDF-SHA256(ikm = MK, salt = Salt, info = "winshift-v1-aead-key", outLen = 32)` via .NET 8 BCL `HKDF`.
- **Per-Chunk Encryption** (chunk index `i` as `uint64` big-endian starting at `0`):
  - **96-bit Nonce**: `nonce = NoncePrefix[0..4] || chunkIndex[uint64 BE]` (eliminates random-nonce birthday limits across multi-GB archives).
  - **Associated Data (AAD)**: `AAD_i = SHA256(raw_header_bytes[0..68+N]) || chunkIndex[uint64 BE] || isFinalByte[0x00 | 0x01]`.
    - Binds the entire binary header + public metadata against downgrade or tampering.
    - Binds `chunkIndex` against chunk reordering, duplication, or splicing.
    - Binds `isFinalByte = 0x01` exclusively on the terminal chunk against silent truncation.
  - **Chunk Frame**: `[uint32 LE plaintextLen][ciphertext (plaintextLen bytes)][gcmTag (16 bytes)]`.

---

## 5. Declarative Manifest Engine & 3-Way DPAPI Classification

Zero application paths or registry keys are hardcoded inside `WinShift.Core`. All capture, migration, sanitization, and audit logic is driven by community-extensible YAML/JSON manifests under `manifests/`, strictly validated against `schemas/manifest.schema.json` (JSON Schema Draft 2020-12 with `$defs`, `unevaluatedProperties: false`, `dependentRequired`, and explicit regex `pattern` assertions).

### 5.1 Core Production Manifests
- `manifests/windows-tweaks.yaml` — `HKLM`/`HKCU` system optimizations, `Default\NTUSER.DAT` inheritance flags, services, power plans, scheduled tasks, startup entries, DISM default associations.
- `manifests/windhawk.yaml` — `C:\ProgramData\Windhawk` (`ModsSource`, compiled `Engine\Mods`, excluding disposable `Engine\Symbols`), `HKLM\SOFTWARE\Windhawk`, service stop/restart, personal-path scrubbing.
- `manifests/antigravity.yaml` — `%USERPROFILE%\.gemini\` (`config/` skills/rules/plugins/hooks/`mcp_config.json`, `antigravity/brain/` conversations & artifacts, `mcp_oauth_tokens.json`, `antigravity-cli/`, `%APPDATA%\Antigravity*`).
- `manifests/browsers.yaml` — Brave, Chrome, Edge multi-profile separation (`Default`, `Profile *`) between portable preferences/bookmarks and DPAPI/ABE v20 stores (`Local State`, `Cookies`, `Login Data`, `Web Data`).
- `manifests/gaming-comms.yaml` — Steam (`local.vdf` DPAPI, `loginusers.vdf`, `userdata`), Epic Games (`[RememberMe]`, `webcache*`), Discord (`Local State` + `leveldb`), SignalRGB (`SignalRgb.Service` + hidden Appx), PhoneBox (`config.json` + `config.json.bak` + `wifi-adb-phones.json`), LibreHardwareMonitor.
- `manifests/dev-tools.yaml` — Git, OpenSSH (`.ssh` + `HKCU\Software\OpenSSH\Agent\Keys`), GPG, VS Code (`state.vscdb` `secret://`), PowerShell 5.1/7 (`PSReadLine\ConsoleHost_history.txt`), Windows Terminal (Store & Unpackaged).

### 5.2 Honest 3-Way DPAPI Taxonomy & Schema Guardrail

| Schema Enum | UI / Documentation Label | Mode 1 (Snapshot/Revert) | Mode 2 (Exact Personal Clone) | Mode 3 (Resale Handover) |
|---|---|---|---|---|
| `portable` | `portable` | Encrypted in snapshot | Copied and restored (with `%USERPROFILE%` remap) | Kept clean/intact if selected, or uninstalled |
| `dpapi` | `machine-bound-dpapi` | Metadata + same-PC Tier 2 only | **NEVER raw-copied** (`skipDpapiWithGuidance` or `exclude`) | **Irreversibly destroyed** |
| `personal` | `personal-sensitive` | Encrypted in snapshot | Encrypted in `.wshift` clone and restored | **Irreversibly destroyed + Privacy Audited** |

`schemas/manifest.schema.json` enforces zero-loophole Draft 2020-12 `if`/`then` guardrails: any `paths[]` or `registryKeys[]` item whose explicit **or inherited** classification is `"dpapi"` is rejected at load time if `migrateAction` is `"copy"` or omitted, or if `sanitizeAction` is anything other than `"delete"`. See [docs/DPAPI_AND_MIGRATION.md](docs/DPAPI_AND_MIGRATION.md) for the full technical breakdown.

---

## 6. Resale Mode — 2-Phase Clean-Profile Inheritance & Forensic Audit

In-place regex scrubbing of an active seller profile always leaks forensic residue (`NTUSER.DAT` transaction logs, `UsrClass.dat` ShellBags, Jump Lists, Thumbcache, WebView2). WinShift instead performs a coordinated **2-Phase Clean-Profile Inheritance** workflow:

```mermaid
sequenceDiagram
    participant S as Seller Session (Elevated)
    participant G as Core SafetyGate & Planner
    participant H as Default\NTUSER.DAT & DISM
    participant W as Windhawk & Apps
    participant P2 as Phase 2 (SYSTEM / New Admin)
    participant A as Privacy Auditor

    S->>G: plan-resale / apply-resale (External Backup Dir)
    G->>G: Verify non-C:, revert+clone flags, live SHA-256, Confirm Token
    G-->>S: Gate PASS + Elevated Token Check (SeBackup/SeRestore)

    rect rgb(30, 41, 59)
        Note over S,W: Phase 1 — Seller Session Preparation
        S->>H: Backup & RegLoadKeyW(C:\Users\Default\NTUSER.DAT)
        H->>H: Inject allowlisted portable HKCU tweaks (strip C:\Users\SELLER)
        H->>H: Dispose handles + GC flush + RegUnLoadKeyW
        S->>H: Export & import filtered OEMDefaultAssociations.xml via DISM
        S->>W: Stop Windhawk -> scrub personal paths -> restart Windhawk
        S->>W: Apply 3-state app choices (KeepClean / UninstallCompletely / KeepIntact)
        S->>S: Kill OneDrive.exe & unlink HKCU\...\OneDrive\Accounts FIRST
        S->>S: Purge CredMan/Vault, OpenSSH Agent\Keys, Wi-Fi, Bluetooth BTHPORT
        S->>S: NetUserAdd(Owner) + LookupAccountSidW(S-1-5-32-544) -> Local Admin
        S->>P2: Execute immediately (if unloaded/sandbox) OR stage SYSTEM handover task
    end

    rect rgb(30, 58, 45)
        Note over P2,A: Phase 2 — Post-Logoff Destruction & Audit
        P2->>P2: Verify seller Win32_UserProfile.Loaded == false
        P2->>P2: NetUserDel + Win32_UserProfile.Delete() / DeleteProfileW (no wmic.exe)
        P2->>P2: Stop WSearch -> delete Windows.edb & Windows.db* -> restart WSearch
        P2->>P2: Clear EventLogs, Prefetch, WER, CrashDumps, DeliveryOpt, bam\State
        P2->>P2: Optional SSD TRIM (Optimize-Volume -ReTrim) & opt-in VSS purge / cipher /w
        P2->>A: Run Post-Sanitize Privacy Auditor
        A-->>P2: Write redacted audit-report.html + audit-report.json (Exit 0 or 7)
    end
```

> **Windows 11 Classic Context Menu Caveat**: `HKCU\Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}` resides in `UsrClass.dat`, not `NTUSER.DAT`. Manifest rules explicitly declare `inheritTarget: defaultUsrClassOrRunOnce` so WinShift applies it cleanly via `Default\AppData\Local\Microsoft\Windows\UsrClass.dat` or a clean first-logon `RunOnce` hook.

See [docs/THREAT_MODEL_RESALE.md](docs/THREAT_MODEL_RESALE.md) for all 17 forensic vectors, hardware storage limits, and residual risk boundaries.

---

## 7. Two-Tier Revert Strategy

WinShift pairs fast application rollback with OS-level bare-metal recovery:

- **Tier 1 — Versioned Encrypted Application & Configuration Snapshot**: Captures binary registry subtrees (`RegSaveKeyExW` with `REG_LATEST_FORMAT`), service startup states (guarding critical OS services), `.pow` power plans, non-Microsoft Scheduled Task XMLs, DISM default associations, Windhawk, Antigravity, and 4-source app inventory (`winget export`, Registry Uninstall, Store Appx, portable). Supports selective or bulk rollback via `winshift revert` after dry-run confirmation.
- **Tier 2 — Windows VSS, Bare-Metal System Image & WinRE Recovery**: Integrates `SRSetRestorePointW` (setting `SystemRestorePointCreationFrequency = 0` to bypass the 24-hour throttle), `wbadmin start backup -allCritical`, and VSS-mounted/offline `DISM /Capture-Image` differential `.wim` hooks, paired with the WinRE step-by-step runbook in [docs/RECOVERY_GUIDE.md](docs/RECOVERY_GUIDE.md).

---

## 8. Platform Abstraction Layer (PAL) & Host-Safe Sandbox Contract

Every OS side effect in `WinShift.Core` goes through 12 frozen PAL interfaces under `src/Core/Abstractions/Platform/`:

| PAL Interface | Responsibility |
|---|---|
| `IFileSystem` | Windows-path-normalizing (`C:\...`, `\\NAS\share\...`) file/dir I/O, streams, globs, `SecureDeleteFileAsync`, SDDL ACLs |
| `IVolumeProvider` | Volume classification (`SystemDrive`, `SecondaryFixed`, `ExternalRemovable`, `NetworkNas`), SSD TRIM, BitLocker detection |
| `IRegistryService` | `HKLM`/`HKCU`/`HKU` CRUD, 64/32-bit `WOW6432Node` views, subtree snapshots, `RegSaveKeyExW`/`RegRestoreKeyW` |
| `IRegistryHiveManager` + `IMountedHive` | Offline hive mount/unmount lifecycle (`RegLoadKeyW`/`RegUnLoadKeyW`), dual-surface access, deterministic flush & disposal |
| `IUserProfileManager` | Clean local admin creation (`S-1-5-32-544`), loaded-profile checks, `Win32_UserProfile.Delete()`, OneDrive/MSA unlink, deferred Phase 2 scheduling |
| `IAppInventoryProvider` | 4-source app detection (`WinGet`, Registry 64/32, Store Appx, portable), install/uninstall, wildcard Appx cleanup |
| `ISystemStateProvider` | Services, process stop, power plans, scheduled tasks, startup entries, DISM XML, CredMan, OpenSSH Agent keys, Wi-Fi, Bluetooth, Event Logs, Search Index, DeliveryOpt, Temp/Prefetch/WER, opt-in free-space wipe |
| `IVssIntegrationService` | System Restore Points, local VSS shadow counting/purging, `wbadmin`/`DISM` image hooks, recovery guide output |
| `IPrivilegeChecker` | UAC elevation detection, `SeBackupPrivilege`/`SeRestorePrivilege` enablement & `ERROR_NOT_ALL_ASSIGNED` checks |
| `IProcessRunner` | Process execution abstraction (zero real `Process.Start` in sandbox/tests) |
| `IEnvironmentProvider` | Virtual Windows environment variables (`%USERPROFILE%`, `%APPDATA%`, `%PROGRAMDATA%`, etc.) isolated from host OS |
| `IClock` | Deterministic UTC time provider |

### 8.1 Why Custom `WindowsPathNormalizer` Replaces `TestableIO.MockFileSystem`
`TestableIO.System.IO.Abstractions.TestingHelpers` uses the host OS separator (`/` on Linux) and mangles Windows paths like `C:\ProgramData\Windhawk\engine.ini` into `/C:\ProgramData\Windhawk\engine.ini`. WinShift bans `TestableIO.*` completely and implements `WindowsPathNormalizer`, `SandboxVolumeMap`, and `SandboxPathGuard` so Windows drive/UNC paths behave identically on `ubuntu-latest` and `windows-latest`, with strict protection against path traversal (`..`), drive-relative paths (`C:foo`), extended device prefixes (`\\?\`, `\\.\`, `\??\`), trailing spaces/dots, DOS device names (`CON`, `NUL`, `COM1`), and live or dangling host symlink escapes.

### 8.2 File-Backed Sandbox (`--sandbox-root <dir>`) Disk Layout
Used by opaque-box CLI & E2E suites without ever touching the host OS:

```text
<sandbox-root>/
├── drives/
│   ├── C/                      # C:\...            (VolumeKind.SystemDrive — blocked for Resale gate)
│   ├── D/                      # D:\...            (VolumeKind.SecondaryFixed)
│   ├── E_External/             # E:\...            (VolumeKind.ExternalRemovable)
│   └── NAS/                    # \\NAS\backup\...  (VolumeKind.NetworkNas)
├── registry/
│   ├── hklm.json               # Typed HKLM snapshot
│   ├── hkcu.json               # Typed HKCU snapshot
│   └── default-ntuser.json     # Synced C:\Users\Default\NTUSER.DAT hive
└── system/
    ├── profiles.json           # User profiles + scheduled deferred handovers
    ├── apps.json               # 4-source installed apps + install/uninstall history
    └── state.json              # Services, power plans, tasks, Wi-Fi, BT, CredMgr, EventLogs, SearchIndex, VSS, privileges
```

---

## 9. Deterministic CLI Exit Codes (`0..7`)

| Exit Code | Enum Member | Meaning |
|---|---|---|
| `0` | `Success` | Operation succeeded, or Dry-Run plan generated cleanly with zero mutations |
| `1` | `UnhandledError` | Unhandled runtime or I/O failure |
| `2` | `InvalidArgumentsOrSchema` | Invalid CLI arguments or Manifest / JSON Schema validation failure |
| `3` | `SafetyGateBlocked` | Hard Safety Gate blocked Resale (missing/C:-resident/unverified snapshot + personal clone) |
| `4` | `ConfirmationRequired` | Missing/mismatched dry-run `--confirm-token` or missing explicit warning acknowledgement (`KeepIntact` / `cipher /w` SSD wear) |
| `5` | `CryptoOrIntegrityFailure` | AEAD tag failure, wrong passphrase, malformed `.wshift` header/KDF DoS bounds, or SHA-256 integrity mismatch |
| `6` | `ElevationRequired` | UAC Administrator elevation required for system-mutating action |
| `7` | `AuditFailed` | Post-Sanitize Privacy Audit detected residual PII, profile artifacts, or secret tokens |
