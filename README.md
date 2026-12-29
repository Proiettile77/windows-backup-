# WinShift

**WinShift** is an open-source, Engine-First Windows 10/11 PC lifecycle tool (CLI + Dark Desktop GUI) that lets power users manage **Full Snapshot & Revert**, **Exact Personal Clone** migration across PCs, and **Resale / Sanitized Handover** — preserving Windows tweaks, **Windhawk**, and chosen apps while irreversibly removing personal accounts, secrets, and **Antigravity** (`%USERPROFILE%\.gemini\`) data.

---

## 3 Coordinated Lifecycle Modes

```mermaid
flowchart TD
    Start["Windows 10/11 Workstation"] --> Scan["Read-Only Scan (asInvoker)<br/>Manifests + 4-Source Apps + DPAPI Classification"]
    Scan --> Mode1["Mode 1: Full Snapshot &amp; Revert<br/>Encrypted .wshift + Tier 2 VSS / wbadmin / DISM"]
    Scan --> Mode2["Mode 2: Exact Personal Clone<br/>Portable Encrypted Bundle for New PC"]
    Mode1 --> Gate{"Hard Safety Gate<br/>Verified External/Non-C: Backup<br/>SHA-256 + Revert + Clone"}
    Mode2 --> Gate
    Gate -- "Blocked (Exit 3)" --> Block["Apply Resale Hard-Blocked<br/>Zero Mutations"]
    Gate -- "Passed" --> DryRun["Mandatory Dry-Run Plan<br/>+ SHA-256 Confirmation Token"]
    DryRun --> Mode3["Mode 3: Resale / Sanitized Handover<br/>Clean-Profile Inheritance + Radical Wipe"]
    Mode3 --> Audit["Post-Sanitize Privacy Auditor<br/>17 Forensic Vectors -> audit-report.html + .json"]
```

1. **Full Snapshot & Revert (`backup`, `verify`, `revert`)**
   - Saves a versioned, authenticated encrypted snapshot (`.wshift`, Argon2id + chunked AES-256-GCM + `SHA256SUMS.txt`) of Windows optimizations (`HKLM`/`HKCU`, services, power plans, startup, scheduled tasks), **Windhawk**, installed apps (`WinGet`, Registry Uninstall 64/32, Microsoft Store, portable), and the full **Antigravity** ecosystem (`%USERPROFILE%\.gemini\`).
   - Two-tier rollback: **Tier 1** selective/bulk app & config restore plus **Tier 2** Windows System Restore Point (`SRSetRestorePointW`), `wbadmin`, and `DISM` WIM recovery hooks (`docs/RECOVERY_GUIDE.md`).
2. **Exact Personal Clone (`plan-migrate`, `apply-migrate`)**
   - Rebuilds your workstation environment on a new PC (including different hardware or Windows username) by remapping `%USERPROFILE%`, reinstalling portable WinGet apps, restoring Windhawk/Antigravity/configs, and transparently separating portable data from Windows **DPAPI** machine-bound secrets.
3. **Resale / Sanitized Handover (`plan-resale`, `apply-resale`, `audit`)**
   - Uses **Clean-Profile Inheritance** instead of fragile in-place regex cleaning:
     - Preserves `HKLM` tweaks and injects allowlisted, personal-path-sanitized `HKCU` tweaks into `C:\Users\Default\NTUSER.DAT` (`RegLoadKeyW`/`RegUnLoadKeyW`) + UCPD-safe `DISM` OEM default app associations.
     - Preserves `C:\ProgramData\Windhawk` and `HKLM\SOFTWARE\Windhawk` while scrubbing hardcoded seller paths.
     - Interactive 3-state per-app selector: **KeepClean**, **UninstallCompletely** (removing services like `SignalRgb.Service`, Appx, and `AppData`/`ProgramData` leftovers), or **KeepIntact** (gated on explicit no-personal-data confirmation).
     - Creates a clean local admin (`Owner` or custom name), unlinks OneDrive **before** deleting local files, removes the seller profile (`Win32_UserProfile` / `DeleteProfileW`), purges Credential Manager, OpenSSH `Agent\Keys`, Wi-Fi, Bluetooth, Event Logs, Search Index (`Windows.edb` & Win11 `Windows.db*`), Prefetch, WER, Delivery Optimization, `.gemini`, `.ssh`, `.gnupg`, browsers, Discord, Steam, Epic, and PhoneBox (`config.json.bak`).
     - Concludes with an automated **Post-Sanitize Forensic Privacy Audit** generating redacted `audit-report.json` and `audit-report.html`.

---

## Honest Windows DPAPI & Portability Matrix

WinShift **never** copies raw DPAPI blobs across machines or attempts to bypass Chromium App-Bound Encryption (`v20` / `IElevator`). Every item is classified transparently:

| Classification | Examples | Full Snapshot | Cross-PC Clone | Resale Mode |
|---|---|---:|---:|---:|
| **`portable`** | `HKLM`/`HKCU` tweaks, Windhawk `ModsSource`/compiled mods/settings, WinGet inventory, Browser bookmarks/preferences, Antigravity `skills`/`rules`/`plugins` | Included | Auto-Migrated | Preserved / Cleaned |
| **`machine-bound-dpapi`** (`dpapi`) | Chromium `Local State` (`v10`/`v20` ABE), `Cookies`, `Login Data`, Electron `safeStorage` (Discord, VS Code), Credential Manager, `HKCU\Software\OpenSSH\Agent\Keys`, Steam `local.vdf`, Epic `[RememberMe]` | Excluded / Noted | **Never Raw-Copied** (Guided Sync / Re-Login Checklist) | **Destroyed / Purged** |
| **`personal-sensitive`** (`personal`) | Antigravity `brain/` conversations & artifacts, `mcp_oauth_tokens.json`, `.ssh` private keys, `.gnupg`, PhoneBox `config.json` & `.bak`, PowerShell `PSReadLine` history | Encrypted (`.wshift`) | Encrypted & Remapped | **Irreversibly Destroyed** |

See [docs/DPAPI_AND_MIGRATION.md](docs/DPAPI_AND_MIGRATION.md) for the complete technical breakdown.

---

## Mandatory Safety Warnings (Resale & Cryptography)

- **Hard Safety Gate (Non-Bypassable):** `apply-resale` cannot run — there is no `--force` or `--skip-gate` flag — unless a verified revert snapshot **and** personal clone exist with matching live `SHA-256` checksums on an external, secondary, or NAS volume (never `C:` or loopback shares like `\\127.0.0.1\C$`).
- **Dry-Run by Default:** Every mutating command computes a deterministic dry-run plan and a 64-character SHA-256 `--confirm-token`. Nothing is written or deleted until confirmed.
- **Zero Plaintext Secrets:** All personal backups use authenticated encryption (**RFC 9106 Argon2id** + chunked **AES-256-GCM**). Raw `--passphrase` CLI arguments are rejected (use `--passphrase-env` or `--passphrase-file`), and `bundle-meta.json` contains zero PII.
- **SSD & Forensic Honesty:** `cipher /w` is opt-in only and gated behind an explicit SSD wear acknowledgement. Software cannot deterministically verify NAND wear-leveled blocks or kernel-locked hives (`Amcache.hve`, `SRUDB.dat`) on a live OS; see [docs/THREAT_MODEL_RESALE.md](docs/THREAT_MODEL_RESALE.md).

---

## Architecture & Declarative Community Manifests

- **Engine-First (.NET 8 LTS + Avalonia 11 Dark Fluent GUI):** `src/Core/` holds 100% of business logic, cryptography, and Windows PAL adapters. Both `src/Cli/` (`winshift`) and `src/Gui/` (`WinShift.Gui`) are thin shells using `level="asInvoker"` (requesting UAC only for system mutations).
- **Zero Hardcoded App Paths (`manifests/`):** All detection, classification, migration, and sanitization rules are declared in YAML/JSON validated against `schemas/manifest.schema.json` (JSON Schema Draft 2020-12):
  - `manifests/windows-tweaks.yaml`
  - `manifests/windhawk.yaml`
  - `manifests/antigravity.yaml`
  - `manifests/browsers.yaml`
  - `manifests/gaming-comms.yaml`
  - `manifests/dev-tools.yaml`

See [ARCHITECTURE.md](ARCHITECTURE.md) and [docs/adr/0001-tech-stack.md](docs/adr/0001-tech-stack.md).

---

## Installation & Automatic Updates (Windows 10/11 x64)

### 1-Line PowerShell Install (No .NET SDK or Admin Required)
```powershell
irm https://raw.githubusercontent.com/Proiettile77/windows-backup-/main/scripts/install.ps1 | iex
```
This downloads the latest GitHub Release ZIP, **verifies its `SHA-256` checksum** against `SHA256SUMS.txt`, installs `WinShift.Gui.exe`, `winshift.exe`, `manifests/`, and `schemas/` into `%LOCALAPPDATA%\WinShift`, adds `winshift` to your user `PATH`, and creates Desktop & Start Menu shortcuts.

- **Manual Download:** grab `WinShift-<version>-win-x64.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Proiettile77/windows-backup-/releases).
- **Automatic Updates:** `WinShift.Gui.exe` checks GitHub Releases on startup (and on demand via the **Aggiornamenti** button), verifies the `SHA-256` checksum of new releases, and applies updates in 1 click.

---

## Quickstart (CLI)

```powershell
# 1. Read-only system scan (unprivileged)
winshift scan --json

# 2. Dry-run encrypted snapshot + personal clone to external drive E:
winshift backup --output E:\WinShift\Backup2026 --mode full --json

# 3. Apply confirmed backup using passphrase from environment variable
$env:WINSHIFT_PASSPHRASE = "your-strong-passphrase"
winshift backup --output E:\WinShift\Backup2026 --mode full --passphrase-env WINSHIFT_PASSPHRASE --apply --confirm-token <64-hex-token>

# 4. Deep verify checksums, AEAD tags, inner file hashes, and Resale Safety Gate
winshift verify E:\WinShift\Backup2026 --deep --passphrase-env WINSHIFT_PASSPHRASE

# 5. Plan & apply cross-PC migration on New PC
winshift plan-migrate --from E:\WinShift\Backup2026 --passphrase-env WINSHIFT_PASSPHRASE
winshift apply-migrate --from E:\WinShift\Backup2026 --passphrase-env WINSHIFT_PASSPHRASE --confirm-token <token>

# 6. Plan & apply Resale / Sanitized Handover (requires Administrator elevation for apply)
winshift plan-resale --backup-dir E:\WinShift\Backup2026 --new-admin Owner --seller-email you@example.com
winshift apply-resale --backup-dir E:\WinShift\Backup2026 --new-admin Owner --seller-email you@example.com --confirm-token <token>

# 7. Standalone Post-Sanitize Forensic Privacy Audit
winshift audit --seller-user YourUser --seller-email you@example.com --output-dir C:\Users\Public\WinShift\Audit

# 8. Selective or bulk Tier 1 Snapshot Revert
winshift revert --from E:\WinShift\Backup2026 --components windhawk,antigravity --passphrase-env WINSHIFT_PASSPHRASE
```

---

## Building & Testing Safely (Zero Host Mutation)

All automated tests run strictly against `InMemoryPlatform` or isolated `--sandbox-root` directories and **never** touch the real host OS registry or files:

```bash
dotnet build WinShift.sln -c Release --no-incremental
dotnet test WinShift.sln -c Release --no-build
```

## License

Licensed under the [MIT License](LICENSE).