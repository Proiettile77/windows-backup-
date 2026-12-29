# Threat Model — Resale / Sanitized Handover Mode

This document defines the security boundaries, protected assets, Windows 10/11 forensic leak vectors, operational safety controls, Privacy Auditor coverage, and **honest hardware/OS residual risks** for WinShift **Mode 3 (Resale / Sanitized Handover)**.

---

## 1. Purpose, Protected Assets & Adversary Model

**Objective**: Deliver a Windows 10/11 machine that preserves non-personal system optimizations (`HKLM` tweaks, power plans, sanitized Windhawk mods, allowlisted `HKCU` UI tweaks, and buyer-approved apps) while preventing a buyer from recovering the seller's personal identity, accounts, credentials, conversations, or files.

### 1.1 Protected Assets
- Windows user account name, Security Identifier (SID), Microsoft Account (MSA) / Entra ID linkage, and OneDrive cloud data.
- Credentials, session cookies, OAuth tokens, and private keys (Windows Credential Manager, Web Vault, Chromium `v10`/`v20` stores, Electron `safeStorage`, `%USERPROFILE%\.ssh\*`, `HKCU\Software\OpenSSH\Agent\Keys`, `.gnupg`, `.git-credentials`).
- Google Antigravity data (`%USERPROFILE%\.gemini\`: `brain/` conversations & artifacts, `conversations/`, `mcp_oauth_tokens.json`, `mcp_config.json` embedded `"env"` API keys, `oauth_creds.json`).
- Application histories and secrets (Brave/Chrome/Edge profiles, Discord, Steam, Epic Games, SignalRGB account tokens, PhoneBox `config.json` & `config.json.bak`, PowerShell `PSReadLine\ConsoleHost_history.txt`, VS Code workspace/file history).
- Personal file paths leaking seller username/email inside machine-wide locations (`C:\ProgramData\Windhawk`, `HKLM\SOFTWARE\Windhawk`, `C:\Users\Default\NTUSER.DAT`, Windows Search Index, WER, Prefetch).
- BitLocker recovery keys tied to the seller's Microsoft Account and local VSS shadow copies on `C:`.

### 1.2 Adversary Tiers
- **Tier A — Casual Buyer**: Uses Windows Explorer, Settings, browsers, installed apps, Task Manager, and Search normally.
- **Tier B — Forensic Hobbyist / Informed Buyer**: Holds local Administrator privileges on the handed-over Windows OS and runs standard Windows DFIR tools (Eric Zimmerman's EZ Tools, Registry Explorer, SQLite Browser, `strings`, `vssadmin`, PowerShell, Event Viewer).
- **Tier C — Hardware Forensic Lab / State-Level Adversary**: Removes the NVMe/SATA SSD for raw NAND chip-off analysis, inspects over-provisioned flash blocks, or conducts offline forensics on kernel-locked OS hives (`Amcache.hve`, `AppCompatCache`, `USBSTOR`).

> **Scope Statement**: WinShift Resale Mode is engineered to **defeat Tier A and Tier B** while transparently documenting where **Tier C** requires full hardware cryptographic erasure (NVMe Sanitize / BitLocker crypto-erase + clean OS reinstall).

---

## 2. Why Regex-Based In-Place Profile Cleaning Fails

Attempting to sanitize a PC by deleting selected files or regex-scrubbing the seller's existing Windows profile (`C:\Users\<seller>`) inevitably leaves high-value forensic artifacts behind:

1. **Registry Hive Slack & Transaction Logs**: `NTUSER.DAT`, `NTUSER.DAT.LOG1`, and `NTUSER.DAT.LOG2` retain deleted keys in unallocated hive cells alongside `RunMRU`, `TypedPaths`, `TypedURLs`, `RecentDocs`, `ComDlg32\OpenSavePidlMRU`, `LastVisitedPidlMRU`, `WordWheelQuery`, ROT13-encoded `UserAssist` execution counts, and `OpenSSH\Agent\Keys`.
2. **Explorer & Shell Forensics**: `UsrClass.dat` (`BagMRU` / `Bags` ShellBags + `MuiCache`), `%APPDATA%\Microsoft\Windows\Recent\` Jump Lists (`AutomaticDestinations`/`CustomDestinations`), and `thumbcache_*.db` record every folder and image ever viewed — even on external USB drives that were later disconnected.
3. **Embedded Browser & Store Caches**: `EBWebView` WebView2 folders, Store package `AC\` directories, `ActivitiesCache.db`, and DPAPI Protect master keys (`%APPDATA%\Microsoft\Protect\<SID>`) remain scattered across user profile trees.

WinShift rejects in-place profile scrubbing in favor of **2-Phase Clean-Profile Inheritance**:
- Export **only** allowlisted, path-sanitized `portable` `HKCU` tweaks and inject them into `C:\Users\Default\NTUSER.DAT` via `RegLoadKeyW`/`RegUnLoadKeyW` (`SeBackupPrivilege` + `SeRestorePrivilege`).
- Export/import filtered default app associations via `DISM` (`OEMDefaultAssociations.xml`), avoiding `UCPD.sys` and SID-bound `UserChoice` hashes.
- Create a fresh local Administrator account (e.g., `Owner`) via `NetUserAdd` + localized Administrators SID `S-1-5-32-544` (`LookupAccountSidW`) so it inherits `Default\NTUSER.DAT` on first logon.
- Completely destroy the seller account and profile in Phase 2 (after seller logoff, via `Win32_UserProfile.Delete()` / `DeleteProfileW`, never deprecated `wmic.exe`) plus system-wide caches outside `C:\Users\<seller>`, followed by the automated Privacy Auditor.

---

## 3. Comprehensive Windows Forensic Leak Vector Matrix (All 17 Vectors)

| # | Forensic Vector | Exact Windows Path / Registry Key | What Leaks | Survives Profile Delete? | WinShift Resale Mitigation | Privacy Auditor Verification |
|---|---|---|---|---|---|---|
| 1 | **Seller `NTUSER.DAT` & `.LOG*`** | `C:\Users\<seller>\NTUSER.DAT`, `.LOG1`, `.LOG2` (`RunMRU`, `TypedPaths`, `TypedURLs`, `RecentDocs`, `ComDlg32\OpenSavePidlMRU`, `LastVisitedPidlMRU`, `WordWheelQuery`, `UserAssist` ROT13, `Map Network Drive MRU`, `OpenSSH\Agent\Keys`) | Executed commands, browsed paths/URLs, recent files, SSH agent private keys | No (if profile deleted cleanly) | Allowlist-only injection into `Default\NTUSER.DAT` (never raw `NTUSER.DAT` copy); Phase 2 `Win32_UserProfile.Delete()` / `DeleteProfileW` | Verifies `C:\Users\<seller>` and `ProfileList\<SID>` absent; inspects `Default\NTUSER.DAT` for seller username/paths |
| 2 | **`UsrClass.dat` & ShellBags** | `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat` (`BagMRU`, `Bags`, `MuiCache`) | Complete directory tree of every folder opened in Explorer (including external drives & deleted dirs) | No | Destroyed with seller profile deletion | Verifies no residual seller `UsrClass.dat` under `C:\Users\*` |
| 3 | **Jump Lists & Recent LNKs** | `%APPDATA%\Microsoft\Windows\Recent\{AutomaticDestinations,CustomDestinations,*.lnk}` | Recent document paths, RDP targets, app launch timestamps | No | Destroyed with seller profile deletion | Verifies buyer `Owner` profile has clean `Recent\` folder |
| 4 | **Windows Search Index** | `C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb` (Win10) **AND** `Windows.db`, `Windows.db-wal`, `Windows.db-shm`, `Windows-gather.db*`, `Windows-usn.db*` (Win11 22H2+) | System-wide index of seller filenames, paths, email bodies, and document text snippets | **YES** | Stop `WSearch` -> delete **both** `Windows.edb` AND all `Windows.db*` / `Windows-gather.db*` / `Windows-usn.db*` -> restart `WSearch` | Verifies no pre-sanitize `Windows.edb` or `Windows.db*` files remain |
| 5 | **Thumbcache & Iconcache** | `%LOCALAPPDATA%\Microsoft\Windows\Explorer\{thumbcache_*.db,iconcache_*.db}` | Cached JPEG/BMP thumbnails of seller photos and documents | No | Destroyed with seller profile deletion | Verifies no pre-sanitize `thumbcache_*.db` in surviving profiles |
| 6 | **WebView2 Caches (`EBWebView`)** | `%LOCALAPPDATA%\*\EBWebView\*`, `Packages\*\AC\Microsoft\Internet Explorer\*`, Widgets / Edge WebView2 dirs | Embedded Chromium cookies, Local Storage, history, autofill from desktop & Store apps | Partially (if under `ProgramData` or app dirs) | Destroyed with seller profile; remaining kept apps cleaned | Scans `C:\ProgramData` and kept app dirs for residual `EBWebView` trees |
| 7 | **CrashDumps & Windows Error Reporting (WER)** | `%LOCALAPPDATA%\CrashDumps\*.dmp`, `C:\ProgramData\Microsoft\Windows\WER\{ReportArchive,ReportQueue}\*`, `C:\Windows\Minidump\*`, `C:\Windows\MEMORY.DMP` | Process memory dumps containing plaintext secrets/tokens and stack traces with seller paths | **YES** (`ProgramData\WER`, `Minidump`, `MEMORY.DMP`) | Purge `ProgramData\WER\*`, `C:\Windows\Minidump\*`, `C:\Windows\MEMORY.DMP` | Flags any `.dmp` or WER report older than sanitize timestamp |
| 8 | **Prefetch** | `C:\Windows\Prefetch\*.pf`, `Layout.ini` | Execution history and referenced paths (incl. `C:\Users\<seller>\...`) of every `.exe` run | **YES** | Clear `C:\Windows\Prefetch\*.pf` & `Layout.ini` in Phase 2 | Flags pre-sanitize `.pf` files or files referencing uninstalled apps/seller |
| 9 | **Delivery Optimization & WU Cache** | `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache` | Cached package metadata and LAN peer records | **YES** | Clear via `Delete-DeliveryOptimizationCache -Force` | Verifies cache directory cleared |
| 10 | **AppCompat / ShimCache / `Amcache.hve` / BAM / DAM / SRUM** | `C:\Windows\AppCompat\Programs\Amcache.hve`, `C:\Windows\System32\SRU\SRUDB.dat`, `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`, `bam\State\UserSettings\<Old-SID>`, `dam\State\UserSettings\<Old-SID>` | Binary SHA-1 hashes, paths under `C:\Users\<seller>`, per-app network stats | **YES** (`Amcache.hve` is **kernel-locked**) | Delete `bam\State\UserSettings\<Old-SID>` and `dam\State\UserSettings\<Old-SID>`; rotate `SRUDB.dat` if `DPS` stoppable; disclose kernel-locked `Amcache.hve` / `AppCompatCache` honestly | Checks `bam`/`dam` for `<Old-SID>`; emits explicit `LockedSystemArtifactInconclusive` warning for kernel-locked `Amcache.hve` |
| 11 | **Windows Timeline / Activity History** | `%LOCALAPPDATA%\ConnectedDevicesPlatform\<L.username>\ActivitiesCache.db` | App and URL usage timeline | No | Destroyed with seller profile deletion | Verifies zero `ConnectedDevicesPlatform` folders for seller |
| 12 | **USB & Mounted Devices History** | `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`, `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`, `C:\Windows\INF\setupapi.dev.log` | Friendly names and hardware serial numbers of previously attached USB drives/phones | **YES** | Documented as low-sensitivity hardware metadata (avoiding destructive PnP registry corruption) | Reported as `Info` notice in `HonestLimitations` |
| 13 | **System-Wide `ProgramData`, `Users\Public`, Secondary Drives & Stray Dotfiles** | `C:\ProgramData\Windhawk\Engine\ModsWritable\*`, `HKLM\SOFTWARE\Windhawk\Engine\Mods\*`, `C:\Users\Public\*`, `C:\Temp`, secondary drives (`D:\`), stray `.gemini`, `.ssh`, `.gnupg`, `.env`, `.aws`, `.kube`, `.npmrc`, `.pypirc`, `.docker\config.json` | Hardcoded seller paths, custom scripts, API tokens, forgotten backups/repos | **YES** | Stop `Windhawk` -> scrub personal paths in `HKLM\SOFTWARE\Windhawk` & `C:\ProgramData\Windhawk` -> restart; purge `C:\Windows\Temp` & configured forbidden paths | Recursively scans `C:\Users\`, `C:\ProgramData\Windhawk`, `C:\Users\Public`, and custom paths for seller PII, dotfiles, and secret token regexes |
| 14 | **Application-Specific Leftovers** | Antigravity (`.gemini/`, `mcp_oauth_tokens.json`, `mcp_config.json` `"env"`, `oauth_creds.json`); Brave/Chrome/Edge `User Data`; Discord (`Local State` + `leveldb`); Steam (`local.vdf`, `loginusers.vdf`, `userdata`, `ssfn*`); Epic (`GameUserSettings.ini` `[RememberMe]`, `webcache*`, `ProgramData\Epic`); SignalRGB (`SignalRgb.Service` + hidden Appx `*SignalRgb*`); **PhoneBox `config.json` AND `config.json.bak`** + `wifi-adb-phones.json`; Windows OpenSSH `HKCU\Software\OpenSSH\Agent\Keys`; PowerShell `PSReadLine\ConsoleHost_history.txt`; Git `.gitconfig`/`.git-credentials` | Saved accounts, JWTs, OAuth tokens, Slack/RTSP/API keys, chat caches, shell history | **YES** (for `Program Files`/`ProgramData`/services/hidden Appx) | Declarative manifest `sanitizeRules`: stop processes/services, remove hidden Appx (`*SignalRgb*`), wipe `%APPDATA%\PhoneBox` completely (incl. `.bak`), `KeepClean` resets app profiles, `UninstallCompletely` purges binaries + leftovers | Explicitly verifies absence of every manifest `verifyAbsentOnAudit` / `forbiddenPaths` / `forbiddenRegistryKeys` target |
| 15 | **Local Volume Shadow Copies (VSS) on `C:`** | `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy*` | **CRITICAL**: Pre-Resale shadow copies on `C:` contain intact snapshots of deleted `NTUSER.DAT`, `SAM`, `.gemini`, `.ssh`, and user documents | **YES** | Detect shadow copy count on `C:`, emit prominent warning, and offer explicit opt-in `vssadmin delete shadows /for=C: /all /quiet` **only after** external backup verification | Queries `CountLocalShadowCopiesAsync("C:")`; emits `LocalVssShadowWarning` (`High`/`Warning`) if local shadows remain on `C:` |
| 16 | **Cloud Accounts, Wireless Keys & BitLocker Recovery Keys** | `OneDrive.exe` + `HKCU\Software\Microsoft\OneDrive\Accounts\*`, MSA/Entra ID (`dsregcmd`), CredMan & Web Vault, Wi-Fi PSKs, Bluetooth `BTHPORT\Parameters\{Devices,Keys}`, BitLocker `Win32_EncryptableVolume` | Cloud sync deletion footgun, saved WPA2/3 PSKs, paired peripherals, **BitLocker recovery key linked to seller's MSA** | **YES** (Wi-Fi, Bluetooth `HKLM`, BitLocker) | **Kill `OneDrive.exe` & unlink accounts FIRST before deleting local files**; purge CredMan/Vault, Wi-Fi (`netsh wlan delete profile name=*`), Bluetooth (`BluetoothRemoveDevice` + `BTHPORT`); detect BitLocker MSA protector and warn seller to decrypt/suspend or rotate recovery key | Verifies zero Wi-Fi profiles, zero Bluetooth pairings, zero CredMan entries, and checks BitLocker status |
| 17 | **Windows Event Logs, Scheduled Tasks & Startup Remnants** | `wevtutil` channels, `%SystemRoot%\System32\Tasks\*` (`<Author>`/`<UserId>`), `HKLM\...\Run` & Startup folders | Historical logon usernames/SIDs, process launch logs, stale paths to `C:\Users\<seller>` | **YES** | Clear Event Logs via `wevtutil cl` (gracefully logging protected ETW channels without aborting; Event 1102 expected on Security log); prune user-owned tasks & `HKLM\...\Run` personal paths | Audits remaining non-Microsoft tasks, startup entries, and `EventLogs` |

---

## 4. Preventative Safety Controls & Operational Footguns

1. **Non-Bypassable Hard Safety Gate**: `apply-resale` refuses execution (CLI exit code `3`) unless a verified external (non-`C:`) bundle attests **both** `revertSnapshot: true` AND `personalClone: true` with matching live recomputed `SHA-256` checksums.
2. **Dry-Run Confirmation Token & Explicit Risk Acknowledgements**:
   - Every Resale plan binds all parameters (including 3-state app policies, `NewAdminUsername`, `EnableSsdTrim`, `EnableFreeSpaceWipeCipherW`, `PurgeLocalVssShadows`) into a SHA-256 confirmation token; mismatch returns exit code `4` with zero mutations.
   - Selecting `KeepIntact` for an app not explicitly whitelisted with `allowKeepIntactWithoutWarning: true` requires explicit confirmation (`ConfirmedNoPersonalData = true`), preventing accidental retention of personal apps.
3. **OneDrive Cloud-Deletion Footgun Prevention**: Deleting `C:\Users\<seller>\OneDrive` while `OneDrive.exe` is running causes OneDrive to synchronize deletions to the cloud and wipe the seller's personal cloud storage. WinShift **strictly terminates `OneDrive.exe` and removes `HKCU\Software\Microsoft\OneDrive\Accounts\*` BEFORE** deleting local files or scheduling profile removal.
4. **`Default\NTUSER.DAT` Path-Hygiene & Unload Discipline**: Never writes any `REG_SZ` or `REG_EXPAND_SZ` containing `C:\Users\<seller>` into `Default\NTUSER.DAT`. Always disposes all child registry handles, invokes `GC.Collect(); GC.WaitForPendingFinalizers();`, and retries `RegUnLoadKeyW` inside a `finally` block so `Default\NTUSER.DAT` is never left mounted.
5. **Localized Windows Admin Group Safety**: Always resolves Administrators via well-known SID `S-1-5-32-544` (`LookupAccountSidW`) rather than hardcoding English `"Administrators"` (preventing `NERR_GroupNotFound` on Italian `"Amministratori"`, German `"Administratoren"`, etc.).
6. **Zero Dependency on Removed `wmic.exe`**: Uses native CIM/WMI `Win32_UserProfile.Delete()` and Win32 `DeleteProfileW`, remaining compatible with Windows 11 24H2+.

---

## 5. Post-Sanitize Privacy Auditor Coverage & Redaction Rules

After Phase 2 completes (or anytime standalone via `winshift audit`), `IPrivacyAuditor` scans the sanitized system across all 17 categories and outputs both `audit-report.json` and `audit-report.html` with a SHA-256 report digest.

### 5.1 Non-Backtracking Secret Token & PII Suite (`RegexOptions.NonBacktracking`)
Every pattern executes in guaranteed linear time (zero ReDoS risk on large files):

1. **GitHub Tokens**: Classic (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` + 36 alnum) and Fine-Grained PAT (`github_pat_` + 22 + `_` + 59 alnum).
2. **OpenAI API Keys**: Legacy `sk-...T3BlbkFJ...` and modern project keys `sk-proj-...`.
3. **Anthropic API Keys**: `sk-ant-(api|admin)\d{2}-...`.
4. **Google / Gemini / GCP API Keys**: `AIza[0-9A-Za-z_-]{35}`.
5. **AWS Access Key IDs**: `(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}`.
6. **Slack Tokens (including PhoneBox)**: `xox[baprs]-[0-9A-Za-z-]{10,}`.
7. **Discord Tokens**: Plaintext JWT-like tokens AND DPAPI marker `dQw4w9WgXcQ:[A-Za-z0-9+/=]{20,}`.
8. **SSH / PEM / PGP Private Key Headers**: `-----BEGIN (OPENSSH|RSA|EC|DSA|PGP|ENCRYPTED) PRIVATE KEY-----`.
9. **Bearer / Session JWTs**: `eyJ...\.eyJ...\....`.
10. **Embedded URL Credentials (RTSP/HTTP/FTP, e.g., PhoneBox cameras)**: `(rtsp|https?|ftp)://user:pass@host`.
11. **Seller PII Identifiers**: Case-insensitive matches for seller username, seller SID, supplied seller emails, and optional custom markers.

### 5.2 Strict Redaction & Fail-Closed Verdict Semantics
- **Zero Plaintext Leakage**: Raw matched tokens or sensitive snippets are **NEVER** written to stdout, logs, `audit-report.json`, or `audit-report.html`. Evidence is redacted via `ILogRedactor.RedactTokenMatch` to prefix + `****` + last 4 chars (or full mask for short values) plus an optional truncated SHA-256 fingerprint (`EvidenceSha256Prefix`).
- **No Silent Passes on Locked Files**: Unreadable or kernel-locked system artifacts (e.g., `Amcache.hve`, protected ETW logs) are recorded explicitly as `Warning` (`LockedSystemArtifactInconclusive`) — never silently counted as `Pass`.
- **Verdict & Exit Code**: Any `High` or `Critical` finding sets `AuditVerdict.Fail` and returns CLI exit code **`7`** (`WinShiftExitCode.AuditFailed`).

---

## 6. Honest Residual Risk & Hardware Storage Reality

WinShift explicitly refuses to make false "100% military-grade wipe" claims on modern flash storage or live Windows kernels:

| Risk Class | Disposition | Technical Reality & Guidance |
|---|---|---|
| **User Profiles, Credentials, Antigravity, Browsers, Chat/Gaming Apps, Search Index, Prefetch, WER, Event Logs, Windhawk Paths** | **Eliminated (Tiers A & B)** | Destroyed by 2-Phase Clean-Profile Inheritance + Privacy Auditor verification. |
| **Local VSS Shadow Copies on `C:`** | **Mitigated with Explicit Opt-In Trade-Off** | Warned automatically; seller can opt into `vssadmin delete shadows /for=C: /all /quiet` once external Tier 1 + Tier 2 backup is verified (purging local shadows removes local System Restore points). |
| **Free Space on NVMe / SATA SSD** | **Mitigated via TRIM (Default); `cipher /w` Strictly Opt-In** | Default `Optimize-Volume -DriveLetter C -ReTrim` issues ATA TRIM / NVMe Deallocate quickly with negligible wear. `cipher /w:C:\` writes 3 full passes (`0x00`, `0xFF`, random), incurring **3x free-space TBW NAND wear** and still **cannot reach over-provisioned or wear-leveled flash blocks** — therefore `cipher /w` is disabled by default and gated behind an explicit SSD wear acknowledgement (`exit 4` if unacknowledged). |
| **Kernel-Locked `Amcache.hve` & `AppCompatCache`, `USBSTOR`, Over-Provisioned SSD NAND, Unrotated BitLocker MSA Key** | **Honest Residual Risk (Tier C)** | On a live OS preserving Windows without reinstalling, `Amcache.hve` is kernel-locked and SSD wear-leveling preserves hidden flash pages outside LBA space. If BitLocker is enabled with an MSA-backed recovery protector, the seller MUST decrypt/suspend or rotate the protector before handover. |

> **Recommendation for Tier C Adversaries**: If you are selling a machine to an adversary capable of offline raw-NAND forensics or kernel hive carving, do **not** rely on in-place Resale Mode — perform an **NVMe Sanitize / ATA Secure Erase** (or BitLocker cryptographic key destruction) followed by a clean Windows installation.
