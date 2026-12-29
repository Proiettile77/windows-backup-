# Windows DPAPI, App-Bound Encryption & Honest Cross-PC Migration Guide

One of the most common failure modes in Windows migration scripts is blindly copying browser folders, Credential Manager files, or Electron app directories onto a new PC — causing silent decryption failures, corrupted profiles, or broken logins. WinShift eliminates this dishonesty through an explicit **3-way classification taxonomy** enforced at both JSON Schema and Core Engine levels.

---

## 1. Why Raw-Copying Windows Secrets Across PCs Fails

### 1.1 Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`)
- **User Scope (`dwFlags = 0`, default)**: Protects secrets using a 64-byte per-user **DPAPI Master Key** stored in `%APPDATA%\Microsoft\Protect\<User-SID>\<GUID>`. The Master Key is encrypted using a key derived from the user's Windows logon credential (NTLM hash / Windows Hello / MSA) and cryptographically bound to the user's **SID** and machine/domain backup key.
- **Machine Scope (`CRYPTPROTECT_LOCAL_MACHINE = 0x4`)**: Uses the Machine DPAPI Master Key (`C:\Windows\System32\Microsoft\Protect\S-1-5-18\User\`), protected by the `DPAPI_SYSTEM` LSA secret stored in the machine's `SECURITY` registry hive.
- **Consequence**: Moving raw DPAPI blobs to another Windows installation or user profile fails decryption because the target PC has a different `DPAPI_SYSTEM` LSA secret, a different User SID, and different Master Key GUIDs.

### 1.2 Chromium Legacy `v10` vs App-Bound Encryption `v20` (`IElevator`)
- **Legacy `v10` / `v11`**: Chromium stores `os_crypt.encrypted_key` inside `Local State` (`Base64("DPAPI" || CryptProtectData(32-byte AES key))`). SQLite fields in `Login Data`, `Network\Cookies`, and `Web Data` are encrypted with AES-256-GCM and tagged `v10`.
- **Modern `v20` App-Bound Encryption (ABE — Chrome 127+, Edge, Brave)**:
  - `Local State` stores `os_crypt.app_bound_encrypted_key` prefixed with `"APPB"`.
  - Encryption/decryption is mediated by the browser's privileged Elevation Service running as `NT AUTHORITY\SYSTEM` via COM `IElevator`:
    1. Records and validates the calling browser executable's normalized path (`PROTECTION_PATH_VALIDATION`).
    2. Wraps the key with an inner **User-context DPAPI** layer (`ScopedClientImpersonation`).
    3. Wraps the result with an outer **SYSTEM-context DPAPI** layer (**double DPAPI**).
    4. Chrome additionally wraps the state key with an elevation-service-internal key (AES-GCM / ChaCha20-Poly1305).
- **WinShift's Non-Bypass Principle**: WinShift **NEVER** injects code into browser processes, impersonates `NT AUTHORITY\SYSTEM`, or attempts to unwrap `IElevator` ABE keys. Doing so mirrors infostealer behavior (triggering EDR/AV detections such as Kestrel `ST-03`/`ST-04`), breaks Windows security boundaries, and is unnecessary when official sync or user-authorized native export exists.

### 1.3 Electron `safeStorage` & Other Machine-Bound Stores
- **Electron `safeStorage`** (Discord, VS Code, Antigravity App/IDE): Uses Chromium's `os_crypt` (`Local State` `os_crypt.encrypted_key` wrapped with User DPAPI, description `"Chromium"`).
- **Windows Credential Manager & Web Vault**: `%LOCALAPPDATA%\Microsoft\Credentials`, `%APPDATA%\Microsoft\Credentials`, and `%LOCALAPPDATA%\Microsoft\Vault` (`Policy.vpol` + vault items) are all User DPAPI-protected.
- **Windows OpenSSH `ssh-agent`**: Unlike Linux/macOS (in-memory only), Windows' `ssh-agent` service persists unlocked private keys **permanently on disk inside Registry** at `HKCU\Software\OpenSSH\Agent\Keys` encrypted with User DPAPI — non-portable across PCs **and** a critical Resale leak if only `%USERPROFILE%\.ssh` is deleted!
- **Steam & Epic Games**: Steam persists DPAPI-encrypted JWT refresh tokens in `%LOCALAPPDATA%\Steam\local.vdf` (`ConnectCache`), and Epic Games Launcher stores DPAPI/machine-bound session tokens in `GameUserSettings.ini` `[RememberMe]`.

---

## 2. The 3-Way Classification Taxonomy

Every manifest path and registry rule belongs to exactly one of three classifications:

| Schema Token (`manifest.schema.json`) | UI & Docs Display Label | Mode 1 — Full Snapshot & Revert (Same PC) | Mode 2 — Exact Personal Clone (New PC) | Mode 3 — Resale / Sanitized Handover |
|---|---|---|---|---|
| `portable` | `portable` | Included in encrypted snapshot | Copied directly and restored (with `%USERPROFILE%` normalization) | Preserved clean/intact if selected, or uninstalled |
| `dpapi` | `machine-bound-dpapi` | Metadata recorded; full same-PC DPAPI recovery uses Tier 2 image | **NEVER raw-copied** (`skipDpapiWithGuidance` or `exclude`) -> emits guided export/re-login steps | **Irreversibly destroyed** |
| `personal` | `personal-sensitive` | Encrypted inside `.wshift` (Argon2id + AES-256-GCM) | Encrypted inside `.wshift` and restored on target PC | **Irreversibly destroyed + Privacy Auditor verified** |

### Schema-Enforced Guardrail
`schemas/manifest.schema.json` (Draft 2020-12) enforces zero-loophole `if`/`then` constraints on **both explicit and inherited** `"dpapi"` rules:
- Setting `migrateAction: "copy"` (or omitting `migrateAction`) on any `dpapi` path or registry rule is a **hard schema validation error** (CLI exit code `2`).
- Every `skipDpapiWithGuidance` rule MUST include actionable `dpapiGuidance` text (`minLength: 10`).
- Any `dpapi` rule declaring `sanitizeAction` MUST set `"delete"`.

---

## 3. Complete Per-Ecosystem Portability vs DPAPI Matrix

| Ecosystem | `portable` (Migrates Automatically) | `machine-bound-dpapi` (Skipped Cross-PC + Guided Action) | `personal-sensitive` (Encrypted Clone YES / Resale DESTROY) | Special Caveats |
|---|---|---|---|---|
| **Windows Tweaks** (`windows-tweaks.yaml`) | `HKLM` policies/multimedia/gaming tweaks, allowlisted `HKCU` Explorer/Taskbar/Theme/UI FX, `.pow` power plans, non-protected service startup states, `DISM` OEM default app associations XML | `UserChoice` / `UserChoiceLatest` (SID+timestamp hash + `UCPD.sys` protected), NIC `<GUID>` TCP params (hardware-bound remap) | User-specific startup paths, Scheduled Tasks referencing seller `<UserId>`/`<Author>` | Win11 Classic Context Menu (`CLSID\{86ca1aa0-...}`) lives in `UsrClass.dat`, applied via `Default\UsrClass.dat` or first-logon `RunOnce` |
| **Windhawk** (`windhawk.yaml`) | `C:\ProgramData\Windhawk\ModsSource\*`, compiled `Engine\Mods\*`, `HKLM\SOFTWARE\Windhawk\{Settings,Engine\Settings,Engine\Mods}` | None | Hardcoded seller paths inside mod settings or `ModsWritable\*` (scrubbed on Resale) | Exclude `Engine\Symbols\*` & `SymbolCache` cross-PC (multi-GB OS-build-specific PDB caches) |
| **Google Antigravity** (`antigravity.yaml`) | `%USERPROFILE%\.gemini\config\{config.json,skills\**,plugins\**,rules\**,hooks.json}`, `GEMINI.md`, `AGENTS.md`, `antigravity-cli\skills\**`, `%APPDATA%\Antigravity*\User\{settings.json,keybindings.json,snippets\}` | `%APPDATA%\Antigravity*\Local State`, `Network\Cookies`, `state.vscdb` (Electron `safeStorage`); `%USERPROFILE%\.gemini\antigravity\mcp_oauth_tokens.json` (re-consent recommended cross-PC) | `%USERPROFILE%\.gemini\antigravity\{brain\**,conversations\**,implicit\**,knowledge\**,annotations\**,browser_recordings\**,code_tracker\**}`, `mcp_config.json` (if `"env"` contains API keys), `oauth_creds.json`, `google_accounts.json` | Global `~/.gemini/config/` performs 1-level scan of `skills/` & `plugins/`; preserve directory layout cleanly |
| **Browsers: Brave, Chrome, Edge** (`browsers.yaml`, `Default` & `Profile *`) | `<Profile>\Bookmarks`, non-auth `Preferences`, installed extension IDs list | `Local State` (`v10` DPAPI + `v20` ABE `APPB`), `<Profile>\Network\Cookies`, `Login Data`, `Login Data For Account`, `Web Data`, `Secure Preferences` (SID HMAC), `Extension Cookies` | `<Profile>\History`, `Visited Links`, `Top Sites`, `Sessions\*`, `Local Storage\leveldb\*`, `IndexedDB\*`, `Local Extension Settings\*` | Exclude `Cache\*`, `Code Cache\*`, `GPUCache\*`, `ShaderCache\*` |
| **Discord** (+ PTB/Canary) (`gaming-comms.yaml`) | `%APPDATA%\discord\settings.json` (after personal-path audit) | `%APPDATA%\discord\Local State`, `Local Storage\leveldb\*` (`dQw4w9WgXcQ:` DPAPI tokens), `Network\Cookies` | `Session Storage\*`, `IndexedDB\*`, `logs\*`, `sentry\*` | Resale `KeepClean` wipes entire `%APPDATA%\discord\` |
| **Steam** (`gaming-comms.yaml`) | `Steam\steamapps\libraryfolders.vdf`, `Steam\skins\*`, controller templates | `%LOCALAPPDATA%\Steam\local.vdf` (`ConnectCache` DPAPI JWT), `Steam\ssfn*` | `Steam\config\{loginusers.vdf,config.vdf}`, `Steam\userdata\<AccountID>\*`, `%LOCALAPPDATA%\Steam\htmlcache\*`, `HKCU\Software\Valve\Steam` | Keep-Clean removes auth/userdata while keeping Steam client |
| **Epic Games Launcher** (`gaming-comms.yaml`) | `Engine.ini` (non-auth tweaks), `LauncherInstalled.dat` | `GameUserSettings.ini` `[RememberMe]` DPAPI/machine session | `Saved\webcache*` (`webcache`, `webcache_4147`, `webcache_4430`), `Saved\Data\*`, `Saved\Logs\*`, `ProgramData\Epic\...\Manifests\*` | Keep-Clean wipes `%LOCALAPPDATA%\EpicGamesLauncher\Saved\*` |
| **SignalRGB, PhoneBox, LibreHardwareMonitor** (`gaming-comms.yaml`) | SignalRGB `Documents\WhirlwindFX\Plugins\*` & sanitized layouts; `LibreHardwareMonitor.config` | SignalRGB Firebase/Electron auth tokens; PhoneBox pairing keys / `.android\adbkey` | **PhoneBox `%APPDATA%\PhoneBox\config.json` AND `config.json.bak`** (retains prior Slack/Gitea/Jellyfin/RTSP secrets!), `wifi-adb-phones.json`; SignalRGB account state | SignalRGB Uninstall MUST remove `SignalRgb.Service` + hidden Appx `*SignalRgb*` |
| **Credential Manager & Web Vault** (`dev-tools.yaml`) | None | `%LOCALAPPDATA%\Microsoft\Credentials\*`, `%APPDATA%\Microsoft\Credentials\*`, `%LOCALAPPDATA%\Microsoft\Vault\*` | Metadata only (targets/usernames) | Never raw-copy; re-authenticate on target PC |
| **OpenSSH (`ssh-agent`)** (`dev-tools.yaml`) | `%USERPROFILE%\.ssh\config` (clone YES, Resale DESTROY) | **`HKCU\Software\OpenSSH\Agent\Keys`** (Windows `ssh-agent` DPAPI-persisted private keys) | `%USERPROFILE%\.ssh\id_*`, `*.pem`, `*.ppk`, `known_hosts` (encrypted inside `.wshift` clone!) | On new PC run `ssh-add ~/.ssh/id_ed25519`; on Resale run `ssh-add -D` + purge registry key + delete `.ssh` |
| **VS Code, Git, GPG, PowerShell, Windows Terminal** (`dev-tools.yaml`) | VS Code `settings.json`, `keybindings.json`, `snippets\*`, `profiles\*`, extension list; PowerShell `*_profile.ps1`; Windows Terminal `settings.json` (Store & Unpackaged) | VS Code `Local State` & `state.vscdb` (`secret://` tokens); Git Credential Manager (CredMan); PowerShell `Export-Clixml` PSCredentials | `.gitconfig`, `.git-credentials`, `_netrc`; GPG `private-keys-v1.d\*`; **`PSReadLine\ConsoleHost_history.txt`**; VS Code `History\*`, `workspaceStorage\*`, `Backups\*` | Exclude Windows Terminal `state.json` (runtime session state) |

---

## 4. Guided Export & Clean Re-Login Checklist (Mode 2 Target PC Playbook)

When `winshift plan-migrate` or `winshift apply-migrate` runs on your new PC, WinShift automatically generates a tailored checklist covering every detected `machine-bound-dpapi` item:

1. **Browsers (Brave, Chrome, Edge)**:
   - *Option A (Recommended)*: Enable official Browser Sync (Brave Sync Chain, Google Sync, Microsoft Edge Sync) on the source PC before retiring it, then sign into Sync on the new PC.
   - *Option B (Offline)*: Use the browser's built-in **Export Passwords (CSV)**, import on the target PC, and **immediately securely delete** the temporary plaintext CSV.
   - Re-sign into active websites (cookies are protected by ABE `v20` and intentionally start fresh).
2. **Password Managers, Windows Credential Manager & Git Credential Manager**:
   - Sign into your dedicated password manager (Bitwarden, 1Password, KeePassXC vault inside encrypted clone).
   - First `git fetch` / `git push` on the new PC will invoke Git Credential Manager to mint fresh OAuth tokens inside the new machine's CredMan.
3. **Google Antigravity**:
   - Launch Antigravity on the new PC (your skills, rules, plugins, hooks, and encrypted `brain/` conversations are already restored).
   - Sign in with your Google Account and re-consent any remote MCP server OAuth integrations (`mcp_oauth_tokens.json`).
4. **VS Code**:
   - Extensions, `settings.json`, `keybindings.json`, and snippets are restored automatically.
   - Click the Accounts icon to sign into GitHub / Settings Sync / Copilot to repopulate `state.vscdb` `secret://` entries cleanly.
5. **Discord, Steam & Epic Games**:
   - Sign into Discord (QR/MFA), Steam (Steam Guard), and Epic Games Launcher cleanly to mint fresh machine-bound tokens.
6. **OpenSSH Keys**:
   - Your `%USERPROFILE%\.ssh\id_*` files are restored inside the encrypted `.wshift` clone with private NTFS ACLs.
   - Re-register keys with the new PC's `ssh-agent` service: `ssh-add "$env:USERPROFILE\.ssh\id_ed25519"`.

---

## 5. Same-PC Revert vs Cross-PC Clone Clarification

- **Mode 2 (Cross-PC Exact Personal Clone)**: Targets a **different Windows installation / SID / LSA secret**. Raw DPAPI blobs are deliberately excluded (`skipDpapiWithGuidance`) so apps never encounter unreadable ciphertext or corrupt their SQLite databases.
- **Mode 1 / Tier 2 (Same-PC Bare-Metal Recovery)**: Restoring a full-volume Tier 2 image (`wbadmin` / `DISM` `.wim` via WinRE) on the **same PC** restores the original `SECURITY` hive (`DPAPI_SYSTEM`), user SID, and `%APPDATA%\Microsoft\Protect\<SID>` Master Keys intact — preserving all DPAPI stores seamlessly.
