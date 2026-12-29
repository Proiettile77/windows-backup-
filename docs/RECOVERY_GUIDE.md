# WinShift Recovery & Two-Tier Rollback Guide

WinShift implements a **two-tier rollback strategy** so you can revert selectively in minutes when an optimization or app change misbehaves, **and** restore your entire Windows 10/11 OS bare-metal if a resale falls through or a system failure occurs.

---

## 1. Two-Tier Rollback Strategy Overview

| Capability | Tier 1 — WinShift Versioned Encrypted Snapshot (`winshift revert`) | Tier 2 — OS & Bare-Metal Recovery (VSS Restore Point / `wbadmin` / `DISM` `.wim`) |
|---|---|---|
| **Storage Format** | Encrypted `.wshift` archive + `bundle-meta.json` + `SHA256SUMS.txt` on external/NAS volume | Tier 2A: Local VSS System Restore Point (`C:`)<br>Tier 2B: External NTFS `wbadmin` `.vhdx` System Image<br>Tier 2C: External `DISM` differential `.wim` |
| **Speed & Granularity** | Fast; supports **selective** component restore (Windhawk, Antigravity, registry, services, power plans, apps) or **bulk** restore | Whole-OS / whole-volume rollback |
| **Runs Inside Live Windows?** | Yes (elevated `winshift revert --apply`) | Tier 2A: Live (`rstrui.exe`) or WinRE<br>Tier 2B & 2C: **Windows Recovery Environment (WinRE)** |
| **Recovers Deleted User Profiles / SIDs / DPAPI Master Keys?** | **NO** — cannot recreate a deleted Windows SID or repair an unbootable kernel | **YES** (Tier 2B `wbadmin` & Tier 2C `DISM` `.wim` restore full disk state, `SAM`/`SECURITY` hives, profiles, and DPAPI keys) |
| **Survives Resale Phase 2 Local VSS Purge?** | **YES** (stored on external drive / NAS) | Tier 2A: **NO** (local `C:` shadows warned/purged before buyer handover)<br>Tier 2B & 2C: **YES** (stored on external drive) |

---

## 2. Pre-Flight Safety Checklist (Before Resale or Major System Changes)

Execute every check below **before** running `winshift apply-resale`:

1. **External Non-`C:` NTFS Storage**: Connect an external USB/NVMe drive (e.g., `E:\`, formatted **NTFS** if using `wbadmin` or `DISM`) or mounted NAS (`\\NAS\backup`). Confirm sufficient free space.
2. **Verify WinShift Bundle Cryptographically**:
   ```powershell
   winshift verify E:\WinShift\pre-resale-2026 --deep --passphrase-env WINSHIFT_PASS
   ```
   Confirm `ChecksumsValid: true`, `HeaderValid: true`, `DeepDecryptValid: true`, and `ResaleGateStatus.Passed: true`.
3. **Independent External Checksum Verification**:
   ```powershell
   Get-FileHash E:\WinShift\pre-resale-2026\bundle.wshift -Algorithm SHA256
   Get-Content E:\WinShift\pre-resale-2026\SHA256SUMS.txt
   ```
   *(Alternatively: `certutil -hashfile E:\WinShift\pre-resale-2026\bundle.wshift SHA256`.)*
4. **Confirm Windows Recovery Environment (WinRE) Health**:
   ```powershell
   reagentc /info
   ```
   Verify `Windows RE status: Enabled`. If disabled, run `reagentc /enable` or create a bootable Windows 10/11 Recovery USB drive (`RecoveryDrive.exe` or official Media Creation Tool).
5. **Verify BitLocker Recovery Key** (if `C:` is BitLocker-encrypted):
   ```powershell
   manage-bde -status C:
   ```
   Ensure you have a verified offline copy of your 48-digit recovery key (and remember to suspend/decrypt or rotate any Microsoft-Account-linked recovery protector before handing the PC to a buyer).

---

## 3. Tier 1 — Selective & Bulk Rollback (`winshift revert`)

Tier 1 rollback restores registry subtrees (`RegSaveKeyExW` `REG_LATEST_FORMAT` / `RegRestoreKeyW` `REG_FORCE_RESTORE`), service startup types (never modifying protected OS services like `WinDefend`, `RpcSs`, `SamSs`, `BFE`, `VSS`, `CryptSvc`), `.pow` power plans (`powercfg /import` + `/setactive`), Scheduled Task XMLs, `DISM` default associations, Windhawk (with automatic service stop/restore/start), Antigravity (`%USERPROFILE%\.gemini\`), and `winget` app inventory.

### Step 1: Preview Dry-Run Diff (Default — Zero Mutations)
```powershell
# Bulk revert preview:
winshift revert --from E:\WinShift\pre-resale-2026 --passphrase-env WINSHIFT_PASS

# Selective revert preview (e.g., Windhawk + Antigravity only):
winshift revert --from E:\WinShift\pre-resale-2026 --components windhawk,antigravity --passphrase-env WINSHIFT_PASS
```
Inspect the planned operations, warnings, and deterministic `--confirm-token <TOKEN>`.

### Step 2: Apply Confirmed Rollback (Elevated Administrator Shell)
```powershell
winshift revert --from E:\WinShift\pre-resale-2026 --apply --confirm-token <TOKEN> --passphrase-env WINSHIFT_PASS
```

> **Critical Limitation**: Tier 1 `winshift revert` runs inside an active Windows session and **cannot recreate a deleted Windows user account SID** or boot an unbootable OS. If you already executed **Resale Phase 2** (which deleted the seller profile) and the buyer cancels the sale, use **Tier 2B (`wbadmin`)** or **Tier 2C (`DISM` `.wim`)** via WinRE below.

---

## 4. Tier 2A — Windows System Restore Point (VSS)

Useful for quick pre-tweak rollback of drivers, system files, and `HKLM` registry inside Windows.

### Prerequisites & Bypassing the 24-Hour Throttle
1. Enable System Protection on `C:` if disabled (common default on Win10/11):
   ```powershell
   Enable-ComputerRestore -Drive "C:\"
   vssadmin list shadowstorage /for=C:
   ```
2. **24-Hour Throttle Fix**: Windows' `SRSetRestorePointW` / `Checkpoint-Computer` silently skips creating a second restore point within 24 hours (`1440` minutes) unless the frequency DWORD is set to `0`:
   ```powershell
   reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore" /v SystemRestorePointCreationFrequency /t REG_DWORD /d 0 /f
   ```
   WinShift sets this automatically before calling `SRSetRestorePointW` when `--create-restore-point` is enabled (and restores the prior value afterward).

### Restoring a Tier 2A Restore Point
- **Live Windows**: Run `rstrui.exe` -> select the WinShift timestamped restore point -> confirm and reboot.
- **WinRE**: Hold `Shift` while clicking **Restart** -> **Troubleshoot > Advanced options > System Restore**.

> **Resale Caveat**: Windows System Restore does **NOT** restore deleted `C:\Users\*` profiles, AND local VSS shadows on `C:` are warned/optionally purged before handing the PC to a buyer (so the buyer cannot mount old shadows). Always rely on an external **Tier 2B** or **Tier 2C** image for full post-Resale rollback.

---

## 5. Tier 2B — Bare-Metal System Image via `wbadmin`

Creates a full bare-metal image (`WindowsImageBackup\<ComputerName>\*.vhdx`) on an external **NTFS** drive.

### Prerequisites
- Elevated Administrator shell; `VSS` and `wbengine` services available.
- External target volume (`E:`) formatted **NTFS** (FAT32 and exFAT are unsupported; `C:` cannot target itself).
- Free space >= used space of `C:` plus EFI System & Recovery partitions.

### Capture Command (Automated via WinShift Tier 2 Hook or Manual)
```cmd
wbadmin start backup -backupTarget:E: -include:C: -allCritical -quiet
```

### Full WinRE Restore Runbook
- **Option A — WinRE Graphical Wizard**:
  1. Connect the external NTFS backup drive (`E:`).
  2. Boot into WinRE (**Settings > Recovery > Advanced startup**, `Shift + Restart`, or Windows Recovery USB).
  3. Navigate to **Troubleshoot > Advanced options > See more recovery options > System Image Recovery**.
  4. Select the external backup image, confirm target disk layout, and start restoration.
- **Option B — WinRE Command Prompt**:
  ```cmd
  wbadmin get versions -backupTarget:E:
  wbadmin start sysrecovery -version:<MM/DD/YYYY-HH:MM> -backupTarget:E: -machine:<ComputerName>
  ```
  Reboot after completion; your original seller account, SID, DPAPI Master Keys, Windhawk, and Antigravity return 100% intact.

---

## 6. Tier 2C — `DISM` Differential `.wim` Image Hook

`DISM` single-instanced `.wim` archives compress aggressively and support appending differential snapshots into a single file.

> **Critical Live-OS Caveat**: Running `DISM /Capture-Image` directly against live `C:\` fails or skips kernel-locked files (`NTUSER.DAT`, `SAM`, `SYSTEM`, `pagefile.sys`). Always capture from either a **mounted VSS shadow copy symlink** (`IVssBackupComponents` / `mklink /d C:\WinShiftVssMount \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy<N>\`) or **offline `C:\` from WinRE/WinPE**.

### Capture Initial Base Image & Differential Append
```cmd
REM Initial base capture (from VSS mount or offline WinRE C:\):
DISM /Capture-Image /ImageFile:E:\WinShift\pre-resale.wim /CaptureDir:C:\WinShiftVssMount /Name:"Pre-Resale-Base" /Compress:fast

REM Subsequent single-instanced differential append into the same .wim:
DISM /Append-Image /ImageFile:E:\WinShift\pre-resale.wim /CaptureDir:C:\WinShiftVssMount /Name:"Pre-Resale-Delta"
```

### Full WinRE Apply & UEFI Boot Repair Runbook
1. Boot into WinRE/WinPE -> **Troubleshoot > Advanced options > Command Prompt**.
2. Verify drive letters with `diskpart` (`list volume`) because WinRE drive letters may shift (confirm which letter is your OS partition and which is your external backup drive).
3. List indexes inside the `.wim`:
   ```cmd
   DISM /Get-WimInfo /WimFile:E:\WinShift\pre-resale.wim
   ```
4. Format the OS target volume (only after verifying the correct letter!) and apply the chosen index:
   ```cmd
   format C: /fs:NTFS /q /y
   DISM /Apply-Image /ImageFile:E:\WinShift\pre-resale.wim /Index:1 /ApplyDir:C:\
   ```
5. Rebuild UEFI boot files if needed (assign letter `S:` to the EFI System Partition in `diskpart` first):
   ```cmd
   bcdboot C:\Windows /s S: /f UEFI
   ```
6. Reboot into Windows.

---

## 7. Emergency Troubleshooting Playbook

### Scenario A — Buyer Cancels After Resale Phase 2 Completed
- Do **not** attempt Tier 1 `winshift revert` (your original Windows SID and profile were already destroyed).
- Boot into WinRE with your external backup drive attached and restore your **Tier 2B (`wbadmin`)** or **Tier 2C (`DISM` `.wim`)** image per Sections 5–6.

### Scenario B — Power Loss Left `C:\Users\Default\NTUSER.DAT` Mounted
If power failed mid-injection before `RegUnLoadKeyW` completed, Windows cannot create new user profiles until the hive is detached:
```cmd
REM 1. Inspect mounted temporary WinShift hives under HKU or HKLM:
reg query HKU
reg query HKLM

REM 2. Unload any lingering WinShift mount key:
reg unload HKU\WinShift_DefaultHive_<id>

REM 3. If C:\Users\Default\NTUSER.DAT was partially modified, restore WinShift's pre-mount backup copy:
copy /y C:\Users\Default\NTUSER.DAT.winshift.bak C:\Users\Default\NTUSER.DAT
```

### Scenario C — Partial Resale Phase 1 Abort Before Phase 2
Because Phase 2 has not yet deleted your seller profile:
1. Run elevated `winshift revert --from E:\WinShift\<backup> --apply --confirm-token <TOKEN>` to restore registry tweaks, Windhawk, and app configurations.
2. Delete the newly created `Owner` buyer account if not needed (`net user Owner /delete`) and remove any staged Phase 2 scheduled task (`schtasks /delete /tn "\WinShift\Phase2Handover" /f`).
3. Re-sign into OneDrive and verify your cloud sync path.

### Scenario D — External Media Corruption or SHA-256 Mismatch
1. Run `winshift verify <dir> --deep` to pinpoint whether `bundle.wshift` or `bundle-meta.json` failed integrity.
2. Never attempt to force-decrypt or ignore an AEAD tag failure (`exit 5`); switch to your secondary NAS/external copy and verify its `SHA256SUMS.txt` before restoring.
