# ADR-0001: Technology Stack, Desktop UI, Crypto & Testing Architecture

- **Status**: Accepted
- **Date**: 2026-12-23
- **Deciders**: WinShift Architecture Team
- **Project Identity**: **WinShift** (`Proiettile77/windows-backup-`) — selected over `DeckClone` (confusable with Steam Deck cloning tools) and `RigShift` as a clear, memorable Windows lifecycle identity.

---

## 1. Context & Architectural Drivers

WinShift targets Windows 10/11 power users managing full system snapshots/revert, cross-machine encrypted environment cloning, and sanitized resale handover. The technology stack must satisfy six hard constraints:

1. **First-Class Windows 10/11 Native Interop**: Clean, safe access to Win32 Registry hive APIs (`RegLoadKeyW`, `RegUnLoadKeyW`, `RegSaveKeyExW`, `RegRestoreKeyW`), process token privilege APIs (`OpenProcessToken`, `LookupPrivilegeValueW`, `AdjustTokenPrivileges` with `SeBackupPrivilege`/`SeRestorePrivilege`), WMI/CIM (`Win32_UserProfile`, replacing `wmic.exe` removed in Win11 24H2+), User/Group APIs (`NetUserAdd`, `LookupAccountSidW` on SID `S-1-5-32-544`), `ServiceController`, Credential Manager (`CredEnumerateW`/`CredDeleteW`), Windows VSS / System Restore (`SRSetRestorePointW`), `DISM`, and NTFS ACLs.
2. **Engine-First, Zero-Bloat Footprint**: Thin scriptable CLI + modern dark desktop GUI with **zero business logic** inside the UI layer, distributing as compressed self-contained `win-x64` single-file executables (`winshift.exe`, `WinShift.Gui.exe`) with embedded `asInvoker` UAC manifests.
3. **Cross-Platform CI & Headless Testing Parity**: Must build, lint, validate Draft 2020-12 manifests, execute the Core + CLI + Headless GUI test suites, and enforce **>= 80% line coverage** on `[WinShift.Core]*` on both `ubuntu-latest` and `windows-latest` without ever touching or mutating the host OS.
4. **Modern Authenticated Cryptography**: RFC 9106 Argon2id (`m=64 MiB, t=3, p=4`, DoS bounds) + NIST SP 800-38D streaming chunked AES-256-GCM + HKDF-SHA256 + deterministic memory zeroing (`CryptographicOperations.ZeroMemory`).
5. **Strict Permissive Open-Source Licensing**: 100% MIT / Apache-2.0 dependency tree compatible with GitHub MIT release (zero GPL/AGPL or proprietary source-available EULA packages).
6. **Long-Term Maintainability**: Single language across Core Engine, CLI, GUI, and test suites for lower contributor friction.

---

## 2. Decision

We adopt:

- **Core Engine & Language**: **C# 12 / .NET 8 LTS (`net8.0`)**, pinned via `global.json` (`"version": "8.0.100"`, `"rollForward": "latestFeature"`, resolving `8.0.134` locally and `8.0.x` in CI), with `<Nullable>enable</Nullable>`, `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`, `<AnalysisLevel>latest</AnalysisLevel>`, and Central Package Management (`Directory.Packages.props`).
- **CLI Frontend**: **`Spectre.Console.Cli 0.57.2`** + **`Spectre.Console 0.57.2`** (MIT) as a thin command dispatcher over `WinShift.Core` supporting `--json`, `--sandbox-root`, and deterministic exit codes `0..7`.
- **Desktop GUI**: **`Avalonia 11.3.24`** (`Avalonia.Desktop`, `Avalonia.Themes.Fluent` dark theme default, `Avalonia.Fonts.Inter`) + **`CommunityToolkit.Mvvm 8.4.2`**, headlessly tested on Linux and Windows via **`Avalonia.Headless.XUnit 11.3.24`**.
- **Cryptography**: .NET 8 BCL (`AesGcm`, `HKDF`, `SHA256`, `RandomNumberGenerator`, `CryptographicOperations.ZeroMemory`) combined with **`BouncyCastle.Cryptography 2.7.0`** (MIT) for RFC 9106 `Argon2BytesGenerator`.
- **Manifest Engine**: **`YamlDotNet 18.1.2`** (MIT) + **`JsonSchema.Net 8.0.5`** (strictly pinned `< 9.0.0`, MIT) for Draft 2020-12 schema validation.
- **Platform Abstraction & Testing**: Custom Windows-path-normalizing PAL (`IFileSystem` + 11 companion PAL interfaces) with `InMemoryPlatform` and disk-persisted `FileBackedSandboxPlatform` (`--sandbox-root`), tested with **`xUnit 2.9.3`** and **`coverlet.collector 6.0.4`**.

---

## 3. Options Considered & Empirical Comparison Matrix

| Evaluation Criterion | C# (.NET 8) + Avalonia 11.3.24 *(Chosen)* | C# (.NET 8) + WPF | Rust (1.100) + Tauri v2 | Rust (1.100) + egui / iced |
|---|---|---|---|---|
| **Win32 / WMI / VSS / ACL Ergonomics & Linux Static Checks** | Source-generated `[LibraryImport]` + `System.Management` + `ServiceController` + `CA1416` compiler enforcement even when compiling on Linux | Same Core ergonomics, but GUI project (`net8.0-windows`) cannot compile cleanly on Linux without `EnableWindowsTargeting` workarounds | Strong `windows` crate FFI, but `#[cfg(windows)]` blocks are opaque on Linux without cross-target checks; WMI/COM verbose | Same Rust Win32 ergonomics; all Windows interop compiled out on Linux checks |
| **Cross-Platform Build & Headless GUI CI** | Builds & executes real headless UI tests (`Avalonia.Headless.XUnit`) on both `ubuntu-latest` and `windows-latest` | **Windows-only GUI**; cannot execute GUI tests on `ubuntu-latest` | Requires WebKitGTK/GTK3 on Linux and WebView2 on Windows; brittle headless CI | Compiles on Linux/Windows, but lacks mature declarative MVVM/headless XAML-style test harness |
| **Core Coverage Gate (>= 80%)** | Native `coverlet.collector 6.0.4` Cobertura XML filtered cleanly to `[WinShift.Core]*` out of the box | Same Core coverage, excluding GUI on Linux | Requires `cargo-llvm-cov` toolchain setup across workspaces | Same `cargo-llvm-cov` overhead |
| **YAML, Draft 2020-12 Schema & Crypto Ecosystem** | Active MIT libraries: `YamlDotNet 18.1.2`, `JsonSchema.Net 8.0.5` (pinned MIT), .NET 8 `AesGcm`/`HKDF` + `BouncyCastle 2.7.0` | Same as Avalonia option | Strong crypto (`argon2`, `aes-gcm`), but `serde_yaml 0.9.34+deprecated` is archived/fragmented across forks | Same Rust YAML ecosystem fragmentation |
| **Single-File `win-x64` Release from Linux CI** | Empirically verified cross-publish produces compressed PE32+ `winshift.exe` (~38 MB) & `WinShift.Gui.exe` (~47 MB) with embedded `asInvoker` manifest | Requires Windows runner for full WPF packaging | Tauri Windows bundling (NSIS/WiX/WebView2) requires Windows runner | Native static binaries are smaller, but cross-linking Windows manifests/resources is less ergonomic |
| **Contributor Accessibility & Maintenance** | Single language (C# 12) across Core, CLI, GUI, and Tests; zero IPC serialization boilerplate between GUI and Core | Single language, Windows-only contributor workstation requirement | Split Rust backend + TypeScript/HTML/CSS frontend + Tauri IPC command duplication | Single language, steeper immediate-mode / custom widget maintenance for data-dense checklists & diff previews |

---

## 4. Critical Sub-Decisions Grounded in Empirical Probes

1. **Pinning SDK via `global.json` Before Solution Creation**:
   - The host devbox carries both `.NET 8.0.134` and `.NET 10.0.115`. Without `global.json`, `dotnet new sln` defaults to `.NET 10` and emits `.slnx` instead of classic `WinShift.sln`. Creating `global.json` (`8.0.100`, `rollForward: latestFeature`) deterministically locks `dotnet --version` to `8.0.134` locally and `8.0.x` in GitHub Actions.
2. **Strict License Pin: `JsonSchema.Net` at `8.0.5` (`< 9.0.0`)**:
   - Empirical `.nuspec` license verification against `api.nuget.org` confirmed that **`JsonSchema.Net 9.x`** (`9.5.0`–`9.7.3`) switched from MIT to a proprietary source-available license (`OSMFEULA.txt`). **`JsonSchema.Net 8.0.5`** (and its transitive `JsonPointer.Net 6.0.1`) remains **MIT** and provides full JSON Schema Draft 2020-12 support (`MetaSchemas.Draft202012`, `$defs`, `unevaluatedProperties: false`, `dependentRequired`, `if`/`then`). Upgrading `JsonSchema.Net` past `8.0.5` is explicitly prohibited unless licensing returns to MIT/Apache-2.0.
3. **`BouncyCastle.Cryptography 2.7.0` Over `Konscious.Security.Cryptography.Argon2`**:
   - Chosen for active upstream cryptographic maintenance (MIT, RFC 9106 `Argon2BytesGenerator`) compared to the older `Konscious` package (`1.3.1`), accepting a modest ~1.5 MB compressed single-file delta.
4. **Custom Windows-Path-Normalizing `IFileSystem` (Banning `TestableIO.MockFileSystem`)**:
   - Empirical testing of `TestableIO.System.IO.Abstractions.TestingHelpers 23.1.1` on Linux confirmed that `MockFileSystem` uses the host OS separator `/` and stores `C:\ProgramData\Windhawk\engine.ini` literally as `/C:\ProgramData\Windhawk\engine.ini`, breaking `DirectoryExists` and volume classification. WinShift bans `TestableIO.*` (enforced by automated test) and implements `WindowsPathNormalizer` + `SandboxPathGuard` for identical drive/UNC semantics across Linux and Windows.
5. **`<AllowUnsafeBlocks>true</AllowUnsafeBlocks>` Scoped Exclusively to `WinShift.Core.csproj`**:
   - Empirically verified that .NET 8 source-generated `[LibraryImport("advapi32.dll", ...)]` P/Invoke signatures (used in `Platform/Windows/` for `RegLoadKeyW`, `AdjustTokenPrivileges`, `DeleteProfileW`, `LookupAccountSidW`) require `AllowUnsafeBlocks` (`SYSLIB1062` / `CS0227`). Scoping it solely to `WinShift.Core.csproj` keeps `WinShift.Cli` and `WinShift.Gui` 100% safe managed code.
6. **UAC `asInvoker` Manifest + On-Demand Elevation**:
   - Embedding `requireAdministrator` would violate least privilege by forcing UAC prompts for read-only `scan`, `verify`, `plan-*`, and `audit` commands. Embedding `requestedExecutionLevel="asInvoker"` allows non-elevated execution by default while gating system-mutating commands through `IPrivilegeChecker`.

---

## 5. Complete NuGet Dependency & License Audit

All 20 centrally managed packages in `Directory.Packages.props` were verified directly against `api.nuget.org` `.nuspec` metadata:

| Package | Pinned Version | SPDX License | Target Scope |
|---|---|---|---|
| `BouncyCastle.Cryptography` | `2.7.0` | MIT | `WinShift.Core` (RFC 9106 Argon2id) |
| `JsonSchema.Net` | `8.0.5` *(strict `< 9.0.0`)* | MIT | `WinShift.Core`, `Core.Tests`, `Manifest.Tests`, `E2E.Tests` |
| `YamlDotNet` | `18.1.2` | MIT | `WinShift.Core`, `Core.Tests`, `Manifest.Tests`, `E2E.Tests` |
| `Microsoft.Extensions.DependencyInjection` | `8.0.1` | MIT | `WinShift.Cli`, `WinShift.Gui`, `Core.Tests` |
| `Microsoft.Extensions.DependencyInjection.Abstractions` | `8.0.2` | MIT | `WinShift.Core` |
| `System.Management` | `8.0.0` | MIT | `WinShift.Core` (Windows WMI `Win32_UserProfile`) |
| `System.Security.Cryptography.ProtectedData` | `8.0.0` | MIT | `WinShift.Core` (Windows DPAPI interop) |
| `System.ServiceProcess.ServiceController` | `8.0.1` | MIT | `WinShift.Core` (Windows services) |
| `Spectre.Console` | `0.57.2` | MIT | `WinShift.Cli` |
| `Spectre.Console.Cli` | `0.57.2` | MIT | `WinShift.Cli` |
| `Avalonia` | `11.3.24` | MIT | `WinShift.Gui` |
| `Avalonia.Desktop` | `11.3.24` | MIT | `WinShift.Gui` |
| `Avalonia.Fonts.Inter` | `11.3.24` | MIT | `WinShift.Gui` |
| `Avalonia.Themes.Fluent` | `11.3.24` | MIT | `WinShift.Gui` |
| `Avalonia.Headless.XUnit` | `11.3.24` | MIT | `WinShift.Gui.Tests`, `WinShift.E2E.Tests` |
| `CommunityToolkit.Mvvm` | `8.4.2` | MIT | `WinShift.Gui` |
| `Microsoft.NET.Test.Sdk` | `17.14.1` | MIT | All 5 test projects |
| `xunit` | `2.9.3` | Apache-2.0 | All 5 test projects |
| `xunit.runner.visualstudio` | `3.1.5` | Apache-2.0 | All 5 test projects |
| `coverlet.collector` | `6.0.4` | MIT | All 5 test projects |

---

## 6. Consequences & Risk Mitigations

- **Positive**: 100% of Core business logic, CLI workflows, manifest validation, and Avalonia GUI ViewModels/Views execute and pass CI on both Linux (`ubuntu-latest`) and Windows (`windows-latest`) with zero host OS mutation.
- **Risk & Mitigation**: Native Windows kernel/OS adapters (`RegLoadKeyW`, `Win32_UserProfile`, `SRSetRestorePointW`, `DISM`, `WSearch`, `BTHPORT`) are statically compile-checked and `CA1416`-guarded on Linux, and validated at runtime via isolated mocks, `windows-latest` CI builds, and dedicated Windows 10/11 test VMs (never against a developer or CI host OS).
