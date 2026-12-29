# Contributing to WinShift

Thank you for contributing to **WinShift**! Whether you are adding a community application manifest, improving Windows internals coverage, or hardening tests, please follow the guidelines below.

---

## Development Setup

- **SDK**: [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) (`global.json` pins `8.0.100` with `rollForward: latestFeature`).
- **Build discipline**: `Directory.Build.props` enforces `Nullable=enable`, `TreatWarningsAsErrors=true`, and `AnalysisLevel=latest`. Do not introduce `#pragma warning disable` or `<NoWarn>` suppressions.
- **License hygiene**: Every dependency in `Directory.Packages.props` must be MIT/Apache-2.0/BSD compatible. **`JsonSchema.Net` MUST remain pinned to `8.0.5` (`< 9.0.0`)** to stay MIT-licensed.

```bash
dotnet build WinShift.sln -c Release --no-incremental
dotnet test WinShift.sln -c Release --no-build
```

---

## Host-Safety & Testing Rules (NON-NEGOTIABLE)

1. **NEVER touch the real host OS in tests.** All unit, integration, CLI, GUI, and E2E tests MUST use `InMemoryPlatform` or `FileBackedSandboxPlatform` (`--sandbox-root <temp-dir>`).
2. **TDD for Core Engine changes:** Write a failing test covering your change or bug fix before implementing production code.
3. **Coverage gate:** Core logic coverage on `[WinShift.Core]*` must remain **>= 80% line coverage** in CI.
4. **GUI zero-business-logic boundary:** `src/Gui/` must remain a thin Avalonia MVVM shell invoking `WinShift.Core` exclusively (enforced automatically by IL metadata tests).

---

## Adding a Community Manifest (`manifests/`)

WinShift is strictly **manifest-driven** — never hardcode application paths in C# source code.

1. Create a new YAML file under `manifests/<your-app-slug>.yaml` following [schemas/manifest.schema.json](schemas/manifest.schema.json) (JSON Schema Draft 2020-12).
2. Declare all required top-level properties:
   - `schemaVersion: "1.0"`, `id`, `name`, `description`, `category`
   - `detect` (at least one probe: `paths`, `registryKeys`, `wingetIds`, `appxPackages`, `services`, or `alwaysPresent: true`)
   - `classification`: `portable` | `dpapi` | `personal`
   - `paths`, `registryKeys`, `backupRules`, `migrateRules`, `sanitizeRules`
3. **Honest DPAPI rule:** Any `paths[]` or `registryKeys[]` item classified as `dpapi` **must** set `migrateAction: skipDpapiWithGuidance` or `exclude` (never `copy`) and include actionable `dpapiGuidance`.
4. Add a realistic sandbox fixture test in `tests/WinShift.Manifest.Tests/` and run:

```bash
dotnet test tests/WinShift.Manifest.Tests/WinShift.Manifest.Tests.csproj -c Release
```

---

## Pull Request Checklist

- [ ] `dotnet build WinShift.sln -c Release --no-incremental` succeeds with **0 warnings / 0 errors**.
- [ ] All test suites (`Core`, `Manifest`, `Cli`, `Gui`, `E2E`) pass with zero host mutations and zero leftover temp directories.
- [ ] Any new/edited manifest validates cleanly against `schemas/manifest.schema.json`.
- [ ] Documentation updated (`README.md`, `docs/DPAPI_AND_MIGRATION.md`, or `docs/THREAT_MODEL_RESALE.md`) when behavior changes.
