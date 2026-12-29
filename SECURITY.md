# Security Policy

## Supported Versions

Security fixes are maintained on the active `main` branch and latest tagged `v1.x` releases targeting **.NET 8 LTS** on **Windows 10 (22H2+)** and **Windows 11 (23H2 / 24H2+)**.

---

## Cryptographic & Safety Invariants

WinShift is designed around defense-in-depth guarantees enforced directly inside `WinShift.Core`:

1. **Authenticated Encryption at Rest (`.wshift` v1):**
   - Key derivation uses **RFC 9106 Argon2id (`v0x13`)** via `BouncyCastle.Cryptography` with strict DoS bounds (`19 MiB <= m <= 1 GiB`, `2 <= t <= 64`, `1 <= p <= 16`, `m >= 8*p`). Default preset: `64 MiB`, `t=3`, `p=4`; `--paranoid` preset: `256 MiB`, `t=4`, `p=4`.
   - Subkey derivation uses `HKDF-SHA256` (`info = "winshift-v1-aead-key"`).
   - Payload encryption uses streaming chunked **AES-256-GCM** with deterministic per-chunk 96-bit nonces (`4-byte CSPRNG prefix || 8-byte LE counter`), AAD binding the full header, chunk index, and final-chunk flag to prevent truncation, reordering, or header tampering.
   - Sensitive memory buffers (`passphrase`, derived keys, decrypted zip streams) are cleared with `CryptographicOperations.ZeroMemory`.

2. **Zero Plaintext Secrets & Redaction:**
   - Raw `--passphrase` command-line arguments are rejected (`Exit 2`) to prevent process-list/command-history exposure.
   - `bundle-meta.json` and the `.wshift` public header JSON are strictly **zero-PII** (no usernames, emails, SIDs, machine names, or paths).
   - All diagnostic logs, error messages, and audit reports (`audit-report.json` / `audit-report.html`) pass through `ILogRedactor` using linear-time `RegexOptions.NonBacktracking` secret patterns (immune to ReDoS).

3. **Non-Bypassable Hard Safety Gate (`Exit 3`) & Dry-Run Confirmation (`Exit 4`):**
   - `apply-resale` cannot execute unless a verified backup directory on an approved external, secondary, or NAS volume (never `C:`, local loopback shares `127.0.0.0/8`, `::1`, `*.localhost`, or `<machine>\C$`) passes live `SHA-256` verification and carries both `revertSnapshot: true` and `personalClone: true` capabilities.
   - All mutating operations require a matching 64-character SHA-256 dry-run confirmation token.

4. **Least-Privilege UAC Separation:**
   - Both `winshift.exe` and `WinShift.Gui.exe` embed `level="asInvoker"` manifests. Administrator elevation is required only for system-mutating operations (`apply-resale`, `revert --apply`, elevated `apply-migrate`).

5. **Honest DPAPI & Forensic Threat Model:**
   - WinShift never copies raw Windows DPAPI or Chromium ABE (`v20` / `IElevator`) secrets between machines.
   - See [docs/THREAT_MODEL_RESALE.md](docs/THREAT_MODEL_RESALE.md) for all 17 audited forensic vectors and honest limitations regarding SSD wear-leveling, local VSS snapshots, and kernel-locked hives (`Amcache.hve`, `SRUDB.dat`).

---

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities.**

To report a suspected vulnerability (cryptographic issue, Safety Gate bypass, secret redaction leak, symlink/path traversal bug, or privilege escalation):

1. Use **GitHub Private Vulnerability Reporting** under the repository's **Security -> Advisories** tab, or contact the repository maintainers privately.
2. Include reproduction steps (preferably using `--sandbox-root` so no host system is modified), affected version/commit SHA, and expected vs. actual behavior.
3. We aim to acknowledge reports within **72 hours**, provide an initial triage and remediation timeline within **7 days**, and coordinate responsible disclosure once a verified fix is released.
