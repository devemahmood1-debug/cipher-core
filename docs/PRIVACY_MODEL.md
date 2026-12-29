# Privacy Model — AARAG VPN CORE

- **Browsing history collected**: Never
- **Packet contents logged**: Never
- **DNS query domains logged**: Never
- **External telemetry / analytics / advertising SDKs**: None
- **Local retention manifest**: Programmatically enforced via `PRIVACY_RETENTION_MANIFEST` in `/core/diagnostics/index.ts`.
  1. `tunnelState` — in-memory only, cleared on stop.
  2. `activePolicy` — local encrypted storage until user changes it.
  3. `keyHandleMetadata` — handle metadata only (no private key bytes).
  4. `redactedDiagnosticEvents` — bounded ring buffer (max 500 entries), never uploaded.
  5. `serverConfigMetadata` — user-imported offline records only.
