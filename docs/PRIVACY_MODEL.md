# Privacy Model — CIPHER-CORE

- **Zero Telemetry**: No analytics SDKs, crash uploaders, advertising IDs, or external HTTP reporting exist in `core/`, `platform/`, `protocol/`, or `src/`.
- **Zero Traffic Logging**: No DNS query logs, browsing history, packet contents, or IP destinations are stored or transmitted.
- **Redacted Local Diagnostics**: `DiagnosticsEngine` enforces bounded memory (`maxEntries <= 5000`, `maxKnownSecrets <= 1024`) and strips PEM blocks, Bearer tokens, credentials, and standalone 44-char WireGuard keys before ring-buffer storage.
- **Android Backup Exclusion**: `allowBackup="false"`, `fullBackupContent="false"`, and `res/xml/data_extraction_rules.xml` disable cloud backup and device-to-device transfer.
