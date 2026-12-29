# Security Model — CIPHER-CORE

- **Default-Deny**: Every modeled outbound packet decision defaults to `DROP` unless all invariants hold.
- **No Implicit Trust**: No hardcoded signing trust root exists in `TrustRootStore`.
- **Explicit Authenticity Separation**: Schema validity (`validateServerSchema`), corruption check (`sha256Hex`), and cryptographic authenticity (`verifyEd25519Signature`) are explicitly separated in types and error codes.
- **Explicit Simulation Segregation**: Test doubles declare `kind: 'SIMULATED_OFFLINE'` and `evidenceType: 'OFFLINE_SIMULATION_ONLY'`; `TunnelEngine.isAuthenticatedRealTunnel()` always returns `false` for simulated sessions.
- **Least Privilege (Android Manifest)**: Only `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`, and `FOREGROUND_SERVICE_SYSTEM_EXEMPTED` are declared (`INTERNET` deferred until live integration). Cloud backup and device transfer are disabled via `allowBackup="false"` and `res/xml/data_extraction_rules.xml`.
