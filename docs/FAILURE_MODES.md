# Data Flow, Test Strategy, Failure Modes & Roadmap

## Data Flow (`DATA_FLOW.md` summary)
User Input → UI Layer → Strict Core Validators → Immutable Policy / Plan → `TunnelEngine` FSM → `SecurityEngine` Evaluator → Platform Adapter Boundary → Protocol Backend Contract.

## Failure Modes
- **Component crash during CONNECTING**: Resources released LIFO, FSM transitions to `FAILED`, fail-closed blocks egress.
- **Disconnect during queued CONNECT**: `lastDisconnectEpoch` cancels queued connect deterministically; final state `DISCONNECTED`, zero leaked handles.
- **DNS unreachable / corrupt response**: Query dropped fail-closed; cache flushed on corruption/tamper/network switch.
- **Keystore write failure**: Key generation aborts cleanly without mutating active key handle.
- **Retry exhaustion**: Stops after `maxAttempts`, enters `FAILED` state; zero infinite loops.

## Honest Roadmap
- Phase 0–3: Core Engine, Contracts, Threat Model, Offline Verification (Complete offline).
- Phase 4: Android Gradle compilation, WireGuard Go/Rust backend integration, Keystore StrongBox testing (Pending Android SDK & device).
- Phase 5: Controlled lab packet-capture (`tcpdump` / Wireshark) leak verification across Wi-Fi/Cellular/IPv6/Doze (Pending physical lab).
- Phase 6: External cryptographic/security audit prior to any live production deployment (Not started).
