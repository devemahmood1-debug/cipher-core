# Threat Model — AARAG VPN CORE

## Trust Boundaries
1. **UI ↔ Core Engine**: UI input is untrusted. Policy, CIDR, DNS, endpoint, key, and server JSON inputs are strictly validated inside Core before state mutation.
2. **Core ↔ Platform (Android OS)**: OS may deny VPN permission, kill background processes, drop TUN file descriptors, or reorder `NetworkCallback` events.
3. **Core ↔ Protocol Backend**: Protocol config passes opaque `privateKeyHandleId` references only; raw private keys are rejected at the boundary.
4. **Core ↔ Diagnostics/Exports**: Crash reports, errors, and exported logs pass through deterministic redaction filters.

## Identified Threats & Mitigations
| Threat | Mitigation in Core | Verification Status |
|---|---|---|
| Kill Switch fail-open on TUN loss | `SEC-007-TUN-LOST` yields `DROP` | Verified offline |
| IPv6 leak on IPv4-only profile | Auto-blackhole `::/0` + `SEC-016-IPV6-BLACKHOLE` | Verified offline (OS pending) |
| DNS leak during outage or network switch | `SEC-012-DNS-UNHEALTHY` + `DnsEngine` fail-closed | Verified offline (pcap pending) |
| Wi-Fi ↔ Cellular handover leak | `SEC-005-NETWORK-TRANSITION` blocks egress | Verified offline (Android pending) |
| Secret leakage in logs/exceptions | `redactString`, `redactValue`, `DiagnosticsEngine` | Verified offline |
| Connect/disconnect race condition | Serialized queue + `inFlightCount` + epoch cancel | Fixed & regression-tested |
| Config tampering & prototype pollution | Integrity fingerprint check + `__proto__` rejection | Verified offline |
| Infinite reconnect storm | Bounded `maxAttempts` + exponential backoff + jitter | Verified offline |
| Routing loop capturing server endpoint | Loopback & `/32`/`/128` endpoint capture rejection | Verified offline |
