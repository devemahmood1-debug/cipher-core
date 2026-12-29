# CYBER Protocol and Transport Support Matrix

This matrix distinguishes architectural extension points from implemented runtime support.

| Component | Category | Current repository status | Required before claiming support |
|---|---|---|---|
| WireGuard | VPN protocol | Config validation only; execution returns BACKEND_NOT_IMPLEMENTED | Maintained native backend, authenticated handshake evidence, Android integration, interoperability and device tests |
| IKEv2 / IPsec | VPN protocol | Not implemented | Maintained IPsec implementation or platform integration, certificate/PSK handling, rekey and mobility tests |
| OpenVPN | VPN protocol | Not implemented | Maintained OpenVPN engine, profile validation, TLS/auth lifecycle, UDP/TCP integration tests |
| UDP | Transport | No live transport implementation | Socket lifecycle, network binding, cancellation, MTU and failure tests |
| TCP | Transport | No live transport implementation | Stream lifecycle, timeout/backpressure behavior, reconnect and protocol compatibility tests |
| TLS | Secure transport layer | Not implemented | Audited TLS stack/configuration, peer authentication, certificate validation and downgrade tests |
| WebSocket | Framed stream transport | Not implemented | WSS/TLS validation, framing limits, keepalive, proxy behavior and reconnect tests |
| WSTunnel | Encapsulation/tunneling layer | Not implemented | Maintained implementation, explicit protocol compatibility, framing/MTU handling, security and interoperability tests |
| HTTP/2 | Stream transport/encapsulation | Not implemented | Compatibility proof, flow-control/resource limits, proxy behavior and interoperability tests |

## Important compatibility notes

- UDP and TCP are transports, not VPN protocols.
- IKEv2 is the key-management protocol used with IPsec; treat the complete IKEv2/IPsec engine as one protocol adapter boundary.
- OpenVPN supports UDP and TCP modes through its own implementation.
- Standard WireGuard runs over UDP. TCP/WebSocket use requires a distinct wrapping layer; it must not be described as a native WireGuard TCP mode.
- TLS, WebSocket, and WSTunnel are not interchangeable. They may be composed only where the selected protocol adapter explicitly supports the combination.
- Avoid stacking TCP inside TCP without a measured requirement; nested retransmission and congestion control can cause severe performance degradation.

## Capability states

Every component must report one of:
- `IMPLEMENTED_AND_TESTED` — real implementation and defined integration evidence exist.
- `IMPLEMENTED_UNVERIFIED` — code exists but required integration/device/interoperability evidence is missing.
- `CONFIG_VALIDATION_ONLY` — config/schema checks only; no live data plane.
- `ARCHITECTURE_ONLY` — contracts or design only.
- `UNAVAILABLE` — deliberately disabled or missing.
- `UNSUPPORTED` — incompatible with the selected protocol/platform combination.

The library must fail closed when a requested combination is unsupported or unimplemented. Never silently substitute a different protocol or transport.

## Inner transport vs encapsulation underlay

The registry treats a protocol's native transport and an encapsulation's outer transport as separate values. For example, WireGuard uses UDP natively; a WSTunnel wrapper can carry those UDP datagrams over an outer TCP stream. The compatibility query is therefore:

```typescript
core.resolveAdapter('WIREGUARD', 'UDP', 'WSTUNNEL', 'TCP');
```

A positive result means only that the declared combination is structurally compatible. It still returns `executable: false`; it does not mean WSTunnel or a WireGuard-over-TCP data plane is implemented. The outer TCP transport must be separately registered and declare compatibility with the protocol/encapsulation path.
