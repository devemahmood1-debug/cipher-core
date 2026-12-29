# CYBER Core public API

## Constructing the core

```typescript
import { CyberCore, parseIp } from 'cyber-core';

const cyber = new CyberCore();
const parsedAddress = parseIp('1.1.1.1');
const currentState = cyber.getState();
await cyber.dispose();
```

`CyberCore` is the platform-neutral composition root. It wires the existing policy, routing, DNS, network-state, tunnel-lifecycle, diagnostics, resource, and reconnect-coordination engines. It has no React, browser UI, Android, or runtime package dependencies.

## Options

- `policy`: initial `CorePolicy`; strictly validated by `SecurityEngine`.
- `diagnostics`: bounded diagnostics retention/redaction options.
- `resourceLimits`: maximum active resources and released-history retention.
- `tunnel`: connection timeout/history and explicit simulated-offline test option.
- `backoff`: bounded reconnect/backoff configuration.

The default simulated backend option remains disabled.

## Core methods

| Method | Purpose |
|---|---|
| `getState()` | Read current tunnel lifecycle state. |
| `getPolicy()` / `updatePolicy(candidate)` | Read or monotonically strengthen policy; downgrades are rejected. |
| `getNetworkSnapshot()` / `isTrafficBlocked()` | Read fail-closed network validation state. |
| `getConnectionMode()` / `getLastError()` | Read tunnel mode and last typed error. |
| `getTunnelHistory()` / `subscribe()` | Read transitions or subscribe to state changes. |
| `getResourceSnapshot()` | Inspect resource ownership and cleanup state. |
| `getDiagnosticsEntries()` / `getRedactedDiagnosticsExport()` | Read bounded, redacted diagnostics. |
| `getReconnectAttemptCount()` / `onDeviceSleep()` / `onDeviceResume()` | Coordinate bounded reconnect lifecycle. |
| `onNetworkLoss()` / `reconnectWithBackoff()` | Coordinate network loss and bounded retry behavior. |
| `registerProtocol()` | Register protocol compatibility metadata. |
| `registerTransport()` | Register transport compatibility metadata. |
| `registerEncapsulation()` | Register encapsulation compatibility metadata. |
| `listAdapters()` | Read a frozen snapshot of registered descriptors. |
| `resolveAdapter()` | Check declared protocol/transport/encapsulation compatibility. |
| `buildRoutingPlan()` | Validate and build a deterministic routing plan. |
| `validateDnsConfig()` | Validate DNS configuration. |
| `connect(backend?)` / `disconnect()` | Delegate to the hardened tunnel state machine. |
| `dispose()` | Idempotent terminal cleanup of owned runtime resources. |

Operations that create or modify state throw `CoreError(RESOURCE_DISPOSED)` after disposal. Read-only inspection methods remain available for post-disposal inspection. The underlying mutable engine instances are not exposed as public fields; state-changing operations go through the guarded facade.

## Protocol, native transport, and encapsulation are separate

The second argument to `resolveAdapter` is the protocol's native/inner transport. If encapsulation is used, the fourth argument is the outer transport carrying the encapsulated traffic.

Example: WireGuard uses UDP natively. A WSTunnel wrapper may carry those UDP datagrams over an outer TCP stream:

```typescript
const compatibility = cyber.resolveAdapter(
  'WIREGUARD',
  'UDP',
  'WSTUNNEL',
  'TCP'
);
```

A positive compatibility result means only that the declared combination is structurally compatible. It always has `executable: false`. It is not proof that the protocol engine, encapsulation, or transport is implemented or operational.

## Connection and trust boundary

- Calling `connect()` without a backend returns `BACKEND_NOT_IMPLEMENTED`.
- Caller-supplied JavaScript drivers claiming `kind: 'REAL'` are rejected by the existing `TunnelEngine`.
- A simulated offline driver is available only when explicitly enabled in the tunnel options; it is not a real VPN.
- A real connection requires a maintained native protocol implementation and a verifiable native attestation bridge before the state machine can enter `CONNECTED`.

Do not infer operational support from a protocol ID, descriptor, configuration validator, or compatibility result.

## Disposal

`dispose()` is idempotent. Concurrent calls share the same promise. It cancels reconnect attempts, disconnects the tunnel, disposes network state and resources, and clears registered diagnostic redaction secrets. Cleanup failures are returned in the disposal result where the resource manager can capture them.

## Protocol plugin extension

A developer can implement a `ProtocolAdapterPlugin<TConfig>` and register it with `registerProtocolAdapter()`. The contract separates configuration validation from backend-driver creation. `connectWithProtocol()` checks the declared protocol/transport/encapsulation compatibility, validates the configuration, verifies the returned backend ID matches the adapter ID, then delegates to `TunnelEngine`.

The plugin runs as trusted application code in the host process; it is not sandboxed. The descriptor's status is a declaration, not attestation. Even a plugin declaring `IMPLEMENTED_AND_TESTED` cannot establish a real session by returning a JavaScript driver with `kind: 'REAL'`; `TunnelEngine` rejects that driver until the native attestation bridge exists. Simulated offline drivers remain disabled unless the application explicitly opts into test mode.
