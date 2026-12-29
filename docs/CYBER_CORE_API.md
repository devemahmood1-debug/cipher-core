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
| `registerProtocol()` | Register protocol compatibility metadata only. |
| `registerProtocolAdapter(plugin)` | Register a typed protocol config/backend factory plugin. |
| `validateProtocolConfig(protocol, input)` | Validate config through a registered protocol plugin. |
| `connectWithProtocol(protocol, protocolTransport, config, options)` | Check compatibility, create a backend driver, and delegate to the tunnel state machine. |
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

## Protocol adapter plugin contract

Implement `ProtocolAdapterPlugin<TConfig>` when an application supplies a protocol-specific configuration validator and backend-driver factory:

- `descriptor`: protocol ID, native transports, semantic version, and declared implementation status.
- `validateConfig(input)`: validate untrusted configuration and return a typed `Result<TConfig>`.
- `createBackendDriver(config, context)`: create a driver for the requested native transport/encapsulation combination.

Register the plugin with `registerProtocolAdapter(plugin)`. Use `validateProtocolConfig(protocol, input)` for validation. Use `connectWithProtocol(protocol, protocolTransport, config, options)` to check the declared compatibility, validate the configuration, check the returned backend ID, and delegate to the tunnel state machine.

The status `IMPLEMENTED_AND_TESTED` is a declaration required before the driver factory is called; it is not evidence. The driver must match the plugin descriptor ID. The tunnel engine remains authoritative: a JavaScript driver claiming `kind: 'REAL'` is rejected with `BACKEND_NOT_IMPLEMENTED` until the native attestation bridge exists. A simulated offline driver is accepted only when the application explicitly enables simulation for tests.

Transport and encapsulation descriptors currently provide compatibility metadata. The protocol plugin is responsible for composing the actual native transport/encapsulation implementation. No live UDP, TCP, TLS, WebSocket, or WSTunnel implementation is bundled by this contract.

### Plugin trust

Plugins execute inside the host application's process. They are trusted application code, not sandboxed extensions. Do not load arbitrary remote plugins or pass secrets to plugins that the application does not trust. Runtime shape checks reject malformed plugin results, but they do not sandbox plugin code or prove its implementation is secure.

## Native attestation verifier utilities

The package exports `createNativeAttestationNonce()`, `serializeNativeAttestationPayload()`, and `P256NativeAttestationVerifier`.

Create a verifier from the Android adapter's trusted X.509 SPKI public key:

```typescript
const verifier = await P256NativeAttestationVerifier.fromSpki(publicKeySpki, {
  maxAgeMs: 30_000,
  maxFutureSkewMs: 2_000,
});

const result = await verifier.verify(evidence, expectedContext, Date.now());
```

The example freshness values are illustrative; the application must choose and test a protocol-appropriate policy. Signatures are 64-byte IEEE P1363 ECDSA P-256 signatures encoded as base64url. The verifier derives the key ID from SHA-256(SPKI), checks protocol/evidence compatibility, binds all session context, enforces freshness, and consumes each valid nonce once per verifier instance.

This is only the TypeScript verification building block. It is not yet wired into `TunnelEngine`, and no Kotlin Android Keystore signer or native attestation provider is shipped yet. REAL backend drivers remain rejected.
