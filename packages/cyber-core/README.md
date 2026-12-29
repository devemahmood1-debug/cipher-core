# CYBER Core

A reusable, platform-neutral TypeScript core for modular VPN applications.

## Install from GitHub

Requires Node.js 22+ and pnpm 12+.

Install the package directory directly from this public GitHub monorepo:

```bash
pnpm add "github:devemahmood1-debug/cipher-core#path:/packages/cyber-core"
```

For reproducible production builds, pin an immutable commit:

```bash
pnpm add "github:devemahmood1-debug/cipher-core#<commit-sha>&path:/packages/cyber-core"
```

The package ships its verified ESM runtime and TypeScript declarations under `dist/`, so a Git install does not need to execute build scripts. The source and build output are kept in sync by CI. The package is self-contained; it does not depend on files outside `packages/cyber-core`.

## API example

```typescript
import { AdapterRegistry, parseIp } from 'cyber-core';

const registry = new AdapterRegistry();
const address = parseIp('1.1.1.1');
```

The registry currently validates declared compatibility only. It never trusts a plugin's self-reported implementation status and always returns `executable: false`. Real VPN execution requires a separately verified native backend and attestation path.

## Included

- Tunnel lifecycle and state machine.
- Security and policy validation.
- Routing and DNS planning/validation.
- Key and server configuration validation helpers.
- Diagnostics and resource lifecycle management.
- Protocol/transport/encapsulation compatibility metadata contracts.

## Not included yet

No live WireGuard, OpenVPN, or IKEv2/IPsec engine is bundled. UDP/TCP sockets, TLS/WebSocket, WSTunnel, Android VpnService/TUN, OS routes, and DNS installation are not implemented by this library. A descriptor or configuration validator is not proof of an operational VPN.

## Development

```bash
pnpm install
pnpm build
pnpm test:smoke
```

Runtime dependencies: none. Build-time dependency: TypeScript.
