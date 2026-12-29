# CYBER Core

A reusable, platform-neutral TypeScript core for modular VPN applications.

## Install from GitHub

Requires Node.js 22+ and pnpm 12.7+.

Install the package directory directly from this public GitHub monorepo:

```bash
pnpm add "github:devemahmood1-debug/cipher-core#path:/packages/cyber-core" --allow-build="cyber-core@git+https://github.com/devemahmood1-debug/cipher-core.git"
```

For reproducible production builds, pin an immutable commit:

```bash
pnpm add "github:devemahmood1-debug/cipher-core#<commit-sha>&path:/packages/cyber-core" --allow-build="cyber-core@https://codeload.github.com/devemahmood1-debug/cipher-core/tar.gz/<commit-sha>#path:/packages/cyber-core"
```

The package's `prepare` step compiles its self-contained source. pnpm 12 blocks Git dependency build scripts by default, so the install command explicitly allowlists only CYBER Core's repository. This avoids enabling arbitrary dependency install scripts. The package does not depend on files outside `packages/cyber-core`.

## API example

```typescript
import { CyberCore, parseIp } from 'cyber-core';

const cyber = new CyberCore();
const address = parseIp('1.1.1.1');
// A missing native backend fails closed; no tunnel is marked connected.
const connection = await cyber.connect();
await cyber.dispose();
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
node ./scripts/build.mjs
```

Runtime dependencies: none. Build-time dependency: TypeScript.
