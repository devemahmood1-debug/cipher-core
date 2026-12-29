# CYBER — CIPHER-CORE

CYBER is a modular VPN core project. The public deliverable is a reusable platform-neutral library; the final Android VPN application is maintained separately in a private repository.

> **Implementation truth:** this repository is not a production VPN app. There is no live WireGuard backend, IKEv2/IPsec engine, OpenVPN engine, real authenticated handshake, compiled Android VPN APK, or verified leak protection. The current WireGuard adapter validates configuration only and returns `BACKEND_NOT_IMPLEMENTED` for live execution.

## Install CYBER Core from GitHub

Requirements: Node.js 22+ and pnpm 12.7+.

```bash
pnpm add "github:devemahmood1-debug/cipher-core#path:/packages/cyber-core" --allow-build="cyber-core@git+https://github.com/devemahmood1-debug/cipher-core.git"
```

For reproducible builds, pin a full commit SHA:

```bash
pnpm add "github:devemahmood1-debug/cipher-core#<commit-sha>&path:/packages/cyber-core" --allow-build="cyber-core@https://codeload.github.com/devemahmood1-debug/cipher-core/tar.gz/<commit-sha>#path:/packages/cyber-core"
```

The package is self-contained under `packages/cyber-core`; its `prepare` script builds the ESM JavaScript and TypeScript declarations from its own source. It has no runtime dependencies. The Git subdirectory install is tested in CI against an immutable commit. npm registry publication is a later release step, not claimed yet.

## API example

```typescript
import { CyberCore, parseIp } from 'cyber-core';

const cyber = new CyberCore();
const address = parseIp('1.1.1.1');
const state = cyber.getState();
await cyber.dispose();
```

The adapter registry checks declared protocol/transport/encapsulation compatibility. A `ProtocolAdapterPlugin<TConfig>` can validate a protocol configuration and create a backend driver, but it runs as trusted application code and is not sandboxed. The registry never treats plugin metadata as proof; only a separately verified native backend attestation path may authorize a live session.

## Architecture and support

- `packages/cyber-core/src/` — canonical, standalone public library source.
- `core/` — compatibility re-exports used by the engineering workbench and existing tests.
- `platform/` — platform contracts and explicitly labeled offline simulation only.
- `protocol/` — WireGuard configuration validator; no live data plane.
- `android/` — uncompiled Kotlin architecture boundaries, not a built Android VPN app.
- `src/` — React/Vite engineering workbench; not a dependency of the published Core package.
- `tests/` — unit, integration, property, fuzz, adversarial, regression, and mutation tests.

Protocol and transport boundaries are documented in [the support matrix](docs/PROTOCOL_TRANSPORT_SUPPORT_MATRIX.md). The library/application split is specified in [the architecture document](docs/OPEN_SOURCE_LIBRARY_ARCHITECTURE.md). The public facade and adapter resolution contract are documented in [CYBER Core API](docs/CYBER_CORE_API.md).

## Build and verification

```bash
bun install --frozen-lockfile --ignore-scripts
bun audit
npm run lint
npm run build
npm run build:cyber-core
npm run test:cyber-core
./node_modules/.bin/tsx --test tests/unit/core.test.ts tests/unit/adapter-registry.test.ts tests/integration/lifecycle.test.ts tests/property/invariants.test.ts tests/fuzz/parsers.test.ts tests/adversarial/security.test.ts tests/regression/regressions.test.ts
./node_modules/.bin/tsx tests/mutation/mutation_check.ts
./node_modules/.bin/tsx benchmarks/core.bench.ts
```

CI additionally installs the package from the GitHub subdirectory using the current immutable commit, then checks ESM runtime behavior and NodeNext TypeScript declarations.

## License

The public CYBER source is licensed under Apache-2.0. Third-party dependencies and future native VPN engines retain their own licenses. See `LICENSE` and `packages/cyber-core/LICENSE`.

## Important boundaries

- No custom VPN cryptographic protocol or parallel encryption layer.
- No protocol support claim without a real implementation and interoperability tests.
- No caller-controlled state transition to CONNECTED.
- No private Android app source, signing keys, server credentials, or app-specific configuration in this public repository.
