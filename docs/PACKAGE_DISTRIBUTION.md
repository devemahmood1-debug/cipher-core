# CYBER Core package distribution plan

## Current state

A buildable package boundary now exists at `packages/cyber-core`. It bundles the canonical platform-neutral `core/index.ts` into one ESM runtime entry and emits TypeScript declarations. The package has no runtime dependencies and excludes the React/Vite workbench, Android sources, protocol implementation stubs, and platform test doubles.

The package directory is still inside this repository. The repository root remains private as an npm package and includes the workbench. Therefore a GitHub dependency pointing at the repository root is not a supported install path yet.

## Release blockers

1. Extract this package directory into a dedicated public repository, preserving history/attribution and verifying the source boundary.
2. Select and verify an available npm package name before publishing.
3. Add a clean external-consumer fixture that installs from an immutable Git commit and, later, from a registry tarball.
4. Run Node ESM and TypeScript NodeNext consumer tests, plus at least one supported bundler consumer.
5. Generate and review an SBOM and third-party license inventory.
6. Establish release provenance, signed tags, and a documented vulnerability-reporting process.

## Package contract

- Runtime output: ESM, bundled into `dist/index.js`.
- Type output: declarations under `dist/types`, with explicit ESM-compatible relative specifiers.
- Runtime dependencies: none.
- Minimum Node.js version for the package build/consumer smoke tests: 22.
- The package does not create sockets, install routes, create TUN devices, or execute a VPN protocol.

## Security rule

The package's adapter metadata cannot establish trust. The current `AdapterRegistry.resolve` always returns `executable: false`, even when a descriptor claims `IMPLEMENTED_AND_TESTED`. Live execution requires a separately designed and verified native backend attestation path.

## License

The repository is intended to use Apache-2.0 for the public CYBER code. Third-party dependencies and any subsequently integrated native VPN engines retain their own licenses and must be inventoried separately before distribution.
