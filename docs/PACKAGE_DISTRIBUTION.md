# CYBER Core package distribution

## Canonical source boundary

`packages/cyber-core/src` is the canonical standalone Core source. It contains platform-neutral orchestration, state lifecycle, policy validation, routing/DNS planning, diagnostics, resource management, and adapter metadata contracts.

The legacy `core/` paths are thin compatibility re-exports so the existing workbench and test suite continue to import the same module paths. They are not a second implementation.

## GitHub installation

The package is installable directly from its monorepo subdirectory with pnpm 12+:

```bash
pnpm add "github:devemahmood1-debug/cipher-core#path:/packages/cyber-core" --allow-build="cyber-core@git+https://github.com/devemahmood1-debug/cipher-core.git"
```

Pin an immutable commit for production:

```bash
pnpm add "github:devemahmood1-debug/cipher-core#<commit-sha>&path:/packages/cyber-core" --allow-build="cyber-core@https://codeload.github.com/devemahmood1-debug/cipher-core/tar.gz/<commit-sha>#path:/packages/cyber-core"
```

The package's `prepare` script compiles its own self-contained source to NodeNext ESM JavaScript and TypeScript declarations. pnpm blocks Git dependency build scripts by default, so the install command allowlists this repository's package only. Build-time dependency: TypeScript. Runtime dependencies: none. CI verifies the actual Git subdirectory install from the immutable workflow commit, plus runtime and type-level consumer use.

## Registry publication blockers

1. Confirm a unique npm package name before publishing.
2. Run an npm registry tarball install test after package name selection.
3. Generate and review an SBOM and third-party license inventory.
4. Establish signed release tags and release provenance.
5. Establish a documented vulnerability-reporting process.

## Package contract

- Package root: `packages/cyber-core`.
- Runtime entry: `dist/index.js` (NodeNext ESM).
- Type entry: `dist/index.d.ts`.
- Runtime dependencies: none.
- Minimum Node.js version: 22.
- Git subdirectory installation requires pnpm 12+.
- The package does not create sockets, install routes, create TUN devices, or execute a VPN protocol.

## Security rule

The adapter registry is metadata-only. Its `resolve` method always returns `executable: false`, even when a descriptor claims `IMPLEMENTED_AND_TESTED`. Live execution requires a separately designed and verified native backend attestation path.

## License

The package uses Apache-2.0. Third-party dependencies and future native VPN engines retain their own licenses and must be inventoried separately.
