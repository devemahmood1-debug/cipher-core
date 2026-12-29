# CYBER Core package

This directory builds the platform-neutral CYBER Core entry point from the canonical `../../core` source tree.

## Scope

Included: lifecycle coordination, policy validation, routing/DNS planning contracts, diagnostics, resource management, key/config validation helpers, and adapter metadata/compatibility contracts.

Excluded: Android APIs, TUN/socket implementation, live VPN protocol engines, UI/React, app-specific server catalogs, and credentials.

## Current support truth

The current WireGuard adapter is configuration validation only. WireGuard session execution returns `BACKEND_NOT_IMPLEMENTED`. IKEv2/IPsec, OpenVPN, UDP/TCP live transports, TLS/WebSocket and WSTunnel are not implemented by this package. The adapter registry validates declared compatibility only and never attests an adapter or enables execution.

## Build and smoke test

From the repository root:

```bash
node packages/cyber-core/scripts/build.mjs
node packages/cyber-core/scripts/smoke-test.mjs
```

The build bundles runtime JavaScript as ESM and emits TypeScript declarations. It has no runtime dependencies.

## Distribution status

This is an internal package directory inside the CYBER engineering repository. It is not yet independently installable from a GitHub URL because npm Git dependencies resolve the repository root, whose manifest intentionally remains private and includes the engineering workbench. Standalone GitHub installation requires extracting this package into its own public repository (or publishing it to a registry) and verifying installation from a clean consumer project. Do not use a moving branch as a production dependency.

## Platform support

The runtime entry point is platform-neutral TypeScript/JavaScript. A real VPN connection requires separately implemented and verified protocol and platform adapters. This package alone does not establish a VPN tunnel or provide leak protection.
