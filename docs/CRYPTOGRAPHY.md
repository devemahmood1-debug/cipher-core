# Cryptography — CIPHER-CORE

**Policy**: Zero custom cryptography. All cryptographic primitives use standard WebCrypto (`globalThis.crypto.subtle` and `globalThis.crypto.getRandomValues`).

| Use Case | Algorithm / Implementation | Status | Limitations |
|---|---|---|---|
| Non-authenticating integrity digest (DNS & server payload) | WebCrypto `SHA-256` (`core/crypto/index.ts`) | `IMPLEMENTED AND VERIFIED` | Detects accidental corruption only; not authenticity without signature |
| Server config signature verification | WebCrypto `Ed25519` (`TrustRootStore`) | `IMPLEMENTED AND VERIFIED` (Node v22) | Fails closed (`CRYPTO_UNAVAILABLE`) on runtimes lacking Ed25519 in WebCrypto |
| Ephemeral token IDs & dev entropy | `crypto.getRandomValues()` | `IMPLEMENTED AND VERIFIED` | Refuses `Math.random()` fallback |
| Production WireGuard key generation & X25519 derivation | Native WireGuard backend / Android Keystore | `NOT IMPLEMENTED` | `generateProductionKey()` fails closed with `CRYPTO_UNAVAILABLE` |
| WireGuard Noise_IKpsk2 / ChaCha20-Poly1305 | Native WireGuard backend | `NOT IMPLEMENTED` | Never reimplemented in TypeScript |

## FNV-1a Removal
Non-cryptographic FNV-1a fingerprinting has been completely removed from `core/policy`, `core/dns`, and `core/server`.

## Zeroization Honesty
`bestEffortZeroize(Uint8Array)` overwrites buffer bytes with zeros, but JavaScript garbage collectors and JIT compilers cannot guarantee physical memory erasure. Dev key slots explicitly carry `zeroizationGuarantee: 'BEST_EFFORT_JS_MEMORY'`.
