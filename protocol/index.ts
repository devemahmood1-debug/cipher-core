/**
 * CIPHER-CORE — Protocol Layer (WireGuard Integration Boundary)
 *
 * Strictly a configuration validator and unimplemented native backend contract:
 * - Does NOT reimplement WireGuard cryptography (Noise_IKpsk2 / ChaCha20-Poly1305 / Curve25519).
 * - Does NOT initiate external network connections or fake established sessions.
 * - Any attempt to execute live tunnel lifecycle operations returns
 *   CoreErrorCode.BACKEND_NOT_IMPLEMENTED until a real native WireGuard
 *   library is integrated and verified outside this offline phase.
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../core/errors';
import { validatePublicKey } from '../core/keys';
import { parseCidr, parseIp } from '../core/routing';
import { parseEndpoint } from '../core/server';
import { HandshakeEvidence, TunnelBackendDriver } from '../core/tunnel';

export type HandshakeState =
  | 'UNIMPLEMENTED'
  | 'IDLE'
  | 'AWAITING_INITIATION'
  | 'RESPONSE_PENDING'
  | 'ESTABLISHED'
  | 'STALE'
  | 'FAILED';

export interface WireGuardPeerConfig {
  readonly publicKey: string;
  readonly presharedKeyHandleId?: string;
  readonly endpoint: string;
  readonly allowedIps: readonly string[];
  readonly persistentKeepaliveSeconds: number;
}

export interface WireGuardInterfaceConfig {
  readonly privateKeyHandleId: string;
  readonly addresses: readonly string[];
  readonly dnsServers: readonly string[];
  readonly mtu: number;
  readonly peer: WireGuardPeerConfig;
}

export interface HandshakeSnapshot {
  readonly state: HandshakeState;
  readonly lastHandshakeMs: number | null;
  readonly rxBytes: number;
  readonly txBytes: number;
  readonly implementationStatus: 'NOT_IMPLEMENTED';
}

export interface TunnelBackendContract extends TunnelBackendDriver {
  readonly protocol: 'WIREGUARD';
  validateConfig(config: WireGuardInterfaceConfig): Result<WireGuardInterfaceConfig>;
  prepareSession(config: WireGuardInterfaceConfig): Promise<Result<{ sessionId: string }>>;
  destroySession(sessionId: string): Promise<void>;
  getHandshakeState(sessionId: string): HandshakeSnapshot;
}

export interface PacketMeta {
  readonly sizeBytes: number;
  readonly mtu: number;
  readonly ipFamily: 4 | 6;
}

export function validatePacketMtu(
  meta: PacketMeta
): Result<{ requiresFragmentation: boolean; effectivePayloadBytes: number }> {
  if (!Number.isInteger(meta.mtu) || meta.mtu < 1280 || meta.mtu > 1500) {
    return err(
      new CoreError(CoreErrorCode.INVALID_MTU, `MTU ${meta.mtu} out of safe bounds (1280..1500).`)
    );
  }
  if (!Number.isInteger(meta.sizeBytes) || meta.sizeBytes <= 0 || meta.sizeBytes > 65535) {
    return err(
      new CoreError(CoreErrorCode.INVALID_PROTOCOL, `Invalid packet size: ${meta.sizeBytes}.`)
    );
  }
  // WireGuard IPv4 outer overhead: 20 (IPv4) + 8 (UDP) + 32 (WG transport + tag) = 60 bytes;
  // IPv6 outer overhead: 40 + 8 + 32 = 80 bytes.
  const overhead = meta.ipFamily === 6 ? 80 : 60;
  const effectivePayloadBytes = meta.mtu - overhead;
  return ok({
    requiresFragmentation: meta.sizeBytes > meta.mtu,
    effectivePayloadBytes,
  });
}

/**
 * Unimplemented native WireGuard backend boundary.
 * Validates configs strictly offline, and FAILS CLOSED with
 * BACKEND_NOT_IMPLEMENTED on all tunnel/session execution calls.
 */
export class WireGuardProtocolAdapter implements TunnelBackendContract {
  public readonly backendId = 'wg-native-boundary-not-implemented';
  public readonly kind = 'REAL' as const;
  public readonly protocol = 'WIREGUARD' as const;

  public validateConfig(config: WireGuardInterfaceConfig): Result<WireGuardInterfaceConfig> {
    if (!config || typeof config !== 'object') {
      return err(
        new CoreError(CoreErrorCode.INVALID_PROTOCOL, 'WireGuard config must be an object.')
      );
    }

    if (
      typeof config.privateKeyHandleId !== 'string' ||
      config.privateKeyHandleId.trim().length === 0
    ) {
      return err(
        new CoreError(
          CoreErrorCode.INVALID_KEY,
          'privateKeyHandleId is required; raw private keys must NEVER be passed in protocol config.'
        )
      );
    }

    // Defensive check: reject raw 44-char base64 key mistakenly placed in handle ID slot
    if (/^[A-Za-z0-9+/]{43}=$/.test(config.privateKeyHandleId.trim())) {
      return err(
        new CoreError(
          CoreErrorCode.POLICY_VIOLATION,
          'Raw private key material detected in privateKeyHandleId; pass an opaque Keystore handle ID.'
        )
      );
    }

    if (!Array.isArray(config.addresses) || config.addresses.length === 0) {
      return err(
        new CoreError(
          CoreErrorCode.INVALID_CIDR,
          'Interface must define at least one tunnel address CIDR.'
        )
      );
    }
    for (const addr of config.addresses) {
      const parsed = parseCidr(addr);
      if (!parsed.ok) return parsed;
    }

    if (!Array.isArray(config.dnsServers) || config.dnsServers.length === 0) {
      return err(
        new CoreError(CoreErrorCode.INVALID_DNS, 'At least one DNS server IP is required.')
      );
    }
    for (const dns of config.dnsServers) {
      const parsed = parseIp(dns);
      if (!parsed.ok) {
        return err(
          new CoreError(CoreErrorCode.INVALID_DNS, `Invalid WireGuard DNS IP: "${dns}".`)
        );
      }
    }

    if (!Number.isInteger(config.mtu) || config.mtu < 1280 || config.mtu > 1500) {
      return err(
        new CoreError(
          CoreErrorCode.INVALID_MTU,
          `WireGuard MTU must be 1280..1500, got ${config.mtu}.`
        )
      );
    }

    const peer = config.peer;
    if (!peer || typeof peer !== 'object') {
      return err(
        new CoreError(CoreErrorCode.INVALID_PROTOCOL, 'WireGuard peer config is missing.')
      );
    }

    const pk = validatePublicKey(peer.publicKey);
    if (!pk.ok) return pk;

    const ep = parseEndpoint(peer.endpoint);
    if (!ep.ok) return ep;

    if (!Array.isArray(peer.allowedIps) || peer.allowedIps.length === 0) {
      return err(new CoreError(CoreErrorCode.INVALID_CIDR, 'Peer allowedIps cannot be empty.'));
    }
    for (const cidr of peer.allowedIps) {
      const parsed = parseCidr(cidr);
      if (!parsed.ok) return parsed;
    }

    if (
      !Number.isInteger(peer.persistentKeepaliveSeconds) ||
      peer.persistentKeepaliveSeconds < 0 ||
      peer.persistentKeepaliveSeconds > 600
    ) {
      return err(
        new CoreError(
          CoreErrorCode.INVALID_PROTOCOL,
          'persistentKeepaliveSeconds must be an integer between 0 and 600.'
        )
      );
    }

    return ok(config);
  }

  public async prepare(_signal: AbortSignal): Promise<Result<void>> {
    return err(
      new CoreError(
        CoreErrorCode.BACKEND_NOT_IMPLEMENTED,
        'Native WireGuard backend is NOT IMPLEMENTED in this offline phase.'
      )
    );
  }

  public async connect(_signal: AbortSignal): Promise<Result<void>> {
    return err(
      new CoreError(
        CoreErrorCode.BACKEND_NOT_IMPLEMENTED,
        'Native WireGuard transport is NOT IMPLEMENTED in this offline phase.'
      )
    );
  }

  public async verifyHandshake(_signal: AbortSignal): Promise<Result<HandshakeEvidence>> {
    return err(
      new CoreError(
        CoreErrorCode.BACKEND_NOT_IMPLEMENTED,
        'Native WireGuard Noise_IKpsk2 handshake verification is NOT IMPLEMENTED.'
      )
    );
  }

  public async teardown(): Promise<void> {
    // No native resources exist in this unimplemented boundary.
  }

  public async prepareSession(
    config: WireGuardInterfaceConfig
  ): Promise<Result<{ sessionId: string }>> {
    const valid = this.validateConfig(config);
    if (!valid.ok) return valid;

    return err(
      new CoreError(
        CoreErrorCode.BACKEND_NOT_IMPLEMENTED,
        'WireGuard session creation requires a compiled native WireGuard backend (NOT IMPLEMENTED).'
      )
    );
  }

  public async destroySession(_sessionId: string): Promise<void> {
    // No active native sessions exist.
  }

  public getHandshakeState(_sessionId: string): HandshakeSnapshot {
    return {
      state: 'UNIMPLEMENTED',
      lastHandshakeMs: null,
      rxBytes: 0,
      txBytes: 0,
      implementationStatus: 'NOT_IMPLEMENTED',
    };
  }
}
