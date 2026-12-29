/**
 * AARAG VPN CORE — Protocol Layer (WireGuard Integration Boundary)
 *
 * Strictly a contract and validator boundary:
 * - Does NOT reimplement WireGuard cryptography (Noise_IKpsk2 / ChaCha20-Poly1305 / Curve25519).
 * - Does NOT initiate external network connections or real handshakes in this phase.
 * - Enables swapping or upgrading the underlying WireGuard backend without rewriting Core.
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../core/errors';
import { validatePublicKey } from '../core/keys';
import { parseCidr, parseIp } from '../core/routing';
import { parseEndpoint } from '../core/server';

export type HandshakeState =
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
}

export interface TunnelBackendContract {
  readonly backendId: string;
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

export function validatePacketMtu(meta: PacketMeta): Result<{ requiresFragmentation: boolean; effectivePayloadBytes: number }> {
  if (!Number.isInteger(meta.mtu) || meta.mtu < 1280 || meta.mtu > 1500) {
    return err(new CoreError(CoreErrorCode.INVALID_MTU, `MTU ${meta.mtu} out of safe bounds (1280..1500).`));
  }
  if (!Number.isInteger(meta.sizeBytes) || meta.sizeBytes <= 0 || meta.sizeBytes > 65535) {
    return err(new CoreError(CoreErrorCode.INVALID_PROTOCOL, `Invalid packet size: ${meta.sizeBytes}.`));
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

export class WireGuardProtocolAdapter implements TunnelBackendContract {
  public readonly backendId = 'wg-offline-contract-v1';
  public readonly protocol = 'WIREGUARD' as const;
  private readonly sessions = new Map<string, HandshakeSnapshot>();
  private sessionSeq = 1;

  public validateConfig(config: WireGuardInterfaceConfig): Result<WireGuardInterfaceConfig> {
    if (!config || typeof config !== 'object') {
      return err(new CoreError(CoreErrorCode.INVALID_PROTOCOL, 'WireGuard config must be an object.'));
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
        new CoreError(CoreErrorCode.INVALID_CIDR, 'Interface must define at least one tunnel address CIDR.')
      );
    }
    for (const addr of config.addresses) {
      const parsed = parseCidr(addr);
      if (!parsed.ok) return parsed;
    }

    if (!Array.isArray(config.dnsServers) || config.dnsServers.length === 0) {
      return err(new CoreError(CoreErrorCode.INVALID_DNS, 'At least one DNS server IP is required.'));
    }
    for (const dns of config.dnsServers) {
      const parsed = parseIp(dns);
      if (!parsed.ok) {
        return err(new CoreError(CoreErrorCode.INVALID_DNS, `Invalid WireGuard DNS IP: "${dns}".`));
      }
    }

    if (!Number.isInteger(config.mtu) || config.mtu < 1280 || config.mtu > 1500) {
      return err(
        new CoreError(CoreErrorCode.INVALID_MTU, `WireGuard MTU must be 1280..1500, got ${config.mtu}.`)
      );
    }

    const peer = config.peer;
    if (!peer || typeof peer !== 'object') {
      return err(new CoreError(CoreErrorCode.INVALID_PROTOCOL, 'WireGuard peer config is missing.'));
    }

    const pk = validatePublicKey(peer.publicKey);
    if (!pk.ok) return pk;

    const ep = parseEndpoint(peer.endpoint);
    if (!ep.ok) return ep;

    if (!Array.isArray(peer.allowedIps) || peer.allowedIps.length === 0) {
      return err(
        new CoreError(CoreErrorCode.INVALID_CIDR, 'Peer allowedIps cannot be empty.')
      );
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

  /**
   * Offline boundary session registration only. Never sends packets or connects.
   */
  public async prepareSession(
    config: WireGuardInterfaceConfig
  ): Promise<Result<{ sessionId: string }>> {
    const valid = this.validateConfig(config);
    if (!valid.ok) return valid;

    const sessionId = `wg-local-session-${this.sessionSeq++}`;
    this.sessions.set(sessionId, {
      state: 'IDLE',
      lastHandshakeMs: null,
      rxBytes: 0,
      txBytes: 0,
    });
    return ok({ sessionId });
  }

  public async destroySession(sessionId: string): Promise<void> {
    this.sessions.delete(sessionId);
  }

  public getHandshakeState(sessionId: string): HandshakeSnapshot {
    return (
      this.sessions.get(sessionId) ?? {
        state: 'IDLE',
        lastHandshakeMs: null,
        rxBytes: 0,
        txBytes: 0,
      }
    );
  }

  public activeSessionCount(): number {
    return this.sessions.size;
  }
}
