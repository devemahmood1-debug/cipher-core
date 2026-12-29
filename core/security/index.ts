/**
 * CIPHER-CORE — Security Policy Engine (Default-Deny, Fail-Closed)
 *
 * Remediation guarantees:
 * 1. NO caller-controlled boolean (`isTunnelControlEndpoint`) can bypass
 *    security policy. Control-plane egress requires an unforgeable,
 *    endpoint-scoped, TTL-bound ControlEndpointToken minted by this engine.
 * 2. Every policy is strictly validated on BOTH construction and update.
 * 3. Active protections CANNOT be weakened (downgraded) silently during
 *    updatePolicy() without an explicit authorized downgrade audit record.
 * 4. Unsupported protocols, missing environment state, malformed IPs,
 *    network transitions, TUN loss, and DNS failures all yield DROP.
 * 5. NOTE: This engine evaluates modeled policy decisions in memory. It is
 *    NOT proof of OS-level packet interception until Android VpnService / TUN
 *    integration is implemented and verified on physical devices.
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../errors';
import { DiagnosticsEngine } from '../diagnostics';
import { CorePolicy, SECURE_DEFAULT_POLICY, validatePolicy } from '../policy';
import { isLoopbackIp, isPrivateOrLanIp, parseIp } from '../routing';
import { TunnelState } from '../tunnel';
import { NetworkLifecycleState } from '../network';

export type NetworkKind = 'NONE' | 'WIFI' | 'CELLULAR' | 'ETHERNET' | 'TRANSITIONING';

export type PacketProtocol = 'UDP' | 'TCP' | 'DNS' | 'ICMP';

const SUPPORTED_PROTOCOLS: ReadonlySet<string> = new Set(['UDP', 'TCP', 'DNS', 'ICMP']);

export interface ControlEndpointToken {
  readonly endpointIp: string;
  readonly port: number;
  readonly expiresAtMs: number;
  // Unforgeable internal brand symbol
  readonly __cipherControlTokenId: string;
}

export interface OutboundPacketContext {
  readonly destinationIp: string;
  readonly destinationPort?: number;
  readonly protocol: string;
  readonly appPackage?: string;
  readonly controlToken?: ControlEndpointToken;
}

export interface SecurityEnvironmentState {
  readonly tunnelState: TunnelState;
  readonly tunInterfaceUp: boolean;
  readonly dnsHealthy: boolean;
  readonly network: NetworkKind;
  readonly networkLifecycle?: NetworkLifecycleState;
  readonly configTampered: boolean;
  readonly ipv4RouteHealthy: boolean;
  readonly ipv6RouteHealthy: boolean;
}

export interface EnforcementDecision {
  readonly verdict: 'ALLOW_TUNNEL' | 'ALLOW_LAN_EXEMPT' | 'ALLOW_CONTROL' | 'DROP';
  readonly ruleId: string;
  readonly reason: string;
  readonly errorCode?: CoreErrorCode;
}

export interface PolicyUpdateAuth {
  readonly authorizedDowngrade: boolean;
  readonly reason: string;
}

interface InternalTokenRecord {
  readonly tokenId: string;
  readonly normalizedIp: string;
  readonly port: number;
  readonly expiresAtMs: number;
  revoked: boolean;
}

export class SecurityEngine {
  private policy: CorePolicy;
  private readonly diagnostics: DiagnosticsEngine;
  private readonly issuedTokens = new Map<string, InternalTokenRecord>();
  private readonly maxIssuedTokens = 16;
  private readonly clock: () => number;

  constructor(
    initialPolicy: CorePolicy = SECURE_DEFAULT_POLICY,
    options?: { diagnostics?: DiagnosticsEngine; clock?: () => number }
  ) {
    const validated = validatePolicy(initialPolicy);
    if (!validated.ok) {
      throw validated.error;
    }
    this.policy = validated.value;
    this.diagnostics = options?.diagnostics ?? new DiagnosticsEngine();
    this.clock = options?.clock ?? (() => Date.now());
  }

  public getPolicy(): CorePolicy {
    return this.policy;
  }

  /**
   * Validates and updates policy. Rejects malformed policies AND rejects any
   * weakening change (downgrade) unless explicitly authorized and audited.
   */
  public updatePolicy(next: unknown, auth?: PolicyUpdateAuth): Result<CorePolicy> {
    const validated = validatePolicy(next);
    if (!validated.ok) {
      return validated;
    }

    const candidate = validated.value;
    const downgrades = this.detectDowngrades(this.policy, candidate);

    if (downgrades.length > 0) {
      if (!auth?.authorizedDowngrade || !auth.reason?.trim()) {
        this.diagnostics.log(
          'SECURITY',
          'SecurityEngine',
          `Blocked unauthorized policy downgrade: ${downgrades.join(', ')}`
        );
        return err(
          new CoreError(
            CoreErrorCode.POLICY_DOWNGRADE_DENIED,
            `Policy downgrade rejected without explicit authorization: ${downgrades.join(', ')}.`
          )
        );
      }

      this.diagnostics.log(
        'SECURITY',
        'SecurityEngine',
        `Authorized policy downgrade applied: ${downgrades.join(', ')}`,
        { reason: auth.reason }
      );
    }

    this.policy = candidate;
    return ok(this.policy);
  }

  /**
   * Mints a narrow, expiring control-plane socket exemption token scoped to
   * a single validated server endpoint IP and port.
   */
  public issueControlEndpointToken(
    endpointIp: string,
    port: number,
    ttlMs = 30_000
  ): Result<ControlEndpointToken> {
    const parsed = parseIp(endpointIp);
    if (!parsed.ok) {
      return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, 'Invalid control endpoint IP.'));
    }
    if (isLoopbackIp(parsed.value)) {
      return err(
        new CoreError(CoreErrorCode.ROUTING_LOOP, 'Loopback control endpoint token forbidden.')
      );
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return err(new CoreError(CoreErrorCode.INVALID_ENDPOINT, 'Invalid control endpoint port.'));
    }
    if (!Number.isFinite(ttlMs) || ttlMs < 100 || ttlMs > 300_000) {
      return err(new CoreError(CoreErrorCode.INVALID_CONFIG, 'Control token TTL must be 100..300000ms.'));
    }

    // Bound token map size
    this.pruneExpiredTokens();
    if (this.issuedTokens.size >= this.maxIssuedTokens) {
      const oldestKey = this.issuedTokens.keys().next().value;
      if (oldestKey) this.issuedTokens.delete(oldestKey);
    }

    const tokenId = this.generateTokenId();
    const expiresAtMs = this.clock() + ttlMs;
    const record: InternalTokenRecord = {
      tokenId,
      normalizedIp: parsed.value.normalized,
      port,
      expiresAtMs,
      revoked: false,
    };
    this.issuedTokens.set(tokenId, record);

    return ok(
      Object.freeze({
        endpointIp: parsed.value.normalized,
        port,
        expiresAtMs,
        __cipherControlTokenId: tokenId,
      })
    );
  }

  public revokeAllControlTokens(): void {
    for (const record of this.issuedTokens.values()) {
      record.revoked = true;
    }
    this.issuedTokens.clear();
  }

  /**
   * Deterministic default-deny packet policy evaluator.
   */
  public evaluatePacket(
    packet: OutboundPacketContext | null | undefined,
    env: SecurityEnvironmentState | null | undefined
  ): EnforcementDecision {
    // 1. Missing required security context -> fail closed
    if (!packet || !env) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-000-MISSING-CONTEXT',
        reason: 'Missing packet or security environment state; default-deny DROP enforced.',
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    // 2. Tamper boundary
    if (env.configTampered !== false) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-001-TAMPER',
        reason: 'Configuration tampering flagged; fail-closed DROP enforced.',
        errorCode: CoreErrorCode.TAMPER_DETECTED,
      };
    }

    // 3. Validate destination IP strictly
    const parsedDest = parseIp(packet.destinationIp);
    if (!parsedDest.ok) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-002-INVALID-IP',
        reason: `Malformed destination IP "${String(packet.destinationIp)}"; dropped fail-closed.`,
        errorCode: CoreErrorCode.INVALID_CIDR,
      };
    }
    const dest = parsedDest.value;

    // 4. Unsupported protocol -> default-deny DROP (never silently pass)
    if (!SUPPORTED_PROTOCOLS.has(packet.protocol)) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-003-UNSUPPORTED-PROTO',
        reason: `Unsupported protocol "${String(packet.protocol)}"; denied by default policy.`,
        errorCode: CoreErrorCode.POLICY_VIOLATION,
      };
    }

    // 5. Loopback egress blocked
    if (isLoopbackIp(dest)) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-004-LOOPBACK',
        reason: 'Loopback destination must not egress through tunnel path.',
        errorCode: CoreErrorCode.ROUTING_LOOP,
      };
    }

    // 6. Narrowly scoped, unforgeable control-plane endpoint exception
    if (packet.controlToken !== undefined) {
      const check = this.verifyControlToken(packet.controlToken, dest.normalized, packet.destinationPort);
      if (!check.ok) {
        return {
          verdict: 'DROP',
          ruleId: 'SEC-005-CONTROL-DENIED',
          reason: check.error.message,
          errorCode: check.error.code,
        };
      }
      if (
        env.network !== 'NONE' &&
        (env.tunnelState === TunnelState.PREPARING ||
          env.tunnelState === TunnelState.CONNECTING ||
          env.tunnelState === TunnelState.HANDSHAKING ||
          env.tunnelState === TunnelState.RECONNECTING ||
          env.tunnelState === TunnelState.CONNECTED)
      ) {
        return {
          verdict: 'ALLOW_CONTROL',
          ruleId: 'SEC-006-VERIFIED-CONTROL-SOCKET',
          reason: `Verified endpoint-scoped token allows encrypted control socket to ${dest.normalized}:${packet.destinationPort}.`,
        };
      }
      return {
        verdict: 'DROP',
        ruleId: 'SEC-005-CONTROL-DENIED',
        reason: `Control socket denied while tunnel is ${env.tunnelState} or network is NONE.`,
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    // 7. Network transition / revalidation protection
    const isTransitioning =
      env.network === 'TRANSITIONING' ||
      env.networkLifecycle === 'TRANSITIONING' ||
      env.networkLifecycle === 'REVALIDATING' ||
      env.networkLifecycle === 'UNAVAILABLE';

    if (isTransitioning && this.policy.blockDuringNetworkTransition) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-007-NETWORK-TRANSITION',
        reason: 'Network transitioning or awaiting backend revalidation; traffic blocked.',
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    // 8. Offline / no network
    if (env.network === 'NONE') {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-008-NO-NETWORK',
        reason: 'No active underlying network; egress dropped fail-closed.',
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    // 9. TUN interface loss
    if (env.tunInterfaceUp !== true) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-009-TUN-LOST',
        reason: 'TUN interface unavailable; fail-closed Kill Switch blocking all egress.',
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    // 10. Kill Switch state check
    if (this.policy.killSwitchEnabled && env.tunnelState !== TunnelState.CONNECTED) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-010-KILL-SWITCH',
        reason: `Kill Switch active while tunnel is ${env.tunnelState}; non-tunnel egress blocked.`,
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    // 11. Default tunnel state check
    if (env.tunnelState !== TunnelState.CONNECTED) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-011-FAIL-CLOSED-DEFAULT',
        reason: `Default-deny: tunnel state ${env.tunnelState} cannot carry ordinary traffic.`,
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    // 12. DNS leak protection
    if (packet.protocol === 'DNS') {
      if (!this.policy.dnsThroughTunnel) {
        return {
          verdict: 'DROP',
          ruleId: 'SEC-012-DNS-POLICY',
          reason: 'DNS-through-tunnel required; bypass query blocked.',
          errorCode: CoreErrorCode.POLICY_VIOLATION,
        };
      }
      if (env.dnsHealthy !== true) {
        return {
          verdict: 'DROP',
          ruleId: 'SEC-013-DNS-UNHEALTHY',
          reason: 'DNS resolver unhealthy; dropping query fail-closed (no ISP fallback).',
          errorCode: CoreErrorCode.DNS_FAILURE,
        };
      }
    }

    // 13. IPv4 / IPv6 route health & stack protection (checked BEFORE any exemption)
    if (dest.family === 4) {
      if (this.policy.ipStackMode === 'IPV6_ONLY') {
        return {
          verdict: 'DROP',
          ruleId: 'SEC-014-IPV4-BLACKHOLE',
          reason: 'IPv4 egress blocked under IPV6_ONLY policy.',
          errorCode: CoreErrorCode.POLICY_VIOLATION,
        };
      }
      if (this.policy.ipv4ProtectionEnabled && env.ipv4RouteHealthy !== true) {
        return {
          verdict: 'DROP',
          ruleId: 'SEC-015-IPV4-ROUTE-FAIL',
          reason: 'IPv4 tunnel route unhealthy; dropping IPv4 egress fail-closed.',
          errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
        };
      }
    }

    if (dest.family === 6) {
      if (this.policy.ipStackMode === 'IPV4_ONLY') {
        return {
          verdict: 'DROP',
          ruleId: 'SEC-016-IPV6-BLACKHOLE',
          reason: 'IPv6 egress blackholed under IPV4_ONLY policy to prevent leak.',
          errorCode: CoreErrorCode.POLICY_VIOLATION,
        };
      }
      if (this.policy.ipv6ProtectionEnabled && env.ipv6RouteHealthy !== true) {
        return {
          verdict: 'DROP',
          ruleId: 'SEC-017-IPV6-ROUTE-FAIL',
          reason: 'IPv6 tunnel route unhealthy; dropping IPv6 egress fail-closed.',
          errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
        };
      }
    }

    // 14. Audited Split Tunnel LAN exemption (never applies to DNS)
    if (this.policy.allowLanBypass && isPrivateOrLanIp(dest) && packet.protocol !== 'DNS') {
      return {
        verdict: 'ALLOW_LAN_EXEMPT',
        ruleId: 'SEC-018-LAN-POLICY',
        reason: 'Explicitly authorized LAN bypass on healthy tunnel state.',
      };
    }

    // 15. Audited Split Tunnel app exemption (forbidden in FULL_TUNNEL by Policy Engine)
    if (
      this.policy.tunnelMode === 'SPLIT_TUNNEL' &&
      packet.appPackage &&
      this.policy.excludedApps.includes(packet.appPackage)
    ) {
      return {
        verdict: 'ALLOW_LAN_EXEMPT',
        ruleId: 'SEC-019-SPLIT-APP',
        reason: `Explicitly audited Split Tunnel exemption for ${packet.appPackage}.`,
      };
    }

    return {
      verdict: 'ALLOW_TUNNEL',
      ruleId: 'SEC-020-TUNNEL-OK',
      reason: 'All security invariants satisfied; egress permitted strictly inside tunnel.',
    };
  }

  private verifyControlToken(
    token: ControlEndpointToken,
    normalizedDestIp: string,
    destPort: number | undefined
  ): Result<void> {
    if (!token || typeof token !== 'object' || typeof token.__cipherControlTokenId !== 'string') {
      return err(
        new CoreError(
          CoreErrorCode.CONTROL_EXCEPTION_DENIED,
          'Forged or malformed control endpoint token rejected.'
        )
      );
    }

    const record = this.issuedTokens.get(token.__cipherControlTokenId);
    if (!record || record.revoked) {
      return err(
        new CoreError(
          CoreErrorCode.CONTROL_EXCEPTION_DENIED,
          'Control endpoint token unknown or revoked.'
        )
      );
    }
    if (this.clock() > record.expiresAtMs) {
      this.issuedTokens.delete(record.tokenId);
      return err(
        new CoreError(
          CoreErrorCode.CONTROL_EXCEPTION_DENIED,
          'Control endpoint token expired.'
        )
      );
    }
    if (record.normalizedIp !== normalizedDestIp || record.port !== destPort) {
      return err(
        new CoreError(
          CoreErrorCode.CONTROL_EXCEPTION_DENIED,
          'Control endpoint token destination/port mismatch; possible bypass attempt.'
        )
      );
    }
    return ok(undefined);
  }

  private detectDowngrades(prev: CorePolicy, next: CorePolicy): string[] {
    const out: string[] = [];
    if (prev.killSwitchEnabled && !next.killSwitchEnabled) out.push('killSwitchEnabled:true->false');
    if (prev.ipv4ProtectionEnabled && !next.ipv4ProtectionEnabled) out.push('ipv4ProtectionEnabled:true->false');
    if (prev.ipv6ProtectionEnabled && !next.ipv6ProtectionEnabled) out.push('ipv6ProtectionEnabled:true->false');
    if (prev.dnsThroughTunnel && !next.dnsThroughTunnel) out.push('dnsThroughTunnel:true->false');
    if (prev.blockDuringNetworkTransition && !next.blockDuringNetworkTransition) out.push('blockDuringNetworkTransition:true->false');
    if (!prev.allowLanBypass && next.allowLanBypass) out.push('allowLanBypass:false->true');
    if (prev.tunnelMode === 'FULL_TUNNEL' && next.tunnelMode === 'SPLIT_TUNNEL') out.push('tunnelMode:FULL->SPLIT');
    return out;
  }

  private pruneExpiredTokens(): void {
    const now = this.clock();
    for (const [id, rec] of this.issuedTokens.entries()) {
      if (rec.revoked || now > rec.expiresAtMs) {
        this.issuedTokens.delete(id);
      }
    }
  }

  private generateTokenId(): string {
    const bytes = new Uint8Array(16);
    if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== 'function') {
      throw new CoreError(
        CoreErrorCode.CRYPTO_UNAVAILABLE,
        'CSPRNG unavailable; refusing to mint control token.'
      );
    }
    globalThis.crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }
}
