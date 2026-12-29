/**
 * CIPHER-CORE — Security Policy Engine (Default-Deny, Fail-Closed)
 *
 * Security guarantees:
 * 1. No caller-supplied control-plane token or Boolean can bypass packet policy.
 * 2. Control-plane egress exemptions are intentionally DISABLED until a
 *    trusted native backend can bind them to an authenticated session.
 * 3. Every policy is strictly validated on construction and update.
 * 4. The public API rejects every detected downgrade; it accepts no
 *    caller-controlled authorization Boolean or reason string.
 * 5. Missing context, unsupported protocols, network transitions, TUN loss,
 *    DNS failures, and unhealthy routes fail closed.
 * 6. This is an in-memory policy model, NOT OS packet filtering or proof of a
 *    functioning Android VPN.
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

export interface OutboundPacketContext {
  readonly destinationIp: string;
  readonly destinationPort?: number;
  readonly protocol: string;
  readonly appPackage?: string;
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

export class SecurityEngine {
  private policy: CorePolicy;
  private readonly diagnostics: DiagnosticsEngine;

  constructor(
    initialPolicy: CorePolicy = SECURE_DEFAULT_POLICY,
    options?: { diagnostics?: DiagnosticsEngine }
  ) {
    const validated = validatePolicy(initialPolicy);
    if (!validated.ok) {
      throw validated.error;
    }
    this.policy = validated.value;
    this.diagnostics = options?.diagnostics ?? new DiagnosticsEngine();
  }

  public getPolicy(): CorePolicy {
    return this.policy;
  }

  /**
   * The public API is deliberately monotonic: it can preserve or strengthen
   * protection, but can NEVER authorize a downgrade. A future native control
   * plane must use a separate trusted capability boundary.
   */
  public updatePolicy(next: unknown): Result<CorePolicy> {
    const validated = validatePolicy(next);
    if (!validated.ok) return validated;

    const candidate = validated.value;
    const downgrades = this.detectDowngrades(this.policy, candidate);
    if (downgrades.length > 0) {
      this.diagnostics.log(
        'SECURITY',
        'SecurityEngine',
        `Blocked policy downgrade: ${downgrades.join(', ')}`
      );
      return err(
        new CoreError(
          CoreErrorCode.POLICY_DOWNGRADE_DENIED,
          `Policy downgrade rejected by the public API: ${downgrades.join(', ')}.`
        )
      );
    }

    this.policy = candidate;
    return ok(this.policy);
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

    // 6. Network transition / revalidation protection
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

    // 7. Offline / no network
    if (env.network === 'NONE') {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-008-NO-NETWORK',
        reason: 'No active underlying network; egress dropped fail-closed.',
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    // 8. TUN interface loss
    if (env.tunInterfaceUp !== true) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-009-TUN-LOST',
        reason: 'TUN interface unavailable; fail-closed Kill Switch blocking all egress.',
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    // 9. Kill Switch state check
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

  private detectDowngrades(prev: CorePolicy, next: CorePolicy): string[] {
    const out: string[] = [];
    if (prev.killSwitchEnabled && !next.killSwitchEnabled) out.push('killSwitchEnabled:true->false');
    if (prev.ipv4ProtectionEnabled && !next.ipv4ProtectionEnabled) out.push('ipv4ProtectionEnabled:true->false');
    if (prev.ipv6ProtectionEnabled && !next.ipv6ProtectionEnabled) out.push('ipv6ProtectionEnabled:true->false');
    if (prev.dnsThroughTunnel && !next.dnsThroughTunnel) out.push('dnsThroughTunnel:true->false');
    if (
      prev.dnsLeakMode === 'STRICT_DROP_ON_FAILURE' &&
      next.dnsLeakMode !== 'STRICT_DROP_ON_FAILURE'
    ) out.push('dnsLeakMode:STRICT_DROP_ON_FAILURE->BLOCK_NON_TUNNEL');
    if (prev.ipStackMode !== 'DUAL_STACK' && next.ipStackMode === 'DUAL_STACK') {
      out.push(`ipStackMode:${prev.ipStackMode}->DUAL_STACK`);
    }
    if (prev.blockDuringNetworkTransition && !next.blockDuringNetworkTransition) out.push('blockDuringNetworkTransition:true->false');
    if (!prev.allowLanBypass && next.allowLanBypass) out.push('allowLanBypass:false->true');
    if (prev.tunnelMode === 'FULL_TUNNEL' && next.tunnelMode === 'SPLIT_TUNNEL') out.push('tunnelMode:FULL->SPLIT');
    const addedExclusions = next.excludedApps.filter((app) => !prev.excludedApps.includes(app));
    if (addedExclusions.length > 0) out.push(`excludedApps:added:${addedExclusions.join(',')}`);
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
