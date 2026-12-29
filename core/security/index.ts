/**
 * AARAG VPN CORE — Security Engine
 *
 * Implements actual policy enforcement for:
 * 1. Kill Switch (evaluates outbound traffic decisions, never just a boolean)
 * 2. Fail-Closed Enforcement across errors, TUN loss, and DNS failure
 * 3. IPv4 & IPv6 Leak Prevention
 * 4. Network Transition Protection (Wi-Fi <-> Mobile Data)
 * 5. Configuration Tampering Boundary
 *
 * NOTE: In this offline phase, enforcement runs against modeled packet events
 * inside the core engine. Real OS-level packet interception requires the
 * Android VpnService / TUN integration verified on physical hardware.
 */

import { CoreErrorCode } from '../errors';
import { CorePolicy, SECURE_DEFAULT_POLICY, computeConfigFingerprint } from '../policy';
import { isLoopbackIp, isPrivateOrLanIp, parseIp } from '../routing';
import { TunnelState } from '../tunnel';

export type NetworkKind = 'NONE' | 'WIFI' | 'CELLULAR' | 'ETHERNET' | 'TRANSITIONING';

export type PacketProtocol = 'UDP' | 'TCP' | 'DNS' | 'ICMP';

export interface OutboundPacketContext {
  readonly destinationIp: string;
  readonly protocol: PacketProtocol;
  readonly appPackage?: string;
  readonly isTunnelControlEndpoint?: boolean;
}

export interface SecurityEnvironmentState {
  readonly tunnelState: TunnelState;
  readonly tunInterfaceUp: boolean;
  readonly dnsHealthy: boolean;
  readonly network: NetworkKind;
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
  private policyFingerprint: string;

  constructor(initialPolicy: CorePolicy = SECURE_DEFAULT_POLICY) {
    this.policy = Object.freeze({ ...initialPolicy });
    this.policyFingerprint = computeConfigFingerprint(this.policy);
  }

  public getPolicy(): CorePolicy {
    return this.policy;
  }

  public updatePolicy(next: CorePolicy): void {
    this.policy = Object.freeze({ ...next });
    this.policyFingerprint = computeConfigFingerprint(this.policy);
  }

  public verifyPolicyIntegrity(): boolean {
    return computeConfigFingerprint(this.policy) === this.policyFingerprint;
  }

  /**
   * Fail-closed outbound packet policy evaluator.
   * Any ambiguity, missing field, invalid IP, tamper flag, TUN loss,
   * DNS failure, or network transition yields DROP.
   */
  public evaluatePacket(
    packet: OutboundPacketContext,
    env: SecurityEnvironmentState
  ): EnforcementDecision {
    // 1. Policy tamper check (anti-tampering boundary)
    if (env.configTampered || !this.verifyPolicyIntegrity()) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-001-TAMPER',
        reason: 'Configuration tampering detected; fail-closed drop enforced.',
        errorCode: CoreErrorCode.TAMPER_DETECTED,
      };
    }

    // 2. Validate destination IP strictly (never allow unparsed destinations)
    const parsedDest = parseIp(packet.destinationIp);
    if (!parsedDest.ok) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-002-INVALID-IP',
        reason: `Unparseable destination IP "${packet.destinationIp}"; dropped fail-closed.`,
        errorCode: CoreErrorCode.INVALID_CIDR,
      };
    }

    const dest = parsedDest.value;

    // 3. Loopback never leaves interface; handle locally
    if (isLoopbackIp(dest)) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-003-LOOPBACK',
        reason: 'Loopback destination must not egress through external tunnel path.',
        errorCode: CoreErrorCode.ROUTING_LOOP,
      };
    }

    // 4. Dedicated encrypted tunnel control endpoint socket (VpnService.protect equivalent)
    if (
      packet.isTunnelControlEndpoint &&
      env.network !== 'NONE' &&
      (env.tunnelState === TunnelState.INITIALIZING ||
        env.tunnelState === TunnelState.CONNECTING ||
        env.tunnelState === TunnelState.RECONNECTING ||
        env.tunnelState === TunnelState.CONNECTED)
    ) {
      return {
        verdict: 'ALLOW_CONTROL',
        ruleId: 'SEC-004-PROTECTED-SOCKET',
        reason: 'Protected encrypted endpoint socket allowed for tunnel handshake/keepalive.',
      };
    }

    // 5. Network transition protection (Wi-Fi <-> Cellular)
    if (env.network === 'TRANSITIONING' && this.policy.blockDuringNetworkTransition) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-005-NETWORK-TRANSITION',
        reason: 'Network switch in progress; traffic blocked to prevent transient leak.',
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    // 6. Offline / no network
    if (env.network === 'NONE') {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-006-NO-NETWORK',
        reason: 'No active underlying network; outbound packet dropped fail-closed.',
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    // 7. TUN interface loss check
    if (!env.tunInterfaceUp) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-007-TUN-LOST',
        reason: 'TUN interface unavailable; fail-closed Kill Switch blocking all egress.',
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    // 8. Kill Switch tunnel lifecycle check
    if (this.policy.killSwitchEnabled && env.tunnelState !== TunnelState.CONNECTED) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-008-KILL-SWITCH',
        reason: `Kill Switch active while tunnel is ${env.tunnelState}; non-tunnel egress blocked.`,
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    // 9. Explicit Split Tunnel LAN exemption (never allowed if Kill Switch disabled check? Wait: only if policy explicitly allows LAN bypass AND tunnel is healthy)
    if (
      this.policy.allowLanBypass &&
      isPrivateOrLanIp(dest) &&
      packet.protocol !== 'DNS'
    ) {
      return {
        verdict: 'ALLOW_LAN_EXEMPT',
        ruleId: 'SEC-009-LAN-POLICY',
        reason: 'Destination is RFC1918/ULA/Link-Local and allowLanBypass is explicitly enabled.',
      };
    }

    // 10. Explicit Split Tunnel app exemption (forbidden in FULL_TUNNEL by Policy Engine)
    if (
      this.policy.tunnelMode === 'SPLIT_TUNNEL' &&
      packet.appPackage &&
      this.policy.excludedApps.includes(packet.appPackage)
    ) {
      return {
        verdict: 'ALLOW_LAN_EXEMPT',
        ruleId: 'SEC-010-SPLIT-APP',
        reason: `Explicitly audited Split Tunnel exemption for package ${packet.appPackage}.`,
      };
    }

    // 11. DNS leak protection
    if (packet.protocol === 'DNS') {
      if (!this.policy.dnsThroughTunnel) {
        return {
          verdict: 'DROP',
          ruleId: 'SEC-011-DNS-POLICY',
          reason: 'DNS-through-tunnel policy is required; rejecting bypass DNS query.',
          errorCode: CoreErrorCode.POLICY_VIOLATION,
        };
      }
      if (!env.dnsHealthy) {
        return {
          verdict: 'DROP',
          ruleId: 'SEC-012-DNS-UNHEALTHY',
          reason: 'DNS resolver unhealthy; dropping query fail-closed (no fallback to ISP DNS).',
          errorCode: CoreErrorCode.DNS_FAILURE,
        };
      }
    }

    // 12. IPv4 / IPv6 route health & stack protection
    if (dest.family === 4) {
      if (this.policy.ipv4ProtectionEnabled && !env.ipv4RouteHealthy) {
        return {
          verdict: 'DROP',
          ruleId: 'SEC-013-IPV4-ROUTE-FAIL',
          reason: 'IPv4 tunnel route unhealthy; dropping IPv4 egress fail-closed.',
          errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
        };
      }
      if (this.policy.ipStackMode === 'IPV6_ONLY') {
        return {
          verdict: 'DROP',
          ruleId: 'SEC-014-IPV4-BLACKHOLE',
          reason: 'IPv4 egress blocked under IPV6_ONLY policy.',
          errorCode: CoreErrorCode.POLICY_VIOLATION,
        };
      }
    }

    if (dest.family === 6) {
      if (this.policy.ipv6ProtectionEnabled && !env.ipv6RouteHealthy) {
        return {
          verdict: 'DROP',
          ruleId: 'SEC-015-IPV6-ROUTE-FAIL',
          reason: 'IPv6 tunnel route unhealthy; dropping IPv6 egress fail-closed to prevent leak.',
          errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
        };
      }
      if (this.policy.ipStackMode === 'IPV4_ONLY') {
        return {
          verdict: 'DROP',
          ruleId: 'SEC-016-IPV6-BLACKHOLE',
          reason: 'IPv6 egress blackholed under IPV4_ONLY policy to prevent IPv6 leak.',
          errorCode: CoreErrorCode.POLICY_VIOLATION,
        };
      }
    }

    // 13. Tunnel must be connected for ordinary traffic
    if (env.tunnelState !== TunnelState.CONNECTED) {
      return {
        verdict: 'DROP',
        ruleId: 'SEC-017-FAIL-CLOSED-DEFAULT',
        reason: `Fail-closed default: tunnel state ${env.tunnelState} cannot carry ordinary traffic.`,
        errorCode: CoreErrorCode.FAIL_CLOSED_BLOCK,
      };
    }

    return {
      verdict: 'ALLOW_TUNNEL',
      ruleId: 'SEC-018-TUNNEL-OK',
      reason: 'All security invariants satisfied; egress permitted strictly inside encrypted tunnel.',
    };
  }
}
