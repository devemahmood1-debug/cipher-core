/**
 * AARAG VPN CORE — Routing Engine
 *
 * Implements strict IPv4 and IPv6 CIDR parsing (using BigInt for exact 128-bit
 * arithmetic), overlap/conflict detection, routing-loop prevention, Full Tunnel
 * default policy, explicit Split Tunneling, and LAN bypass rules.
 */

import { CoreError, CoreErrorCode, Result, err, ok } from '../errors.js';
import { IpStackMode, TunnelMode } from '../policy/index.js';

export type IpFamily = 4 | 6;

export interface ParsedIp {
  readonly family: IpFamily;
  readonly raw: string;
  readonly value: bigint;
  readonly normalized: string;
}

export interface ParsedCidr {
  readonly family: IpFamily;
  readonly prefix: number;
  readonly network: bigint;
  readonly broadcast: bigint;
  readonly normalized: string;
  readonly raw: string;
}

export interface RouteEntry {
  readonly cidr: ParsedCidr;
  readonly target: 'TUNNEL' | 'EXCLUDE' | 'BLACKHOLE';
  readonly reason: string;
}

export interface RoutingPlan {
  readonly mode: TunnelMode;
  readonly ipStackMode: IpStackMode;
  readonly allowLanBypass: boolean;
  readonly excludedApps: readonly string[];
  readonly routes: readonly RouteEntry[];
  readonly warnings: readonly string[];
  readonly isFullTunnelEnforced: boolean;
}

const IPV4_MAX = 0xffffffffn;
const IPV6_MAX = (1n << 128n) - 1n;

const IPV4_OCTET_REGEX = /^(0|[1-9][0-9]{0,2})$/;

export function parseIpv4(input: string): Result<ParsedIp> {
  if (typeof input !== 'string') {
    return err(new CoreError(CoreErrorCode.INVALID_CIDR, 'IPv4 address must be a string.'));
  }
  const trimmed = input.trim();
  if (trimmed !== input || trimmed.length === 0) {
    return err(
      new CoreError(CoreErrorCode.INVALID_CIDR, `Malformed IPv4 address (empty or whitespace): "${input}".`)
    );
  }
  const parts = trimmed.split('.');
  if (parts.length !== 4) {
    return err(new CoreError(CoreErrorCode.INVALID_CIDR, `Invalid IPv4 format: "${input}".`));
  }

  let value = 0n;
  const nums: number[] = [];
  for (const part of parts) {
    if (!IPV4_OCTET_REGEX.test(part)) {
      return err(new CoreError(CoreErrorCode.INVALID_CIDR, `Invalid IPv4 octet "${part}" in "${input}".`));
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      return err(new CoreError(CoreErrorCode.INVALID_CIDR, `IPv4 octet out of range "${part}" in "${input}".`));
    }
    nums.push(n);
    value = (value << 8n) | BigInt(n);
  }

  return ok({
    family: 4,
    raw: input,
    value,
    normalized: nums.join('.'),
  });
}

export function parseIpv6(input: string): Result<ParsedIp> {
  if (typeof input !== 'string') {
    return err(new CoreError(CoreErrorCode.INVALID_CIDR, 'IPv6 address must be a string.'));
  }
  const trimmed = input.trim();
  if (trimmed !== input || trimmed.length === 0 || trimmed.length > 45) {
    return err(new CoreError(CoreErrorCode.INVALID_CIDR, `Malformed IPv6 address: "${input}".`));
  }
  if (trimmed.includes('%')) {
    return err(
      new CoreError(CoreErrorCode.INVALID_CIDR, `IPv6 zone identifiers are rejected in core routes: "${input}".`)
    );
  }

  const doubleColonParts = trimmed.split('::');
  if (doubleColonParts.length > 2) {
    return err(new CoreError(CoreErrorCode.INVALID_CIDR, `Multiple "::" compressions in IPv6: "${input}".`));
  }

  const expandGroupList = (segment: string): string[] | null => {
    if (segment === '') return [];
    const tokens = segment.split(':');
    const out: string[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok.includes('.')) {
        // Embedded IPv4 only permitted as final token
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4(tok);
        if (!v4.ok) return null;
        const hi = Number((v4.value.value >> 16n) & 0xffffn).toString(16);
        const lo = Number(v4.value.value & 0xffffn).toString(16);
        out.push(hi, lo);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        out.push(tok.toLowerCase());
      }
    }
    return out;
  };

  let groups: string[];
  if (doubleColonParts.length === 2) {
    const left = expandGroupList(doubleColonParts[0]);
    const right = expandGroupList(doubleColonParts[1]);
    if (!left || !right) {
      return err(new CoreError(CoreErrorCode.INVALID_CIDR, `Invalid IPv6 hextet in "${input}".`));
    }
    const missing = 8 - (left.length + right.length);
    if (missing < 1) {
      return err(new CoreError(CoreErrorCode.INVALID_CIDR, `Invalid IPv6 compression length in "${input}".`));
    }
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    const all = expandGroupList(trimmed);
    if (!all || all.length !== 8) {
      return err(new CoreError(CoreErrorCode.INVALID_CIDR, `IPv6 address must have 8 groups: "${input}".`));
    }
    groups = all;
  }

  let value = 0n;
  for (const g of groups) {
    value = (value << 16n) | BigInt(parseInt(g, 16));
  }

  return ok({
    family: 6,
    raw: input,
    value,
    normalized: formatIpv6(value),
  });
}

export function parseIp(input: string): Result<ParsedIp> {
  if (typeof input !== 'string') {
    return err(new CoreError(CoreErrorCode.INVALID_CIDR, 'IP address must be a string.'));
  }
  if (input.includes(':')) {
    return parseIpv6(input);
  }
  return parseIpv4(input);
}

export function formatIpv4(value: bigint): string {
  return [
    Number((value >> 24n) & 0xffn),
    Number((value >> 16n) & 0xffn),
    Number((value >> 8n) & 0xffn),
    Number(value & 0xffn),
  ].join('.');
}

export function formatIpv6(value: bigint): string {
  const groups: string[] = [];
  for (let i = 7; i >= 0; i -= 1) {
    groups.push(Number((value >> BigInt(i * 16)) & 0xffffn).toString(16));
  }
  return groups.join(':');
}

export function parseCidr(input: string): Result<ParsedCidr> {
  if (typeof input !== 'string') {
    return err(new CoreError(CoreErrorCode.INVALID_CIDR, 'CIDR must be a string.'));
  }
  if (input.trim() !== input || input.length === 0) {
    return err(new CoreError(CoreErrorCode.INVALID_CIDR, `Malformed CIDR: "${input}".`));
  }

  const slashParts = input.split('/');
  if (slashParts.length !== 2) {
    return err(new CoreError(CoreErrorCode.INVALID_CIDR, `CIDR must contain exactly one "/": "${input}".`));
  }

  const [ipStr, prefixStr] = slashParts;
  if (!/^(0|[1-9][0-9]*)$/.test(prefixStr)) {
    return err(new CoreError(CoreErrorCode.INVALID_CIDR, `Invalid CIDR prefix length "${prefixStr}" in "${input}".`));
  }

  const parsedIp = parseIp(ipStr);
  if (!parsedIp.ok) {
    return parsedIp;
  }

  const { family, value } = parsedIp.value;
  const maxPrefix = family === 4 ? 32 : 128;
  const prefix = Number(prefixStr);
  if (prefix < 0 || prefix > maxPrefix) {
    return err(
      new CoreError(
        CoreErrorCode.INVALID_CIDR,
        `CIDR prefix /${prefix} out of range for IPv${family} (0..${maxPrefix}).`
      )
    );
  }

  const totalBits = BigInt(maxPrefix);
  const hostBits = totalBits - BigInt(prefix);
  const allOnes = family === 4 ? IPV4_MAX : IPV6_MAX;
  const hostMask = hostBits === totalBits ? allOnes : (1n << hostBits) - 1n;
  const netMask = allOnes ^ hostMask;

  const network = value & netMask;
  const broadcast = network | hostMask;
  const normalizedIp = family === 4 ? formatIpv4(network) : formatIpv6(network);

  return ok({
    family,
    prefix,
    network,
    broadcast,
    normalized: `${normalizedIp}/${prefix}`,
    raw: input,
  });
}

export function cidrsOverlap(a: ParsedCidr, b: ParsedCidr): boolean {
  if (a.family !== b.family) return false;
  return a.network <= b.broadcast && b.network <= a.broadcast;
}

export function cidrContainsIp(cidr: ParsedCidr, ip: ParsedIp): boolean {
  if (cidr.family !== ip.family) return false;
  return ip.value >= cidr.network && ip.value <= cidr.broadcast;
}

export function cidrContainsCidr(outer: ParsedCidr, inner: ParsedCidr): boolean {
  if (outer.family !== inner.family) return false;
  return inner.network >= outer.network && inner.broadcast <= outer.broadcast;
}

export function isDefaultRoute(cidr: ParsedCidr): boolean {
  return cidr.prefix === 0 && cidr.network === 0n;
}

export function isPrivateOrLanIp(ip: ParsedIp): boolean {
  if (ip.family === 4) {
    const lanCidrs = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16'];
    return lanCidrs.some((c) => {
      const parsed = parseCidr(c);
      return parsed.ok && cidrContainsIp(parsed.value, ip);
    });
  }
  const lan6Cidrs = ['fc00::/7', 'fe80::/10'];
  return lan6Cidrs.some((c) => {
    const parsed = parseCidr(c);
    return parsed.ok && cidrContainsIp(parsed.value, ip);
  });
}

export function isLoopbackIp(ip: ParsedIp): boolean {
  if (ip.family === 4) {
    const parsed = parseCidr('127.0.0.0/8');
    return parsed.ok && cidrContainsIp(parsed.value, ip);
  }
  return ip.value === 1n;
}

export interface RoutingEngineInput {
  readonly mode: TunnelMode;
  readonly ipStackMode: IpStackMode;
  readonly allowedCidrs: readonly string[];
  readonly excludedCidrs: readonly string[];
  readonly excludedApps: readonly string[];
  readonly allowLanBypass: boolean;
  readonly serverEndpointIp?: string;
}

export class RoutingEngine {
  /**
   * Builds and strictly validates a deterministic routing plan.
   * Rejects malformed CIDRs, conflicting/overlapping exclusions, routing loops,
   * duplicate apps, and accidental Full Tunnel bypasses.
   */
  public buildPlan(input: RoutingEngineInput): Result<RoutingPlan> {
    const warnings: string[] = [];
    const routes: RouteEntry[] = [];

    // 1. Validate excluded app identifiers & duplicates
    const seenApps = new Set<string>();
    const normalizedApps: string[] = [];
    for (const app of input.excludedApps) {
      if (typeof app !== 'string' || !/^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/.test(app)) {
        return err(
          new CoreError(CoreErrorCode.INVALID_CONFIG, `Invalid excluded app package: "${String(app)}".`)
        );
      }
      const key = app.toLowerCase();
      if (seenApps.has(key)) {
        return err(
          new CoreError(CoreErrorCode.ROUTE_CONFLICT, `Duplicate excluded app package: "${app}".`)
        );
      }
      seenApps.add(key);
      normalizedApps.push(app);
    }

    if (input.mode === 'FULL_TUNNEL' && normalizedApps.length > 0) {
      return err(
        new CoreError(
          CoreErrorCode.POLICY_VIOLATION,
          'Cannot exclude apps when tunnel mode is FULL_TUNNEL.'
        )
      );
    }

    if (input.mode === 'FULL_TUNNEL' && input.excludedCidrs.length > 0) {
      return err(
        new CoreError(
          CoreErrorCode.POLICY_VIOLATION,
          'Cannot exclude destination CIDRs in FULL_TUNNEL mode.'
        )
      );
    }

    // 2. Validate allowed CIDRs
    if (input.allowedCidrs.length === 0) {
      return err(
        new CoreError(
          CoreErrorCode.INVALID_CIDR,
          'allowedCidrs cannot be empty; default fail-closed requires explicit routes.'
        )
      );
    }

    const parsedAllowed: ParsedCidr[] = [];
    for (const raw of input.allowedCidrs) {
      const parsed = parseCidr(raw);
      if (!parsed.ok) return parsed;
      parsedAllowed.push(parsed.value);
    }

    // Reject duplicate exact allowed CIDRs
    for (let i = 0; i < parsedAllowed.length; i += 1) {
      for (let j = i + 1; j < parsedAllowed.length; j += 1) {
        if (
          parsedAllowed[i].family === parsedAllowed[j].family &&
          parsedAllowed[i].normalized === parsedAllowed[j].normalized
        ) {
          return err(
            new CoreError(
              CoreErrorCode.ROUTE_CONFLICT,
              `Duplicate route in allowedCidrs: ${parsedAllowed[i].normalized}.`
            )
          );
        }
        if (cidrsOverlap(parsedAllowed[i], parsedAllowed[j])) {
          return err(
            new CoreError(
              CoreErrorCode.ROUTE_CONFLICT,
              `Overlapping CIDRs in allowedCidrs: ${parsedAllowed[i].normalized} overlaps ${parsedAllowed[j].normalized}.`
            )
          );
        }
      }
    }

    // 3. Validate excluded CIDRs
    const parsedExcluded: ParsedCidr[] = [];
    for (const raw of input.excludedCidrs) {
      const parsed = parseCidr(raw);
      if (!parsed.ok) return parsed;
      if (isDefaultRoute(parsed.value)) {
        return err(
          new CoreError(
            CoreErrorCode.POLICY_VIOLATION,
            `Excluding default route ${parsed.value.normalized} would completely bypass the tunnel.`
          )
        );
      }
      parsedExcluded.push(parsed.value);
    }

    // Reject duplicate/overlapping exclusions
    for (let i = 0; i < parsedExcluded.length; i += 1) {
      for (let j = i + 1; j < parsedExcluded.length; j += 1) {
        if (cidrsOverlap(parsedExcluded[i], parsedExcluded[j])) {
          return err(
            new CoreError(
              CoreErrorCode.ROUTE_CONFLICT,
              `Overlapping excluded CIDRs: ${parsedExcluded[i].normalized} overlaps ${parsedExcluded[j].normalized}.`
            )
          );
        }
      }
    }

    // 4. Routing loop detection: server endpoint must NOT be routed back into non-default narrow tunnel loops
    let endpointIp: ParsedIp | null = null;
    if (input.serverEndpointIp) {
      const parsedEndpoint = parseIp(input.serverEndpointIp);
      if (!parsedEndpoint.ok) {
        return err(
          new CoreError(
            CoreErrorCode.INVALID_ENDPOINT,
            `Invalid serverEndpointIp for loop check: "${input.serverEndpointIp}".`
          )
        );
      }
      endpointIp = parsedEndpoint.value;
      if (isLoopbackIp(endpointIp)) {
        return err(
          new CoreError(
            CoreErrorCode.ROUTING_LOOP,
            `Server endpoint ${endpointIp.normalized} is loopback; rejected to prevent routing loop.`
          )
        );
      }
      // If a /32 (v4) or /128 (v6) explicitly matches the server endpoint inside tunnel without host exclusion
      for (const allowed of parsedAllowed) {
        const isHostRoute =
          (allowed.family === 4 && allowed.prefix === 32) ||
          (allowed.family === 6 && allowed.prefix === 128);
        if (isHostRoute && cidrContainsIp(allowed, endpointIp)) {
          return err(
            new CoreError(
              CoreErrorCode.ROUTING_LOOP,
              `Routing loop detected: host route ${allowed.normalized} captures VPN server endpoint.`
            )
          );
        }
      }
    }

    // 5. Enforce IP stack compatibility & prevent unrouted IPv6 leaks
    const hasV4Default = parsedAllowed.some((c) => c.family === 4 && isDefaultRoute(c));
    const hasV6Default = parsedAllowed.some((c) => c.family === 6 && isDefaultRoute(c));

    if (input.ipStackMode === 'IPV4_ONLY') {
      const v6InAllowed = parsedAllowed.some((c) => c.family === 6);
      if (v6InAllowed) {
        return err(
          new CoreError(
            CoreErrorCode.ROUTE_CONFLICT,
            'IPv6 routes supplied while ipStackMode is IPV4_ONLY.'
          )
        );
      }
      // Prevent IPv6 leak by blackholing ::/0
      const v6Default = parseCidr('::/0');
      if (v6Default.ok) {
        routes.push({
          cidr: v6Default.value,
          target: 'BLACKHOLE',
          reason: 'Prevent IPv6 leak in IPV4_ONLY mode',
        });
      }
    }

    if (input.ipStackMode === 'IPV6_ONLY') {
      const v4InAllowed = parsedAllowed.some((c) => c.family === 4);
      if (v4InAllowed) {
        return err(
          new CoreError(
            CoreErrorCode.ROUTE_CONFLICT,
            'IPv4 routes supplied while ipStackMode is IPV6_ONLY.'
          )
        );
      }
      const v4Default = parseCidr('0.0.0.0/0');
      if (v4Default.ok) {
        routes.push({
          cidr: v4Default.value,
          target: 'BLACKHOLE',
          reason: 'Prevent IPv4 leak in IPV6_ONLY mode',
        });
      }
    }

    if (input.mode === 'FULL_TUNNEL') {
      if (input.ipStackMode === 'DUAL_STACK' && (!hasV4Default || !hasV6Default)) {
        return err(
          new CoreError(
            CoreErrorCode.POLICY_VIOLATION,
            'FULL_TUNNEL DUAL_STACK requires both 0.0.0.0/0 and ::/0 in allowedCidrs.'
          )
        );
      }
      if (input.ipStackMode === 'IPV4_ONLY' && !hasV4Default) {
        return err(
          new CoreError(
            CoreErrorCode.POLICY_VIOLATION,
            'FULL_TUNNEL IPV4_ONLY requires 0.0.0.0/0 in allowedCidrs.'
          )
        );
      }
      if (input.ipStackMode === 'IPV6_ONLY' && !hasV6Default) {
        return err(
          new CoreError(
            CoreErrorCode.POLICY_VIOLATION,
            'FULL_TUNNEL IPV6_ONLY requires ::/0 in allowedCidrs.'
          )
        );
      }
    }

    if (input.mode === 'SPLIT_TUNNEL' && normalizedApps.length === 0 && parsedExcluded.length === 0) {
      warnings.push('SPLIT_TUNNEL mode active with zero explicit exclusions; behaves like Full Tunnel.');
    }

    for (const allowed of parsedAllowed) {
      routes.push({
        cidr: allowed,
        target: 'TUNNEL',
        reason: input.mode === 'FULL_TUNNEL' ? 'Full Tunnel enforced route' : 'Split Tunnel allowed route',
      });
    }

    for (const excluded of parsedExcluded) {
      routes.push({
        cidr: excluded,
        target: 'EXCLUDE',
        reason: 'Explicit Split Tunnel exclusion (audited)',
      });
    }

    if (input.allowLanBypass) {
      const lanCidrs =
        input.ipStackMode === 'IPV4_ONLY'
          ? ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']
          : input.ipStackMode === 'IPV6_ONLY'
            ? ['fc00::/7', 'fe80::/10']
            : ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7', 'fe80::/10'];

      for (const rawLan of lanCidrs) {
        const lan = parseCidr(rawLan);
        if (lan.ok) {
          routes.push({
            cidr: lan.value,
            target: 'EXCLUDE',
            reason: 'Explicit local network bypass policy',
          });
        }
      }
    }

    return ok(
      Object.freeze({
        mode: input.mode,
        ipStackMode: input.ipStackMode,
        allowLanBypass: input.allowLanBypass,
        excludedApps: Object.freeze(normalizedApps),
        routes: Object.freeze(routes),
        warnings: Object.freeze(warnings),
        isFullTunnelEnforced:
          input.mode === 'FULL_TUNNEL' &&
          !input.allowLanBypass &&
          normalizedApps.length === 0 &&
          parsedExcluded.length === 0,
      })
    );
  }
}
