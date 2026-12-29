/**
 * AARAG VPN CORE — Reproducible Offline Benchmark Suite
 * Run with: npx tsx benchmarks/core.bench.ts
 */

import { performance } from 'node:perf_hooks';
import {
  ResourceManager,
  RoutingEngine,
  SecurityEngine,
  TunnelEngine,
  TunnelState,
  parseCidr,
  redactString,
} from '../core';

function bench(name: string, iterations: number, fn: () => void): { name: string; iterations: number; totalMs: number; opsPerSec: number } {
  // Warmup
  for (let i = 0; i < Math.min(50, iterations); i += 1) fn();
  const start = performance.now();
  for (let i = 0; i < iterations; i += 1) fn();
  const totalMs = performance.now() - start;
  return {
    name,
    iterations,
    totalMs: Number(totalMs.toFixed(2)),
    opsPerSec: Math.round((iterations / Math.max(totalMs, 0.01)) * 1000),
  };
}

const sec = new SecurityEngine();
const routing = new RoutingEngine();
const resMgr = new ResourceManager();
const fsm = new TunnelEngine({ resources: resMgr });

const results = [
  bench('SecurityEngine.evaluatePacket (fail-closed healthy)', 10_000, () => {
    sec.evaluatePacket(
      { destinationIp: '203.0.113.10', protocol: 'TCP' },
      {
        tunnelState: TunnelState.CONNECTED,
        tunInterfaceUp: true,
        dnsHealthy: true,
        network: 'WIFI',
        configTampered: false,
        ipv4RouteHealthy: true,
        ipv6RouteHealthy: true,
      }
    );
  }),
  bench('RoutingEngine.parseCidr (IPv6 BigInt)', 10_000, () => {
    parseCidr('2001:db8:abcd::/48');
  }),
  bench('RoutingEngine.buildPlan (Dual-Stack Full Tunnel)', 5_000, () => {
    routing.buildPlan({
      mode: 'FULL_TUNNEL',
      ipStackMode: 'DUAL_STACK',
      allowedCidrs: ['0.0.0.0/0', '::/0'],
      excludedCidrs: [],
      excludedApps: [],
      allowLanBypass: false,
    });
  }),
  bench('TunnelEngine full 4-state cycle', 2_000, () => {
    fsm.transition(TunnelState.INITIALIZING, 'b');
    fsm.transition(TunnelState.CONNECTING, 'b');
    fsm.transition(TunnelState.CONNECTED, 'b');
    fsm.transition(TunnelState.STOPPING, 'b');
    fsm.transition(TunnelState.DISCONNECTED, 'b');
  }),
  bench('redactString (mixed secret scrubbing)', 10_000, () => {
    redactString('err privateKey=ZGVhZGJlZWZkZWFkYmVlZmRlYWRiZWVmZGVhZGJlZXY= ok');
  }),
];

console.log(JSON.stringify({ heapUsedMb: Number((process.memoryUsage().heapUsed / 1024 / 1024).toFixed(2)), results }, null, 2));
