/**
 * CIPHER-CORE — Reproducible Offline Benchmark Suite
 * Run with: npx tsx benchmarks/core.bench.ts
 *
 * NOTE: Measures in-memory policy/parser/redactor/crypto overhead ONLY.
 * Does NOT measure VPN packet throughput, kernel TUN latency, or mobile battery.
 */

import { performance } from 'node:perf_hooks';
import {
  ResourceManager,
  RoutingEngine,
  SecurityEngine,
  TunnelEngine,
  TunnelState,
  generateEd25519TestKeyPair,
  parseCidr,
  redactString,
  sha256Hex,
  signEd25519Payload,
  verifyEd25519Signature,
} from '../core';

function bench(
  name: string,
  iterations: number,
  fn: () => void
): { name: string; iterations: number; totalMs: number; opsPerSec: number } {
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

async function benchAsync(
  name: string,
  iterations: number,
  fn: () => Promise<void>
): Promise<{ name: string; iterations: number; totalMs: number; opsPerSec: number }> {
  for (let i = 0; i < Math.min(10, iterations); i += 1) await fn();
  const start = performance.now();
  for (let i = 0; i < iterations; i += 1) await fn();
  const totalMs = performance.now() - start;
  return {
    name,
    iterations,
    totalMs: Number(totalMs.toFixed(2)),
    opsPerSec: Math.round((iterations / Math.max(totalMs, 0.01)) * 1000),
  };
}

async function main() {
  const sec = new SecurityEngine();
  const routing = new RoutingEngine();
  const resMgr = new ResourceManager();
  const fsm = new TunnelEngine({ resources: resMgr, allowSimulatedBackend: true });

  const results = [
    bench('SecurityEngine.evaluatePacket (fail-closed healthy)', 10_000, () => {
      sec.evaluatePacket(
        { destinationIp: '203.0.113.10', protocol: 'TCP' },
        {
          tunnelState: TunnelState.CONNECTED,
          tunInterfaceUp: true,
          dnsHealthy: true,
          network: 'WIFI',
          networkLifecycle: 'ACTIVE',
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
    bench('TunnelEngine 9-state gated cycle (no bypass)', 2_000, () => {
      fsm.transition(TunnelState.PREPARING, 'b');
      fsm.transition(TunnelState.CONNECTING, 'b');
      fsm.transition(TunnelState.HANDSHAKING, 'b');
      fsm.transition(TunnelState.DISCONNECTING, 'b');
      fsm.transition(TunnelState.DISCONNECTED, 'b');
    }),
    bench('redactString (mixed secret scrubbing)', 10_000, () => {
      redactString('err privateKey=ZGVhZGJlZWZkZWFkYmVlZmRlYWRiZWVmZGVhZGJlZXY= ok');
    }),
    await benchAsync('WebCrypto sha256Hex (canonical payload)', 1_000, async () => {
      await sha256Hex('{"serverId":"ch-zrh-01","endpoint":"203.0.113.10:51820"}');
    }),
  ];

  const kp = await generateEd25519TestKeyPair();
  if (kp.ok) {
    const sig = await signEd25519Payload('bench-payload', kp.value.privateKey);
    if (sig.ok) {
      results.push(
        await benchAsync('WebCrypto Ed25519 verify', 200, async () => {
          await verifyEd25519Signature('bench-payload', sig.value, kp.value.publicKeySpkiBase64);
        })
      );
    }
  }

  console.log(
    JSON.stringify(
      {
        scope: 'IN_MEMORY_OFFLINE_ONLY',
        nodeVersion: process.version,
        heapUsedMb: Number((process.memoryUsage().heapUsed / 1024 / 1024).toFixed(2)),
        results,
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
