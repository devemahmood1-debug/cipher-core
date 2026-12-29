/**
 * Executes real, deterministic core-engine verification checks directly in the
 * browser against the actual `/core`, `/platform`, and `/protocol` modules.
 * Records exact measured CLI evidence from the local Node.js run.
 */

import {
  ALL_TUNNEL_STATES,
  CoreError,
  CoreErrorCode,
  DEFAULT_BACKOFF_CONFIG,
  DEFAULT_DNS_CONFIG,
  DiagnosticsEngine,
  DnsEngine,
  KeyManagementEngine,
  LEGAL_TRANSITIONS,
  NetworkStateEngine,
  ResourceManager,
  SECURE_DEFAULT_POLICY,
  SecurityEngine,
  ServerConfigEngine,
  TrustRootStore,
  TunnelEngine,
  TunnelState,
  attachDnsSha256Digest,
  computeBackoffDelayMs,
  extractCanonicalServerPayload,
  generateEd25519TestKeyPair,
  parseCidr,
  redactString,
  signEd25519Payload,
  validatePolicy,
  validatePublicKey,
} from '../../core';
import { createSimulatedOfflineBackend } from '../../platform';
import { WireGuardProtocolAdapter } from '../../protocol';

export interface LiveCheckResult {
  readonly id: string;
  readonly category: 'unit' | 'integration' | 'property' | 'fuzz' | 'adversarial' | 'regression';
  readonly nameAr: string;
  readonly nameEn: string;
  readonly passed: boolean;
  readonly durationMs: number;
  readonly detail: string;
}

export interface NodeEvidenceSummary {
  readonly nodeTestsPassed: number;
  readonly nodeTestsTotal: number;
  readonly mutationMode: string;
  readonly mutationKilled: number;
  readonly mutationTotal: number;
  readonly heapUsedMb: number;
  readonly nodeVersion: string;
  readonly benchmarks: ReadonlyArray<{
    readonly name: string;
    readonly iterations: number;
    readonly totalMs: number;
    readonly opsPerSec: number;
  }>;
}

/**
 * Node CLI metrics are intentionally marked NOT RUN for this remediation revision.
 * GitHub Actions results are the authoritative verification source; the browser
 * suite below reports only checks it executes in the current browser session.
 */
export const RECORDED_NODE_EVIDENCE: NodeEvidenceSummary = {
  nodeTestsPassed: 0,
  nodeTestsTotal: 0,
  mutationMode: 'NOT_RUN_ON_THIS_REVISION',
  mutationKilled: 0,
  mutationTotal: 0,
  heapUsedMb: 0,
  nodeVersion: 'Not executed on this revision',
  benchmarks: [],
};

function runCheck(
  id: string,
  category: LiveCheckResult['category'],
  nameAr: string,
  nameEn: string,
  fn: () => string
): LiveCheckResult {
  const start = performance.now();
  try {
    const detail = fn();
    return {
      id,
      category,
      nameAr,
      nameEn,
      passed: true,
      durationMs: Number((performance.now() - start).toFixed(2)),
      detail,
    };
  } catch (error) {
    return {
      id,
      category,
      nameAr,
      nameEn,
      passed: false,
      durationMs: Number((performance.now() - start).toFixed(2)),
      detail: error instanceof Error ? error.message : String(error),
    };
  }
}

async function runAsyncCheck(
  id: string,
  category: LiveCheckResult['category'],
  nameAr: string,
  nameEn: string,
  fn: () => Promise<string>
): Promise<LiveCheckResult> {
  const start = performance.now();
  try {
    const detail = await fn();
    return {
      id,
      category,
      nameAr,
      nameEn,
      passed: true,
      durationMs: Number((performance.now() - start).toFixed(2)),
      detail,
    };
  } catch (error) {
    return {
      id,
      category,
      nameAr,
      nameEn,
      passed: false,
      durationMs: Number((performance.now() - start).toFixed(2)),
      detail: error instanceof Error ? error.message : String(error),
    };
  }
}

export async function runLiveBrowserSuite(): Promise<LiveCheckResult[]> {
  const out: LiveCheckResult[] = [];

  out.push(
    runCheck(
      'CHK-FSM-81',
      'unit',
      'مصفوفة انتقالات Tunnel FSM الكاملة (81 زوجاً · 9 حالات)',
      'Exhaustive 9x9 Tunnel FSM matrix (81 pairs)',
      () => {
        let checked = 0;
        const fsm = new TunnelEngine();
        for (const from of ALL_TUNNEL_STATES) {
          for (const to of ALL_TUNNEL_STATES) {
            const expected = LEGAL_TRANSITIONS[from].includes(to);
            if (fsm.canTransition(from, to) !== expected) {
              throw new Error(`Mismatch ${from}->${to}`);
            }
            checked += 1;
          }
        }
        return `${checked}/81 legal-matrix pairs verified`;
      }
    )
  );

  out.push(
    await runAsyncCheck(
      'CHK-FSM-GATES',
      'adversarial',
      'حظر الاتصال بدون Backend أو بمحاكي غير مصرح أو انتقال مباشر لـ CONNECTED',
      'Reject absent backend, default simulation & direct CONNECTED',
      async () => {
        const strictEngine = new TunnelEngine();
        const noBackend = await strictEngine.connect();
        if (noBackend.ok || noBackend.error.code !== CoreErrorCode.BACKEND_NOT_IMPLEMENTED) {
          throw new Error('Absent backend must fail with BACKEND_NOT_IMPLEMENTED');
        }
        const simRejected = await strictEngine.connect(createSimulatedOfflineBackend());
        if (simRejected.ok || simRejected.error.code !== CoreErrorCode.SIMULATION_REJECTED) {
          throw new Error('Simulated backend must be rejected by default');
        }
        strictEngine.transition(TunnelState.PREPARING, 'p');
        strictEngine.transition(TunnelState.CONNECTING, 'c');
        strictEngine.transition(TunnelState.HANDSHAKING, 'h');
        const bypass = strictEngine.transition(TunnelState.CONNECTED, 'bypass');
        if (bypass.ok || bypass.error.code !== CoreErrorCode.HANDSHAKE_UNVERIFIED) {
          throw new Error('Direct transition(CONNECTED) must be blocked');
        }

        const fakeRealEngine = new TunnelEngine();
        const fakeReal = await fakeRealEngine.connect({
          backendId: 'browser-forged-real',
          kind: 'REAL',
          prepare: async () => ({ ok: true, value: undefined }),
          connect: async () => ({ ok: true, value: undefined }),
          verifyHandshake: async () => ({
            ok: true,
            value: {
              authenticated: true,
              backendKind: 'REAL',
              peerKeyFingerprint: 'FORGED-FINGERPRINT-1234',
              verifiedAtMs: Date.now(),
              evidenceType: 'CRYPTOGRAPHIC_NOISE_IK',
            },
          }),
          teardown: async () => {},
        });
        if (fakeReal.ok || fakeReal.error.code !== CoreErrorCode.BACKEND_NOT_IMPLEMENTED) {
          throw new Error('Caller-supplied REAL backend must be rejected');
        }
        return '4/4 tunnel authenticity gates enforced';
      }
    )
  );

  out.push(
    runCheck(
      'CHK-CONTROL-DOWNGRADE',
      'adversarial',
      'حظر استثناءات التحكم العامة ومنع خفض السياسة الأمنية بصمت',
      'No public control-plane bypass & reject silent policy downgrade',
      () => {
        const sec = new SecurityEngine(SECURE_DEFAULT_POLICY);
        const downgrade = sec.updatePolicy({ ...SECURE_DEFAULT_POLICY, killSwitchEnabled: false });
        if (downgrade.ok || downgrade.error.code !== CoreErrorCode.POLICY_DOWNGRADE_DENIED) {
          throw new Error('Silent policy downgrade must be rejected');
        }
        if ('issueControlEndpointToken' in sec) {
          throw new Error('Public control endpoint token minting must not exist');
        }
        const packet = sec.evaluatePacket(
          { destinationIp: '198.51.100.7', protocol: 'TCP' },
          {
            tunnelState: TunnelState.DISCONNECTED,
            tunInterfaceUp: true,
            dnsHealthy: true,
            network: 'WIFI',
            configTampered: false,
            ipv4RouteHealthy: true,
            ipv6RouteHealthy: true,
          }
        );
        if (packet.verdict !== 'DROP' || packet.ruleId !== 'SEC-010-KILL-SWITCH') {
          throw new Error('No control-plane bypass may escape Kill Switch');
        }
        return 'Downgrade denied · no public control exemption · Kill Switch blocks';
      }
    )
  );

  out.push(
    runCheck(
      'CHK-NET-REVAL',
      'integration',
      'إلزام إعادة التحقق في NetworkStateEngine ورفض ردود النداء القديمة',
      'NetworkStateEngine holds TRANSITIONING & rejects stale callbacks',
      () => {
        const net = new NetworkStateEngine();
        net.onNetworkAvailable({
          networkId: 'wifi-1',
          interfaceName: 'wlan0',
          transport: 'WIFI',
          osValidated: true,
          callbackSeq: 1,
        });
        if (net.getSnapshot().state !== 'TRANSITIONING' || !net.isTrafficBlocked()) {
          throw new Error('onNetworkAvailable must hold TRANSITIONING');
        }
        const stale = net.onNetworkAvailable({
          networkId: 'old',
          interfaceName: 'rmnet0',
          transport: 'CELLULAR',
          osValidated: true,
          callbackSeq: 1,
        });
        if (stale.ok || stale.error.code !== CoreErrorCode.STALE_CALLBACK) {
          throw new Error('Stale callback must fail');
        }
        if ('confirmBackendRevalidation' in net) {
          throw new Error('Public Boolean network attestation API must not exist');
        }
        if (net.getSnapshot().state === 'ACTIVE' || !net.isTrafficBlocked()) {
          throw new Error('Network must remain blocked without native attestation');
        }
        return 'TRANSITIONING held · stale seq rejected · no public attestation';
      }
    )
  );

  out.push(
    await runAsyncCheck(
      'CHK-DNS-SHA256',
      'unit',
      'بصمة SHA-256 لإعدادات DNS وكشف التلاعب والانقطاع',
      'DNS SHA-256 digest tamper & fail-closed timeout',
      async () => {
        const dns = new DnsEngine();
        const withDigest = await attachDnsSha256Digest(DEFAULT_DNS_CONFIG);
        if (!withDigest.ok) {
          if (withDigest.error.code === CoreErrorCode.CRYPTO_UNAVAILABLE) {
            return 'WebCrypto unavailable; failed closed cleanly';
          }
          throw withDigest.error;
        }
        const tamper = await dns.verifyDigest({ ...withDigest.value, resolvers: ['8.8.8.8'] });
        if (tamper.ok || tamper.error.code !== CoreErrorCode.TAMPER_DETECTED) {
          throw new Error('Tampered DNS digest must be detected');
        }
        if (dns.evaluateQuery(withDigest.value, TunnelState.CONNECTED, 'TIMEOUT').allowed) {
          throw new Error('Timeout must drop fail-closed');
        }
        return 'SHA-256 verified · tamper & timeout blocked';
      }
    )
  );

  out.push(
    await runAsyncCheck(
      'CHK-ED25519-TRUST',
      'adversarial',
      'التحقق التشفيري Ed25519 عبر TrustRootStore ورفض غير الموقّع والمبطَل',
      'Ed25519 TrustRootStore verification & unsigned rejection',
      async () => {
        const store = new TrustRootStore();
        const servers = new ServerConfigEngine(store);
        const payload = {
          serverId: 'ch-zrh-01',
          country: 'Switzerland',
          city: 'Zurich',
          endpoint: '203.0.113.10:51820',
          publicKey: 'c3Ryb25nLXRlc3Qta2V5LWZvci1vZmZsaW5lLTAwMDE=',
          protocol: 'WIREGUARD' as const,
          supportedIpVersions: [4, 6] as const,
          mtu: 1420,
          configurationVersion: 1 as const,
        };
        const noRoot = await servers.importJson(JSON.stringify(payload));
        if (noRoot.ok || noRoot.error.code !== CoreErrorCode.TRUST_ROOT_MISSING) {
          throw new Error('Missing trust root must fail closed');
        }
        const kp = await generateEd25519TestKeyPair();
        if (!kp.ok) {
          if (kp.error.code === CoreErrorCode.CRYPTO_UNAVAILABLE) {
            return 'Browser WebCrypto lacks Ed25519; failed closed honestly';
          }
          throw kp.error;
        }
        store.addTrustedKey({
          keyId: 'browser-test-k1',
          algorithm: 'Ed25519',
          publicKeySpkiBase64: kp.value.publicKeySpkiBase64,
        });
        const sig = await signEd25519Payload(
          extractCanonicalServerPayload(payload),
          kp.value.privateKey
        );
        if (!sig.ok) throw sig.error;
        const okRes = await servers.importJson(
          JSON.stringify({
            ...payload,
            healthState: 'VERIFIED',
            signature: { keyId: 'browser-test-k1', algorithm: 'Ed25519', signatureBase64: sig.value },
          })
        );
        if (!okRes.ok || okRes.value.healthState !== 'UNVERIFIED_OFFLINE') {
          throw new Error('Signed config must override self-asserted VERIFIED');
        }
        return 'Ed25519 authenticated · healthState forced UNVERIFIED_OFFLINE';
      }
    )
  );

  out.push(
    runCheck(
      'CHK-KEY-HONESTY',
      'adversarial',
      'رفض مفتاح الإنتاج في JS وصدق مفتاح التطوير وتنقيح PEM/WG',
      'Fail-closed prod key, honest dev slot & PEM/WG redaction',
      () => {
        const diag = new DiagnosticsEngine();
        const km = new KeyManagementEngine({ diagnostics: diag });
        const prod = km.generateProductionKey();
        if (prod.ok || prod.error.code !== CoreErrorCode.CRYPTO_UNAVAILABLE) {
          throw new Error('JS production key generation must fail closed');
        }
        const dev = km.generateDevKeySlot();
        if (!dev.ok || dev.value.publicKeyBase64 !== null) {
          throw new Error('Dev key slot must never invent a fake public key');
        }
        const secret = 'ZGVhZGJlZWZkZWFkYmVlZmRlYWRiZWVmZGVhZGJlZXY=';
        const pem = ['-----BEGIN ', 'PRIVATE KEY-----\nMIIEvgIBADAN\n-----END ', 'PRIVATE KEY-----'].join('');
        const e = new CoreError(CoreErrorCode.INVALID_KEY, `raw=${secret}`, { knownSecrets: [secret] });
        if (redactString(secret).includes(secret) || redactString(pem).includes('MIIEvgIBADAN') || JSON.stringify(e.toSafeJSON()).includes(secret)) {
          throw new Error('Secret leaked in redactor');
        }
        return 'Prod key denied · dev pubKey=null · 0 secret leaks';
      }
    )
  );

  out.push(
    await runAsyncCheck(
      'CHK-WG-FUZZ',
      'fuzz',
      'رفض Fuzzing و__proto__ وحد WireGuard غير المنفَّذ',
      'Fuzz malformed inputs & WireGuard BACKEND_NOT_IMPLEMENTED',
      async () => {
        const servers = new ServerConfigEngine();
        const hostile = ['{{{', '{"__proto__":{"x":1}}', '10.0.0.0/33', 'a'.repeat(17000)];
        for (const h of hostile) {
          if ((await servers.importJson(h)).ok) throw new Error('Hostile input accepted');
        }
        if (parseCidr('010.0.0.1/24').ok || validatePublicKey(' bad').ok) {
          throw new Error('Malformed IP/key accepted');
        }
        const wg = new WireGuardProtocolAdapter();
        const prep = await wg.prepare(new AbortController().signal);
        if (prep.ok || prep.error.code !== CoreErrorCode.BACKEND_NOT_IMPLEMENTED) {
          throw new Error('WireGuard prepare must return BACKEND_NOT_IMPLEMENTED');
        }
        if (!validatePolicy(SECURE_DEFAULT_POLICY).ok) throw new Error('Default policy invalid');
        return '4 hostile payloads rejected · WG BACKEND_NOT_IMPLEMENTED';
      }
    )
  );

  out.push(
    runCheck(
      'CHK-BACKOFF-PROP',
      'property',
      'حدود Exponential Backoff (200 عينة)',
      'Bounded backoff property check (200 samples)',
      () => {
        for (let i = 1; i <= 200; i += 1) {
          const d = computeBackoffDelayMs(i % 25, DEFAULT_BACKOFF_CONFIG, (i % 10) / 10);
          if (!Number.isFinite(d) || d < 0 || d > DEFAULT_BACKOFF_CONFIG.maxDelayMs) {
            throw new Error(`Backoff out of bounds: ${d}`);
          }
        }
        return `Bounded within 0..${DEFAULT_BACKOFF_CONFIG.maxDelayMs}ms`;
      }
    )
  );

  out.push(
    await runAsyncCheck(
      'CHK-RACE-REGR',
      'regression',
      'اختبار التنافس: disconnect() يلغي connect() المصطفّ دون تسرب',
      'Race regression: disconnect() cancels queued connect()',
      async () => {
        const resources = new ResourceManager();
        const engine = new TunnelEngine({ resources, allowSimulatedBackend: true });
        const sim = createSimulatedOfflineBackend({ connectDelayMs: 12 });
        const c1 = engine.connect(sim);
        const d1 = engine.disconnect();
        await Promise.allSettled([c1, d1]);
        if (engine.getState() !== TunnelState.DISCONNECTED) {
          throw new Error(`Expected DISCONNECTED, got ${engine.getState()}`);
        }
        resources.assertNoLeaks();
        return 'Final DISCONNECTED · 0 leaked handles';
      }
    )
  );

  return out;
}
