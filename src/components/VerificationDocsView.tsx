import { useState } from 'react';
import { CheckCircle2, Play, XCircle } from 'lucide-react';
import { LiveCheckResult, RECORDED_NODE_EVIDENCE } from '../lib/browserSuite';
import { Lang } from '../lib/i18n';

interface VerificationDocsViewProps {
  lang: Lang;
  liveChecks: LiveCheckResult[] | null;
  running: boolean;
  onRunSuite: () => void;
}

const DOC_TABS = [
  {
    id: 'threat',
    labelAr: 'Threat Model',
    labelEn: 'Threat Model',
    file: 'docs/THREAT_MODEL.md',
    content: `TRUST BOUNDARIES (REMEDIATED)
1. UI <-> Core Engine: Caller boolean bypasses removed; unforgeable ControlEndpointToken required.
2. Core <-> Backend Driver: Absent backend fails with BACKEND_NOT_IMPLEMENTED. Simulated driver rejected unless allowSimulatedBackend=true.
3. Core <-> Network OS: NetworkStateEngine holds TRANSITIONING/REVALIDATING until explicit backend revalidation succeeds on active networkId with monotonic seq.
4. Core <-> Server Configs: TrustRootStore enforces Ed25519 signatures (WebCrypto) by default; no hardcoded trust root; self-asserted VERIFIED overridden.
5. Core <-> Keys: No fake random WireGuard public keys; generateProductionKey() fails closed in JS.
6. Core <-> Diagnostics/Resources: Bounded ring buffers, disposal guards, redacted cleanup failures.`,
  },
  {
    id: 'crypto',
    labelAr: 'Cryptography',
    labelEn: 'CRYPTOGRAPHY.md',
    file: 'docs/CRYPTOGRAPHY.md',
    content: `CRYPTOGRAPHIC BOUNDARY (NO CUSTOM CRYPTO)
- Replaced FNV-1a authenticity claims completely.
- Integrity digest (non-authenticating corruption check): WebCrypto SHA-256 (sha256Hex).
- Server config authenticity: WebCrypto Ed25519 (verifyEd25519Signature) against explicit TrustRootStore.
- WireGuard Noise_IKpsk2 / Curve25519 / ChaCha20-Poly1305: NOT IMPLEMENTED in JS. Must be delegated to a maintained native WireGuard backend.
- JS memory zeroization: BEST_EFFORT_JS_MEMORY only (GC/JIT copies cannot be strictly guaranteed).`,
  },
  {
    id: 'android',
    labelAr: 'Android Boundary',
    labelEn: 'Android Kotlin Boundary',
    file: 'android/AaragVpnService.kt',
    content: `// STATUS: NOT COMPILED / NOT VERIFIED ON ANDROID SDK OR DEVICE.
//
// Remediations applied:
// 1. ACTION_CONNECT returns START_NOT_STICKY (no misleading START_REDELIVER_INTENT).
// 2. AtomicReference<ParcelFileDescriptor?> + AtomicLong generation guard prevents
//    double-close and establish/disconnect races.
// 3. NetworkTransitionMonitor holds Transitioning/Revalidating until explicit
//    confirmBackendRevalidation(networkId, authenticatedHandshakeConfirmed).
// 4. res/xml/data_extraction_rules.xml added to eliminate broken manifest ref.`,
  },
  {
    id: 'status',
    labelAr: 'الحالة والقيود',
    labelEn: 'Status & Limitations',
    file: 'docs/IMPLEMENTATION_STATUS.md',
    content: `HONEST IMPLEMENTATION STATUS TAXONOMY
- Core 9-state FSM, SecurityEngine, RoutingEngine, DnsEngine, NetworkStateEngine, ResourceManager, DiagnosticsEngine, ServerConfigEngine (Ed25519): IMPLEMENTED AND VERIFIED (offline Node.js + real source-code mutation).
- SimulatedOfflineBackendDriver (platform/): SIMULATED (explicit opt-in test double only).
- WireGuard live tunnel backend (protocol/): NOT IMPLEMENTED (returns BACKEND_NOT_IMPLEMENTED).
- Native X25519 key derivation & hardware Keystore: NOT IMPLEMENTED / REQUIRES ANDROID DEVICE TESTING.
- Android Gradle build, foreground service, Always-On VPN, Doze: REQUIRES ANDROID DEVICE TESTING.
- External penetration test & packet capture (tcpdump/Wireshark): REQUIRES INDEPENDENT SECURITY REVIEW.
- Remote GitHub cipher-core push: BLOCKED (workspace has no .git remote / credentials).`,
  },
] as const;

export function VerificationDocsView({
  lang,
  liveChecks,
  running,
  onRunSuite,
}: VerificationDocsViewProps) {
  const isAr = lang === 'ar';
  const [activeDoc, setActiveDoc] = useState<(typeof DOC_TABS)[number]['id']>('threat');
  const selectedDoc = DOC_TABS.find((d) => d.id === activeDoc) ?? DOC_TABS[0];

  const passedCount = liveChecks?.filter((c) => c.passed).length ?? 0;

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">
            {isAr ? 'مجموعة التحقق الحية والتوثيق المحدّث' : 'Live Verification Suite & Updated Docs'}
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            {isAr
              ? `أدلة Node.js المسجّلة: ${RECORDED_NODE_EVIDENCE.nodeTestsPassed}/${RECORDED_NODE_EVIDENCE.nodeTestsTotal} اختبار ناجح · ${RECORDED_NODE_EVIDENCE.mutationKilled}/${RECORDED_NODE_EVIDENCE.mutationTotal} طفرات شيفرة حقيقية مكتشفة.`
              : `Recorded Node.js evidence: ${RECORDED_NODE_EVIDENCE.nodeTestsPassed}/${RECORDED_NODE_EVIDENCE.nodeTestsTotal} tests passed · ${RECORDED_NODE_EVIDENCE.mutationKilled}/${RECORDED_NODE_EVIDENCE.mutationTotal} real source-code mutants killed.`}
          </p>
        </div>
        <button
          type="button"
          disabled={running}
          onClick={onRunSuite}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-[#1E40AF] hover:bg-[#1E3A8A] rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Play className="w-3.5 h-3.5" />
          <span>{running ? (isAr ? 'جارٍ التشغيل...' : 'Running...') : isAr ? 'تشغيل الفحص الحي الآن' : 'Run Live Suite'}</span>
        </button>
      </div>

      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">
            {isAr ? 'نتائج تشغيل المتصفح الفعلي' : 'In-Browser Live Check Results'}
          </h2>
          <span className="text-xs font-mono text-slate-600 tabular-nums" dir="ltr">
            {liveChecks ? `${passedCount}/${liveChecks.length} passed` : 'Not executed yet'}
          </span>
        </div>

        {!liveChecks ? (
          <div className="p-8 text-center space-y-3">
            <p className="text-sm text-slate-600">
              {isAr
                ? 'اضغط "تشغيل الفحص الحي الآن" لتنفيذ 10 اختبارات فعلية ضد وحدات النواة المحصّنة داخل المتصفح.'
                : 'Click "Run Live Suite" to execute 10 real checks directly against the hardened core modules.'}
            </p>
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {liveChecks.map((check) => (
              <div key={check.id} className="px-5 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 text-sm font-medium text-slate-900">
                    {check.passed ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-700 shrink-0" />
                    ) : (
                      <XCircle className="w-4 h-4 text-red-700 shrink-0" />
                    )}
                    <span>{isAr ? check.nameAr : check.nameEn}</span>
                  </div>
                  <p className="mt-0.5 text-xs font-mono text-slate-500 ps-6 text-start">
                    <bdi dir="ltr">{check.category} · {check.detail}</bdi>
                  </p>
                </div>
                <span className="text-xs font-mono text-slate-500 tabular-nums whitespace-nowrap shrink-0" dir="ltr">
                  {check.durationMs.toFixed(2)} ms
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-1 p-1 bg-slate-100 rounded-lg" role="tablist" aria-label="Documentation tabs">
            {DOC_TABS.map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={activeDoc === tab.id}
                onClick={() => setActiveDoc(tab.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  activeDoc === tab.id
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {isAr ? tab.labelAr : tab.labelEn}
              </button>
            ))}
          </div>
          <code className="text-xs font-mono text-slate-500" dir="ltr">{selectedDoc.file}</code>
        </div>
        <pre
          className="p-5 text-xs font-mono leading-relaxed text-slate-800 bg-slate-50 overflow-x-auto"
          dir="ltr"
        >
          {selectedDoc.content}
        </pre>
      </section>
    </div>
  );
}
