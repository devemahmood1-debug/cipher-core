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
    content: `TRUST BOUNDARIES
1. UI <-> Core Engine: Untrusted user input is strictly validated before state mutation.
2. Core <-> Android OS: OS may deny VpnService permission, kill processes, or drop TUN fd.
3. Core <-> Protocol Backend: Opaque privateKeyHandleId only; raw private keys rejected.
4. Core <-> Diagnostics: Deterministic redaction strips secrets before ring-buffer storage.

MITIGATIONS VERIFIED OFFLINE
- Kill Switch fail-closed on TUN loss (SEC-007-TUN-LOST)
- IPv6 leak blackhole on IPV4_ONLY profile (SEC-016-IPV6-BLACKHOLE)
- DNS leak blocked on timeout/corruption/handover (SEC-012-DNS-UNHEALTHY)
- Connect/disconnect race condition FIXED & locked by regression test
- Config tampering & __proto__ pollution blocked (SEC-001-TAMPER)
- Retry storm prevented via bounded maxAttempts + exponential backoff + jitter`,
  },
  {
    id: 'security',
    labelAr: 'Security Model',
    labelEn: 'Security Model',
    file: 'docs/SECURITY_MODEL.md',
    content: `NON-NEGOTIABLE RULES
- Secure-by-Default: SECURE_DEFAULT_POLICY enables Kill Switch, Fail-Closed, Full Tunnel, Dual-Stack IPv4+IPv6 protection, DNS-through-tunnel, and transition blocking.
- Zero Custom Crypto: WireGuard cryptography is delegated strictly to the future audited native backend behind TunnelBackendContract.
- Integrity Caveat: Offline config fingerprint uses FNV-1a 64-bit for local corruption/tamper tests only; production must use HMAC-SHA256 or Ed25519 signatures.
- Android Least Privilege: allowBackup="false", BIND_VPN_SERVICE, SUPPORTS_ALWAYS_ON.`,
  },
  {
    id: 'android',
    labelAr: 'Android Kotlin Boundary',
    labelEn: 'Android Kotlin Boundary',
    file: 'android/AaragVpnService.kt',
    content: `// Status: Architectural boundary contract only.
// NOT Gradle-compiled or verified on a physical Android device in this environment.

class AaragVpnService : VpnService() {
    private val lifecycleMutex = Mutex()
    private var tunDescriptor: ParcelFileDescriptor? = null

    suspend fun establishBlockingTun(
        mtu: Int,
        ipv4Address: String,
        ipv6Address: String?,
        dnsResolvers: List<String>,
        allowedAppsExcluded: List<String>,
    ): Result<ParcelFileDescriptor> = lifecycleMutex.withLock {
        val builder = Builder()
            .setSession("AARAG-VPN-CORE")
            .setMtu(mtu)
            .setBlocking(true)
            .addAddress(ipv4Address, 32)
            .addRoute("0.0.0.0", 0)
            // Always route ::/0 (blackhole IPv6 leak on IPv4-only profiles)
            .addRoute("::", 0)
        ...
    }
}`,
  },
  {
    id: 'limitations',
    labelAr: 'القيود والمخاطر المتبقية',
    labelEn: 'Limitations & Risks',
    file: 'docs/FAILURE_MODES.md',
    content: `EXPLICIT HONEST LIMITATIONS (CURRENT PHASE)
1. Zero live VPN servers or external WireGuard handshakes exist.
2. Offline policy tests cannot prove OS kernel routing or real packet leak immunity.
3. Android Kotlin files (android/*.kt) have not yet been compiled with Android SDK/Gradle.
4. No physical device testing (Doze, battery optimization, process kill, Always-On VPN).
5. Code-coverage % tool (c8/istanbul) and external security audit are still pending.
6. Local integrity fingerprint (FNV-1a) must be upgraded to cryptographic signatures in production.`,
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
            {isAr ? 'مجموعة التحقق الحية والتوثيق الهندسي' : 'Live Verification Suite & Documentation'}
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            {isAr
              ? `أدلة Node.js المسجّلة: ${RECORDED_NODE_EVIDENCE.nodeTestsPassed}/${RECORDED_NODE_EVIDENCE.nodeTestsTotal} اختبار ناجح · ${RECORDED_NODE_EVIDENCE.mutationKilled}/${RECORDED_NODE_EVIDENCE.mutationTotal} طفرات مكتشفة.`
              : `Recorded local Node.js evidence: ${RECORDED_NODE_EVIDENCE.nodeTestsPassed}/${RECORDED_NODE_EVIDENCE.nodeTestsTotal} tests passed · ${RECORDED_NODE_EVIDENCE.mutationKilled}/${RECORDED_NODE_EVIDENCE.mutationTotal} mutants killed.`}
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

      {/* Live Suite Results */}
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
                ? 'اضغط "تشغيل الفحص الحي الآن" لتنفيذ 9 اختبارات فعلية ضد وحدات النواة داخل المتصفح.'
                : 'Click "Run Live Suite" to execute 9 real checks directly against the core modules.'}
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

      {/* Browsable Docs & Android Boundary */}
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
