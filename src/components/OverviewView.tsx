import { ArrowRight, CheckCircle2, Clock, ShieldAlert } from 'lucide-react';
import { PRIVACY_RETENTION_MANIFEST, TunnelState } from '../../core';
import { Lang, ViewId } from '../lib/i18n';
import { LiveCheckResult, RECORDED_NODE_EVIDENCE } from '../lib/browserSuite';

interface OverviewViewProps {
  lang: Lang;
  tunnelState: TunnelState;
  activeResources: number;
  liveChecks: LiveCheckResult[] | null;
  onNavigate: (view: ViewId) => void;
  onRunSuite: () => void;
}

export function OverviewView({
  lang,
  tunnelState,
  activeResources,
  liveChecks,
  onNavigate,
  onRunSuite,
}: OverviewViewProps) {
  const isAr = lang === 'ar';
  const livePassed = liveChecks ? liveChecks.filter((c) => c.passed).length : null;

  const layers = [
    {
      title: isAr ? 'طبقة التطبيق' : 'Application Layer',
      path: 'src/',
      desc: isAr
        ? 'منصة هندسية معزولة عن منطق التشفير والسياسات.'
        : 'Presentation workbench decoupled from policy and crypto.',
      view: 'overview' as ViewId,
    },
    {
      title: isAr ? 'نواة المحركات المحصّنة' : 'Hardened Core Engine',
      path: 'core/',
      desc: isAr
        ? '9-State FSM · Control Tokens · NetworkStateEngine · Ed25519 TrustRoot · SHA-256 · ResourceManager.'
        : '9-State FSM · Control Tokens · NetworkStateEngine · Ed25519 TrustRoot · SHA-256 · ResourceManager.',
      view: 'tunnel' as ViewId,
    },
    {
      title: isAr ? 'تجريد المنصة' : 'Platform Abstraction',
      path: 'platform/',
      desc: isAr
        ? 'عقود TUN/Network/Storage ومحاكي SIMULATED_OFFLINE صريح للاختبارات فقط.'
        : 'TUN/Network/Storage contracts + explicit SIMULATED_OFFLINE test driver.',
      view: 'security' as ViewId,
    },
    {
      title: isAr ? 'حدود WireGuard' : 'WireGuard Boundary',
      path: 'protocol/',
      desc: isAr
        ? 'تحقق Offline للمخطط وMTU، ويرجع BACKEND_NOT_IMPLEMENTED صراحة عند التشغيل.'
        : 'Offline schema & MTU validation; returns BACKEND_NOT_IMPLEMENTED on live calls.',
      view: 'keys' as ViewId,
    },
    {
      title: isAr ? 'حدود Android Kotlin' : 'Android Boundary',
      path: 'android/',
      desc: isAr
        ? 'مخططات VpnService وNetworkTransitionMonitor محصّنة (غير مجمّعة بـ SDK).'
        : 'Hardened VpnService & NetworkTransitionMonitor contracts (not SDK-compiled).',
      view: 'verification' as ViewId,
    },
  ];

  const phases = [
    {
      phase: isAr ? 'منطق النواة والسياسات' : 'Core Logic & Policy Gates',
      status: 'done',
      label: 'IMPLEMENTED AND VERIFIED',
      note: isAr
        ? '9 حالات FSM، منع التجاوز دون Backend، رموز التحكم، منع خفض السياسة.'
        : '9-state FSM, backend/handshake gates, scoped tokens, anti-downgrade.',
    },
    {
      phase: isAr ? 'اختبارات الطفرات الحقيقية' : 'Real Source-Code Mutation',
      status: 'done',
      label: `${RECORDED_NODE_EVIDENCE.mutationKilled}/${RECORDED_NODE_EVIDENCE.mutationTotal} KILLED`,
      note: isAr
        ? 'نسخ معزول لملفات core/ وتعديل الشيفرة الفعلية وتشغيل tsx --test لكل طفرة.'
        : 'Isolated temp-dir source mutation with real tsx --test exit verification.',
    },
    {
      phase: isAr ? 'بنية التوقيع والمفاتيح' : 'Ed25519 & Key Boundaries',
      status: 'done',
      label: 'VERIFIED OFFLINE',
      note: isAr
        ? 'استبدال FNV-1a بـ SHA-256 + Ed25519 WebCrypto ومنع توليد مفاتيح عامة وهمية.'
        : 'FNV-1a replaced with SHA-256 + Ed25519 WebCrypto; no fake random public keys.',
    },
    {
      phase: isAr ? 'دمج Android و WireGuard الفعلي' : 'Native WireGuard & Android',
      status: 'pending',
      label: 'NOT IMPLEMENTED',
      note: isAr
        ? 'لا يوجد مشروع Gradle أو نواة WireGuard أصلية أو اختبار جهاز فعلي.'
        : 'No Gradle project, native WireGuard binary, or physical device testing.',
    },
    {
      phase: isAr ? 'التدقيق الأمني المستقل' : 'Independent Security Review',
      status: 'not_started',
      label: 'REQUIRES REVIEW',
      note: isAr
        ? 'يلزم تدقيق خارجي والتقاط حزم فعلي قبل أي استخدام إنتاجي.'
        : 'Requires external audit and real packet capture before production claims.',
    },
  ];

  return (
    <div className="space-y-8">
      <section className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 pb-6 border-b border-slate-200">
        <div className="max-w-3xl space-y-2">
          <p className="text-xs font-medium text-slate-500">
            {isAr
              ? 'الحالة: نواة معزولة محلياً (Offline-First) · ليست تطبيق VPN إنتاجياً بعد'
              : 'Status: isolated offline-first core · NOT a production VPN application'}
          </p>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-slate-900 text-balance">
            {isAr
              ? 'CIPHER-CORE — معالجة أمنية ومعمارية Fail-Closed'
              : 'CIPHER-CORE — Security Hardened Fail-Closed Core'}
          </h1>
          <p className="text-sm leading-relaxed text-slate-600 max-w-2xl">
            {isAr
              ? 'منصة هندسية تشغّل وحدات النواة المحصّنة مباشرة وتعرض أدلة Node.js وطفرات الشيفرة الحقيقية، مع تصنيف صريح لما تم التحقق منه محلياً وما هو غير منفّذ.'
              : 'Workbench running the hardened core modules directly alongside measured Node.js tests, real source-code mutation results, and explicit NOT IMPLEMENTED boundaries.'}
          </p>
        </div>
        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('tunnel')}
            className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {isAr ? 'مختبر الأنفاق (9 حالات)' : 'Open 9-State Lab'}
          </button>
        </div>
      </section>

      <section className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 rounded-xl bg-white divide-y lg:divide-y-0 lg:divide-x rtl:lg:divide-x-reverse divide-slate-200 overflow-hidden">
        <div className="p-5">
          <p className="text-xs text-slate-500">{isAr ? 'حالة محرك الأنفاق' : 'Tunnel FSM State'}</p>
          <p className="mt-2 font-mono text-lg font-semibold text-slate-900 tabular-nums text-start">
            <bdi dir="ltr">{tunnelState}</bdi>
          </p>
          <p className="mt-1 text-xs text-slate-500 tabular-nums">
            {isAr ? `موارد نشطة: ${activeResources}` : `Active handles: ${activeResources}`}
          </p>
        </div>
        <div className="p-5">
          <p className="text-xs text-slate-500">{isAr ? 'اختبارات Node.js المحلية' : 'Local Node.js Tests'}</p>
          <p className="mt-2 font-mono text-lg font-semibold text-emerald-700 tabular-nums text-start">
            <bdi dir="ltr">{RECORDED_NODE_EVIDENCE.nodeTestsPassed}/{RECORDED_NODE_EVIDENCE.nodeTestsTotal}</bdi>
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {isAr ? 'وحدة · تكامل · خصائص · Fuzz · عدائية' : 'Unit · integration · property · fuzz · adversarial'}
          </p>
        </div>
        <div className="p-5">
          <p className="text-xs text-slate-500">{isAr ? 'طفرات الشيفرة الحقيقية' : 'Source-Code Mutations'}</p>
          <p className="mt-2 font-mono text-lg font-semibold text-slate-900 tabular-nums text-start">
            <bdi dir="ltr">{RECORDED_NODE_EVIDENCE.mutationKilled}/{RECORDED_NODE_EVIDENCE.mutationTotal} (100%)</bdi>
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {isAr ? 'تعديل فعلي داخل مجلد معزول' : 'Mutated source files in temp dir'}
          </p>
        </div>
        <div className="p-5">
          <p className="text-xs text-slate-500">{isAr ? 'فحص المتصفح الحي' : 'Live Browser Suite'}</p>
          <p className="mt-2 font-mono text-lg font-semibold text-slate-900 tabular-nums text-start">
            <bdi dir="ltr">{livePassed === null ? '—' : `${livePassed}/${liveChecks!.length}`}</bdi>
          </p>
          <button
            type="button"
            onClick={onRunSuite}
            className="mt-1 text-xs font-medium text-[#1E40AF] hover:underline cursor-pointer"
          >
            {livePassed === null
              ? isAr ? 'اضغط للتشغيل الآن' : 'Click to run live'
              : isAr ? 'إعادة التشغيل' : 'Re-run suite'}
          </button>
        </div>
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-7 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'الطبقات المعمارية' : 'Layered Architecture'}
            </h2>
            <span className="text-xs text-slate-500 font-mono" dir="ltr">
              Control ≠ Data Plane
            </span>
          </div>
          <div className="divide-y divide-slate-200">
            {layers.map((layer) => (
              <div
                key={layer.path}
                className="px-5 py-4 flex items-center justify-between gap-4 hover:bg-slate-50 transition-colors"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2 text-sm font-medium text-slate-900">
                    <span>{layer.title}</span>
                    <span className="text-slate-300" aria-hidden="true">·</span>
                    <code className="text-xs font-mono text-slate-500" dir="ltr">{layer.path}</code>
                  </div>
                  <p className="mt-1 text-xs text-slate-600">{layer.desc}</p>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate(layer.view)}
                  className="text-xs font-medium text-[#1E40AF] hover:underline inline-flex items-center gap-1 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <span>{isAr ? 'فحص' : 'Inspect'}</span>
                  <ArrowRight className="w-3.5 h-3.5 rtl:rotate-180" />
                </button>
              </div>
            ))}
          </div>
        </section>

        <section className="xl:col-span-5 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'مصفوفة الحالة الصريحة' : 'Honest Implementation Matrix'}
            </h2>
          </div>
          <div className="divide-y divide-slate-200">
            {phases.map((p) => (
              <div key={p.phase} className="px-5 py-3.5 space-y-1">
                <div className="flex items-center justify-between gap-3">
                  <span className="text-sm font-medium text-slate-900">{p.phase}</span>
                  <span
                    className={`inline-flex items-center gap-1 text-[11px] font-mono font-medium whitespace-nowrap shrink-0 ${
                      p.status === 'done'
                        ? 'text-emerald-700'
                        : p.status === 'pending'
                          ? 'text-amber-700'
                          : 'text-slate-500'
                    }`}
                    dir="ltr"
                  >
                    {p.status === 'done' && <CheckCircle2 className="w-3.5 h-3.5" />}
                    {p.status === 'pending' && <Clock className="w-3.5 h-3.5" />}
                    {p.status === 'not_started' && <ShieldAlert className="w-3.5 h-3.5" />}
                    <span>{p.label}</span>
                  </span>
                </div>
                <p className="text-xs text-slate-600">{p.note}</p>
              </div>
            ))}
          </div>
        </section>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-6 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'قياسات الأداء في الذاكرة (Offline Only)' : 'In-Memory Offline Benchmarks'}
            </h2>
            <span className="text-xs font-mono text-slate-500 tabular-nums" dir="ltr">
              {RECORDED_NODE_EVIDENCE.nodeVersion} · {RECORDED_NODE_EVIDENCE.heapUsedMb} MB
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-xs text-slate-500">
                  <th className="px-5 py-2.5 text-start font-medium">{isAr ? 'العملية' : 'Operation'}</th>
                  <th className="px-4 py-2.5 text-end font-medium">{isAr ? 'التكرار' : 'Iterations'}</th>
                  <th className="px-4 py-2.5 text-end font-medium">{isAr ? 'الزمن (ms)' : 'Time (ms)'}</th>
                  <th className="px-5 py-2.5 text-end font-medium">{isAr ? 'عملية/ث' : 'ops/sec'}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {RECORDED_NODE_EVIDENCE.benchmarks.map((b) => (
                  <tr key={b.name} className="hover:bg-slate-50">
                    <td className="px-5 py-2.5 font-mono text-xs text-slate-800" dir="ltr">{b.name}</td>
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-600 text-end tabular-nums" dir="ltr">
                      {b.iterations.toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-600 text-end tabular-nums" dir="ltr">
                      {b.totalMs.toFixed(2)}
                    </td>
                    <td className="px-5 py-2.5 font-mono text-xs font-medium text-slate-900 text-end tabular-nums" dir="ltr">
                      {b.opsPerSec.toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="xl:col-span-6 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'بيان الخصوصية والاحتفاظ بالبيانات' : 'Privacy & Data Retention Manifest'}
            </h2>
            <span className="text-xs text-slate-500">
              {isAr ? 'صفر Telemetry' : 'Zero Telemetry'}
            </span>
          </div>
          <div className="divide-y divide-slate-100">
            {PRIVACY_RETENTION_MANIFEST.map((item) => (
              <div key={item.field} className="px-5 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <code className="text-xs font-mono font-medium text-slate-900" dir="ltr">{item.field}</code>
                  <p className="text-xs text-slate-600 mt-0.5">{item.retention}</p>
                </div>
                <span className="text-xs text-slate-500 whitespace-nowrap shrink-0">
                  {isAr ? 'محلي فقط' : 'Local only'}
                </span>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
