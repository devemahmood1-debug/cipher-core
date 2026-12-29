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
      title: isAr ? 'نواة المحركات المستقلة' : 'Core Engine',
      path: 'core/',
      desc: isAr
        ? 'Tunnel FSM · Security · Routing · DNS · Keys · Connection · Server · Diagnostics.'
        : 'Tunnel FSM · Security · Routing · DNS · Keys · Connection · Server · Diagnostics.',
      view: 'tunnel' as ViewId,
    },
    {
      title: isAr ? 'تجريد المنصة' : 'Platform Abstraction',
      path: 'platform/',
      desc: isAr
        ? 'عقود TUN وNetwork وSecureStorage مع محوّل اختبار محلي معزول.'
        : 'TUN, Network, SecureStorage interfaces + OfflinePlatformAdapter.',
      view: 'security' as ViewId,
    },
    {
      title: isAr ? 'حدود البروتوكول' : 'Protocol Boundary',
      path: 'protocol/',
      desc: isAr
        ? 'عقد WireGuard وتحقق Peer/MTU دون إعادة تنفيذ التشفير.'
        : 'WireGuard backend contract & MTU framing validation.',
      view: 'keys' as ViewId,
    },
    {
      title: isAr ? 'حدود Android Kotlin' : 'Android Boundary',
      path: 'android/',
      desc: isAr
        ? 'AaragVpnService وKeystoreManager وNetworkTransitionMonitor (غير مجمّعة بـ SDK بعد).'
        : 'AaragVpnService, KeystoreManager, NetworkTransitionMonitor (pending SDK build).',
      view: 'verification' as ViewId,
    },
  ];

  const phases = [
    {
      phase: isAr ? 'المرحلة 0–1: الهيكل وFSM' : 'Phase 0–1: Foundation & FSM',
      status: 'done',
      label: isAr ? 'مكتمل محلياً' : 'Verified Offline',
      note: isAr
        ? 'بنية مستقلة · Threat Model · 64/64 انتقال حالة مختبر.'
        : 'Repo layout · Threat Model · 64/64 transitions verified.',
    },
    {
      phase: isAr ? 'المرحلة 2–3: الأمان والشبكة' : 'Phase 2–3: Security & Network',
      status: 'done',
      label: isAr ? 'مكتمل محلياً' : 'Verified Offline',
      note: isAr
        ? 'Kill Switch fail-closed · BigInt CIDR · DNS · عزل المفاتيح.'
        : 'Fail-closed Kill Switch · BigInt CIDR · DNS · Key isolation.',
    },
    {
      phase: isAr ? 'المرحلة 5: الاختبارات العدائية' : 'Phase 5: Adversarial Suite',
      status: 'done',
      label: isAr ? '30/30 نجاح · 6/6 طفرات' : '30/30 passed · 6/6 mutants',
      note: isAr
        ? 'تم اكتشاف وإصلاح سباق connect/disconnect وثغرة تعبير regex لتنقيح المفاتيح.'
        : 'Caught & fixed connect/disconnect race and base64 redaction regex bug.',
    },
    {
      phase: isAr ? 'المرحلة 4: بناء Android الفعلي' : 'Phase 4: Android SDK Build',
      status: 'pending',
      label: isAr ? 'بانتظار بيئة Android' : 'Pending Android SDK',
      note: isAr
        ? 'مخططات Kotlin جاهزة، لم تُجمَّع بـ Gradle ولم تُختبر على جهاز فعلي.'
        : 'Kotlin contracts ready; not Gradle-compiled or device-tested.',
    },
    {
      phase: isAr ? 'المرحلة 6: تدقيق شبكة وحزم حقيقية' : 'Phase 6: Real Lab & Audit',
      status: 'not_started',
      label: isAr ? 'لم يبدأ' : 'Not Started',
      note: isAr
        ? 'التقاط حزم tcpdump/Wireshark ودمج WireGuard الأصلي وتدقيق خارجي.'
        : 'tcpdump/Wireshark leak testing, native WireGuard backend, external audit.',
    },
  ];

  return (
    <div className="space-y-8">
      {/* Intro Heading */}
      <section className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 pb-6 border-b border-slate-200">
        <div className="max-w-3xl space-y-2">
          <p className="text-xs font-medium text-slate-500">
            {isAr
              ? 'المرحلة الحالية: معمارية واختبارات محلية فقط · بدون خوادم أو اتصالات خارجية'
              : 'Current phase: offline architecture & local verification · zero external connections'}
          </p>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-slate-900 text-balance">
            {isAr
              ? 'نواة AARAG VPN المستقلة بمعايير Fail-Closed'
              : 'Independent AARAG VPN Core with Fail-Closed Guarantees'}
          </h1>
          <p className="text-sm leading-relaxed text-slate-600 max-w-2xl">
            {isAr
              ? 'منصة هندسية تشغّل محركات النواة الفعلية مباشرة في المتصفح وتوثق نتائج الاختبارات المحلية المقاسة، مع فصل صريح بين ما تم التحقق منه محلياً وما ينتظر بيئة Android الحقيقية.'
              : 'An engineering workbench executing the real core engine modules directly alongside measured local Node.js test, mutation, and benchmark evidence—explicitly separating offline proofs from pending Android device verification.'}
          </p>
        </div>
        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('tunnel')}
            className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {isAr ? 'اختبر محرك الأنفاق' : 'Open Tunnel Lab'}
          </button>
        </div>
      </section>

      {/* Honest KPI Row */}
      <section className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 rounded-xl bg-white divide-y lg:divide-y-0 lg:divide-x rtl:lg:divide-x-reverse divide-slate-200 overflow-hidden">
        <div className="p-5">
          <p className="text-xs text-slate-500">{isAr ? 'حالة محرك الأنفاق الحية' : 'Live Tunnel FSM State'}</p>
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
            {isAr ? 'وحدة · تكامل · خصائص · Fuzz · عدائية · تراجع' : 'Unit · integration · property · fuzz · adversarial'}
          </p>
        </div>
        <div className="p-5">
          <p className="text-xs text-slate-500">{isAr ? 'فحص الطفرات الأمنية' : 'Mutation Invariant Check'}</p>
          <p className="mt-2 font-mono text-lg font-semibold text-slate-900 tabular-nums text-start">
            <bdi dir="ltr">{RECORDED_NODE_EVIDENCE.mutationKilled}/{RECORDED_NODE_EVIDENCE.mutationTotal} (100%)</bdi>
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {isAr ? 'طفرات الحماية الحرجة مكتشفة' : 'Critical security mutants killed'}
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
              ? isAr ? 'اضغط لتشغيله الآن' : 'Click to run live'
              : isAr ? 'إعادة التشغيل' : 'Re-run suite'}
          </button>
        </div>
      </section>

      {/* Architecture Layers & Phase Status */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-7 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'الطبقات المعمارية للمستودع' : 'Layered Repository Architecture'}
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
              {isAr ? 'مراحل التنفيذ وحالة التحقق الصريحة' : 'Phase Progress & Honest Verification'}
            </h2>
          </div>
          <div className="divide-y divide-slate-200">
            {phases.map((p) => (
              <div key={p.phase} className="px-5 py-3.5 space-y-1">
                <div className="flex items-center justify-between gap-3">
                  <span className="text-sm font-medium text-slate-900">{p.phase}</span>
                  <span
                    className={`inline-flex items-center gap-1 text-xs font-medium whitespace-nowrap shrink-0 ${
                      p.status === 'done'
                        ? 'text-emerald-700'
                        : p.status === 'pending'
                          ? 'text-amber-700'
                          : 'text-slate-500'
                    }`}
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

      {/* Measured Benchmarks & Privacy Retention Manifest */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-6 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'قياسات الأداء المقاسة محلياً' : 'Measured Offline Benchmarks'}
            </h2>
            <span className="text-xs font-mono text-slate-500 tabular-nums" dir="ltr">
              Heap {RECORDED_NODE_EVIDENCE.heapUsedMb} MB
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
