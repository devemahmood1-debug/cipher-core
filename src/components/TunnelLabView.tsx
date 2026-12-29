import { useState } from 'react';
import {
  ALL_TUNNEL_STATES,
  CoreErrorCode,
  LEGAL_TRANSITIONS,
  ResourceManager,
  TransitionRecord,
  TunnelEngine,
  TunnelState,
} from '../../core';
import { createSimulatedOfflineBackend } from '../../platform';
import { WireGuardProtocolAdapter } from '../../protocol';
import { Lang } from '../lib/i18n';

interface TunnelLabViewProps {
  lang: Lang;
  tunnelEngine: TunnelEngine;
  resourceManager: ResourceManager;
  tunnelState: TunnelState;
  history: readonly TransitionRecord[];
  allowSimInLab: boolean;
  onToggleAllowSim: (next: boolean) => void;
  onRefresh: () => void;
}

const NODE_POSITIONS: Record<TunnelState, { x: number; y: number }> = {
  [TunnelState.IDLE]: { x: 80, y: 65 },
  [TunnelState.DISCONNECTED]: { x: 80, y: 160 },
  [TunnelState.PREPARING]: { x: 225, y: 112 },
  [TunnelState.CONNECTING]: { x: 375, y: 112 },
  [TunnelState.HANDSHAKING]: { x: 525, y: 112 },
  [TunnelState.CONNECTED]: { x: 660, y: 112 },
  [TunnelState.RECONNECTING]: { x: 485, y: 245 },
  [TunnelState.DISCONNECTING]: { x: 225, y: 245 },
  [TunnelState.FAILED]: { x: 375, y: 325 },
};

const NODE_HALF_W = 58;
const NODE_HALF_H = 19;

function rectEdgePoint(
  cx: number,
  cy: number,
  dx: number,
  dy: number,
  pad = 0
): { x: number; y: number } {
  const hw = NODE_HALF_W + pad;
  const hh = NODE_HALF_H + pad;
  const scaleX = dx !== 0 ? hw / Math.abs(dx) : Infinity;
  const scaleY = dy !== 0 ? hh / Math.abs(dy) : Infinity;
  const scale = Math.min(scaleX, scaleY);
  return { x: cx + dx * scale, y: cy + dy * scale };
}

export function TunnelLabView({
  lang,
  tunnelEngine,
  resourceManager,
  tunnelState,
  history,
  allowSimInLab,
  onToggleAllowSim,
  onRefresh,
}: TunnelLabViewProps) {
  const isAr = lang === 'ar';
  const [lastFeedback, setLastFeedback] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const snapshot = resourceManager.snapshot();
  const allowedNext = LEGAL_TRANSITIONS[tunnelState];

  const handleTransition = (target: TunnelState, reason: string) => {
    const res = tunnelEngine.transition(target, reason);
    setLastFeedback(
      res.ok
        ? { ok: true, text: isAr ? `تم الانتقال إلى ${target}` : `Transitioned to ${target}` }
        : { ok: false, text: `[${res.error.code}] ${res.error.message}` }
    );
    onRefresh();
  };

  const handleConnectNoBackend = async () => {
    setBusy(true);
    const res = await tunnelEngine.connect();
    setLastFeedback(
      res.ok
        ? { ok: true, text: 'Unexpected connect without backend' }
        : { ok: false, text: `[${res.error.code}] ${res.error.message}` }
    );
    setBusy(false);
    onRefresh();
  };

  const handleConnectWireGuardBoundary = async () => {
    setBusy(true);
    const res = await tunnelEngine.connect(new WireGuardProtocolAdapter());
    setLastFeedback(
      res.ok
        ? { ok: true, text: 'Unexpected WireGuard connect' }
        : { ok: false, text: `[${res.error.code}] ${res.error.message}` }
    );
    setBusy(false);
    onRefresh();
  };

  const handleConnectSimulated = async () => {
    setBusy(true);
    const sim = createSimulatedOfflineBackend({
      backendId: 'lab-sim-offline',
      prepareDelayMs: 25,
      connectDelayMs: 25,
      handshakeDelayMs: 25,
    });
    const res = await tunnelEngine.connect(sim);
    setLastFeedback(
      res.ok
        ? {
            ok: true,
            text: isAr
              ? `CONNECTED (SIMULATED_OFFLINE فقط — isAuthenticatedRealTunnel=${String(tunnelEngine.isAuthenticatedRealTunnel())})`
              : `CONNECTED (SIMULATED_OFFLINE only — isAuthenticatedRealTunnel=${String(tunnelEngine.isAuthenticatedRealTunnel())})`,
          }
        : { ok: false, text: `[${res.error.code}] ${res.error.message}` }
    );
    setBusy(false);
    onRefresh();
  };

  const handleDisconnect = async () => {
    setBusy(true);
    const res = await tunnelEngine.disconnect();
    setLastFeedback(
      res.ok
        ? { ok: true, text: isAr ? 'تم الإيقاف وتنظيف جميع الموارد.' : 'Disconnected; all handles released.' }
        : { ok: false, text: `[${res.error.code}] ${res.error.message}` }
    );
    setBusy(false);
    onRefresh();
  };

  const handleRaceSimulation = async () => {
    setBusy(true);
    const sim = createSimulatedOfflineBackend({ connectDelayMs: 40 });
    const c1 = tunnelEngine.connect(sim);
    const c2 = tunnelEngine.connect(sim);
    const d1 = tunnelEngine.disconnect('Cancel race test');
    await Promise.allSettled([c1, c2, d1]);
    const active = resourceManager.snapshot().activeCount;
    setLastFeedback({
      ok: tunnelEngine.getState() === TunnelState.DISCONNECTED && active === 0,
      text: isAr
        ? `اختبار التنافس اكتمل: الحالة النهائية ${tunnelEngine.getState()} · الموارد المسربة: ${active}`
        : `Race test complete: final state ${tunnelEngine.getState()} · leaked handles: ${active}`,
    });
    setBusy(false);
    onRefresh();
  };

  const handleDirectConnectedBypass = () => {
    handleTransition(TunnelState.CONNECTED, 'Intentional bypass attempt without handshake');
  };

  const handleManualFail = () => {
    const res = tunnelEngine.markFailed(CoreErrorCode.OPERATION_TIMEOUT, 'Manual timeout fault injection');
    setLastFeedback({
      ok: false,
      text: res.ok
        ? isAr ? 'تم الدخول إلى FAILED وتنظيف الموارد.' : 'Entered FAILED fail-closed state; resources released.'
        : res.error.message,
    });
    onRefresh();
  };

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">
            {isAr ? 'مختبر آلة الحالة المحصّنة (9 حالات)' : 'Hardened 9-State Tunnel FSM Lab'}
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            {isAr
              ? 'يرفض الاتصال دون Backend أو بالمحاكي افتراضياً، ويمنع الوصول لـ CONNECTED دون بوابة التحقق من المصافحة.'
              : 'Rejects absent backends and default simulation; blocks direct CONNECTED transitions without handshake evidence.'}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-xs font-mono tabular-nums" dir="ltr">
          <span className="text-slate-500">
            State: <strong className="text-slate-900">{tunnelState}</strong>
          </span>
          <span className="text-slate-300">·</span>
          <span className="text-slate-500">
            RealTunnel: <strong className="text-amber-700">{String(tunnelEngine.isAuthenticatedRealTunnel())}</strong>
          </span>
          <span className="text-slate-300">·</span>
          <span className="text-slate-500">
            Handles: <strong className="text-slate-900">{snapshot.activeCount}</strong>
          </span>
        </div>
      </div>

      {/* Explicit Simulation Opt-In Switch */}
      <div className="bg-amber-50/70 border border-amber-200 rounded-xl px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <p className="text-xs text-amber-900">
          {isAr
            ? 'الوضع الافتراضي الآمن يرفض أي Backend محاكى (SIMULATION_REJECTED). فعّل هذا الخيار فقط لاختبار دورة SIMULATED_OFFLINE.'
            : 'Secure default rejects simulated backends (SIMULATION_REJECTED). Opt in strictly to test SIMULATED_OFFLINE lifecycle.'}
        </p>
        <label className="flex items-center gap-2 text-xs font-mono font-medium text-amber-900 whitespace-nowrap shrink-0 cursor-pointer" dir="ltr">
          <input
            type="checkbox"
            checked={allowSimInLab}
            onChange={(e) => onToggleAllowSim(e.target.checked)}
            className="accent-amber-700"
          />
          <span>allowSimulatedBackend={String(allowSimInLab)}</span>
        </label>
      </div>

      {/* 9-State FSM SVG Diagram */}
      <section className="bg-white border border-slate-200 rounded-xl p-4 overflow-x-auto">
        <svg viewBox="0 0 740 365" className="w-full min-w-[660px] h-auto max-h-[340px]" role="img" aria-label="CIPHER-CORE 9-state TunnelEngine FSM diagram">
          <defs>
            <marker id="arrow-muted" markerWidth="7" markerHeight="6" refX="6" refY="3" orient="auto">
              <polygon points="0 0, 7 3, 0 6" fill="#CBD5E1" />
            </marker>
            <marker id="arrow-active" markerWidth="7" markerHeight="6" refX="6" refY="3" orient="auto">
              <polygon points="0 0, 7 3, 0 6" fill="#1E40AF" />
            </marker>
          </defs>

          {ALL_TUNNEL_STATES.map((from) =>
            LEGAL_TRANSITIONS[from].map((to) => {
              const p1 = NODE_POSITIONS[from];
              const p2 = NODE_POSITIONS[to];
              const isOutgoingFromActive = from === tunnelState;
              const dx = p2.x - p1.x;
              const dy = p2.y - p1.y;
              const start = rectEdgePoint(p1.x, p1.y, dx, dy, 1);
              const end = rectEdgePoint(p2.x, p2.y, -dx, -dy, 3);

              return (
                <line
                  key={`${from}-${to}`}
                  x1={start.x}
                  y1={start.y}
                  x2={end.x}
                  y2={end.y}
                  stroke={isOutgoingFromActive ? '#1E40AF' : '#E2E8F0'}
                  strokeWidth={isOutgoingFromActive ? 2 : 1.2}
                  markerEnd={isOutgoingFromActive ? 'url(#arrow-active)' : 'url(#arrow-muted)'}
                />
              );
            })
          )}

          {ALL_TUNNEL_STATES.map((state) => {
            const { x, y } = NODE_POSITIONS[state];
            const isActive = state === tunnelState;
            const isLegalNext = allowedNext.includes(state);
            const isFail = state === TunnelState.FAILED;

            return (
              <g key={state}>
                <rect
                  x={x - NODE_HALF_W}
                  y={y - NODE_HALF_H}
                  width={NODE_HALF_W * 2}
                  height={NODE_HALF_H * 2}
                  rx={8}
                  fill={isActive ? (isFail ? '#B91C1C' : '#0F172A') : isLegalNext ? '#EFF6FF' : '#FFFFFF'}
                  stroke={isActive ? (isFail ? '#991B1B' : '#0F172A') : isLegalNext ? '#1E40AF' : '#CBD5E1'}
                  strokeWidth={isActive || isLegalNext ? 1.5 : 1}
                />
                <text
                  x={x}
                  y={y + 4}
                  textAnchor="middle"
                  fontSize={10}
                  fontWeight={isActive ? 600 : 500}
                  fontFamily="JetBrains Mono, monospace"
                  fill={isActive ? '#FFFFFF' : isLegalNext ? '#1E40AF' : '#334155'}
                >
                  {state}
                </text>
              </g>
            );
          })}
        </svg>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-5 space-y-5">
          <div className="space-y-2.5">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'بوابات الاتصال والمصادقة' : 'Backend & Handshake Gates'}
            </h2>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={handleConnectNoBackend}
                className="px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer whitespace-nowrap"
              >
                {isAr ? 'Connect بدون Backend' : 'Connect (No Backend)'}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={handleConnectWireGuardBoundary}
                className="px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer whitespace-nowrap"
              >
                {isAr ? 'Connect عبر حد WireGuard' : 'Connect (WG Boundary)'}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={handleConnectSimulated}
                className="px-3.5 py-2 text-xs font-medium text-white bg-[#1E40AF] hover:bg-[#1E3A8A] rounded-lg cursor-pointer whitespace-nowrap disabled:opacity-50"
              >
                {isAr ? 'Connect (SIMULATED_OFFLINE)' : 'Connect (SIMULATED_OFFLINE)'}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={handleDisconnect}
                className="px-3.5 py-2 text-xs font-medium text-slate-900 bg-slate-100 hover:bg-slate-200 rounded-lg cursor-pointer whitespace-nowrap"
              >
                Disconnect
              </button>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 space-y-2.5">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'الانتقالات القانونية المتاحة الآن' : 'Legal Outgoing Transitions'}
            </h2>
            <div className="flex flex-wrap gap-2">
              {allowedNext.map((target) => (
                <button
                  key={target}
                  type="button"
                  disabled={busy}
                  onClick={() => handleTransition(target, 'Manual legal step')}
                  className="px-3 py-1.5 font-mono text-xs text-[#1E40AF] bg-blue-50 border border-blue-200 hover:bg-blue-100 rounded-md cursor-pointer whitespace-nowrap"
                  dir="ltr"
                >
                  → {target}
                </button>
              ))}
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 space-y-2.5">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'اختبارات التجاوز والتنافس' : 'Bypass & Race Tests'}
            </h2>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={handleDirectConnectedBypass}
                className="px-3 py-1.5 text-xs font-medium text-amber-800 bg-amber-50 border border-amber-200 hover:bg-amber-100 rounded-lg cursor-pointer whitespace-nowrap"
              >
                {isAr ? 'محاولة قفز مباشر لـ CONNECTED' : 'Try Direct CONNECTED Bypass'}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={handleRaceSimulation}
                className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg cursor-pointer whitespace-nowrap"
              >
                {isAr ? 'سباق Connect + Disconnect' : 'Run Connect/Disconnect Race'}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={handleManualFail}
                className="px-3 py-1.5 text-xs font-medium text-red-700 bg-red-50 border border-red-200 hover:bg-red-100 rounded-lg cursor-pointer whitespace-nowrap"
              >
                {isAr ? 'حقن Timeout (FAILED)' : 'Inject Timeout'}
              </button>
            </div>
          </div>

          {lastFeedback && (
            <div
              role="status"
              className={`p-3 rounded-lg border text-xs font-mono ${
                lastFeedback.ok
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                  : 'bg-red-50 border-red-200 text-red-800'
              }`}
              dir="ltr"
            >
              {lastFeedback.text}
            </div>
          )}
        </section>

        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'مراقب الموارد (ResourceManager)' : 'Resource Manager'}
            </h2>
            <span className="text-xs font-mono text-slate-500 tabular-nums" dir="ltr">
              {snapshot.totalAcquired} acq / {snapshot.totalReleased} rel · err={snapshot.cleanupFailures}
            </span>
          </div>
          {snapshot.activeHandles.length === 0 ? (
            <p className="text-xs text-slate-500 py-6 text-center border border-dashed border-slate-200 rounded-lg">
              {isAr ? 'لا توجد موارد معلقة (صفر تسرب).' : 'Zero active handles allocated (no leaks).'}
            </p>
          ) : (
            <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
              {snapshot.activeHandles.map((h) => (
                <div key={h.id} className="px-3 py-2 flex items-center justify-between text-xs font-mono" dir="ltr">
                  <span className="text-slate-800">{h.kind}</span>
                  <span className="text-slate-500">{h.label}</span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">
            {isAr ? 'سجل انتقالات الحالة' : 'Transition Audit Log'}
          </h2>
          <span className="text-xs text-slate-500 tabular-nums">{history.length}</span>
        </div>
        {history.length === 0 ? (
          <p className="p-6 text-xs text-slate-500 text-center">
            {isAr ? 'لم يتم تنفيذ أي انتقال بعد.' : 'No transitions yet.'}
          </p>
        ) : (
          <div className="overflow-x-auto max-h-72">
            <table className="w-full text-xs">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                <tr>
                  <th className="px-4 py-2 text-start font-medium">#</th>
                  <th className="px-4 py-2 text-start font-medium">{isAr ? 'الانتقال' : 'Transition'}</th>
                  <th className="px-4 py-2 text-start font-medium">{isAr ? 'النتيجة' : 'Outcome'}</th>
                  <th className="px-4 py-2 text-start font-medium">{isAr ? 'السبب' : 'Reason'}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {[...history].reverse().map((r) => (
                  <tr key={r.seq} className="hover:bg-slate-50">
                    <td className="px-4 py-2 font-mono text-slate-400 tabular-nums">{r.seq}</td>
                    <td className="px-4 py-2 font-mono text-slate-800 whitespace-nowrap" dir="ltr">
                      {r.from} → {r.to}
                    </td>
                    <td className="px-4 py-2 whitespace-nowrap">
                      <span
                        className={`font-medium ${
                          r.outcome === 'APPLIED'
                            ? 'text-emerald-700'
                            : r.outcome === 'REJECTED'
                              ? 'text-red-700'
                              : 'text-slate-500'
                        }`}
                      >
                        {r.outcome}
                      </span>
                    </td>
                    <td className="px-4 py-2 text-slate-600">{r.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
