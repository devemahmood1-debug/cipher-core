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
import { Lang } from '../lib/i18n';

interface TunnelLabViewProps {
  lang: Lang;
  tunnelEngine: TunnelEngine;
  resourceManager: ResourceManager;
  tunnelState: TunnelState;
  history: readonly TransitionRecord[];
  onRefresh: () => void;
}

const NODE_POSITIONS: Record<TunnelState, { x: number; y: number }> = {
  [TunnelState.DISCONNECTED]: { x: 100, y: 120 },
  [TunnelState.INITIALIZING]: { x: 255, y: 120 },
  [TunnelState.CONNECTING]: { x: 410, y: 120 },
  [TunnelState.CONNECTED]: { x: 580, y: 120 },
  [TunnelState.DEGRADED]: { x: 495, y: 235 },
  [TunnelState.RECONNECTING]: { x: 335, y: 235 },
  [TunnelState.STOPPING]: { x: 175, y: 235 },
  [TunnelState.FAILED]: { x: 410, y: 315 },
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

  const handleConnect = async () => {
    setBusy(true);
    const res = await tunnelEngine.connect();
    setLastFeedback(
      res.ok
        ? { ok: true, text: isAr ? 'اكتمل Connect محلياً (دون اتصال خارجي).' : 'Local offline connect reached CONNECTED.' }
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
    const c1 = tunnelEngine.connect({
      onConnect: async () => new Promise((r) => setTimeout(r, 40)),
    });
    const c2 = tunnelEngine.connect();
    const d1 = tunnelEngine.disconnect(undefined, 'Cancel race test');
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

  const handleCrashSimulation = async () => {
    setBusy(true);
    if (tunnelEngine.getState() !== TunnelState.DISCONNECTED && tunnelEngine.getState() !== TunnelState.FAILED) {
      await tunnelEngine.disconnect();
    }
    const res = await tunnelEngine.connect({
      onConnect: async () => {
        throw new Error('Simulated native backend crash during handshake');
      },
    });
    setLastFeedback({
      ok: false,
      text: !res.ok
        ? `[${res.error.code}] ${res.error.message} · activeHandles=${resourceManager.snapshot().activeCount}`
        : 'Unexpected success',
    });
    setBusy(false);
    onRefresh();
  };

  const handleIllegalJump = () => {
    const illegalTarget =
      ALL_TUNNEL_STATES.find((s) => !allowedNext.includes(s) && s !== tunnelState) ??
      TunnelState.CONNECTED;
    handleTransition(illegalTarget, 'Intentional illegal transition test');
  };

  const handleManualFail = () => {
    const res = tunnelEngine.markFailed(CoreErrorCode.OPERATION_TIMEOUT, 'Manual timeout fault injection');
    setLastFeedback({
      ok: false,
      text: res.ok
        ? isAr ? 'تم الحقن في FAILED وتنظيف الموارد.' : 'Entered FAILED fail-closed state; resources released.'
        : res.error.message,
    });
    onRefresh();
  };

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">
            {isAr ? 'مختبر آلة الحالة لمحرك الأنفاق (Tunnel FSM)' : 'Tunnel Engine Finite State Machine Lab'}
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            {isAr
              ? 'ينفذ TunnelEngine الفعلي مع منع الانتقالات غير القانونية، حماية التزامن، والتنظيف الحتمي للموارد.'
              : 'Runs the real TunnelEngine enforcing the legal transition matrix, idempotency, cancellation, and cleanup.'}
          </p>
        </div>
        <div className="flex items-center gap-4 text-xs font-mono tabular-nums" dir="ltr">
          <span className="text-slate-500">
            State: <strong className="text-slate-900">{tunnelState}</strong>
          </span>
          <span className="text-slate-300">·</span>
          <span className="text-slate-500">
            Handles: <strong className="text-slate-900">{snapshot.activeCount}</strong>
          </span>
        </div>
      </div>

      {/* FSM SVG Diagram */}
      <section className="bg-white border border-slate-200 rounded-xl p-4 overflow-x-auto">
        <svg viewBox="0 0 680 355" className="w-full min-w-[600px] h-auto max-h-[330px]" role="img" aria-label="TunnelEngine Finite State Machine diagram">
          <defs>
            <marker id="arrow-muted" markerWidth="7" markerHeight="6" refX="6" refY="3" orient="auto">
              <polygon points="0 0, 7 3, 0 6" fill="#CBD5E1" />
            </marker>
            <marker id="arrow-active" markerWidth="7" markerHeight="6" refX="6" refY="3" orient="auto">
              <polygon points="0 0, 7 3, 0 6" fill="#1E40AF" />
            </marker>
          </defs>

          {/* Edges */}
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
                  strokeWidth={isOutgoingFromActive ? 2 : 1.25}
                  markerEnd={isOutgoingFromActive ? 'url(#arrow-active)' : 'url(#arrow-muted)'}
                />
              );
            })
          )}

          {/* Nodes */}
          {ALL_TUNNEL_STATES.map((state) => {
            const { x, y } = NODE_POSITIONS[state];
            const isActive = state === tunnelState;
            const isLegalNext = allowedNext.includes(state);
            const isFail = state === TunnelState.FAILED;

            return (
              <g key={state}>
                <rect
                  x={x - 58}
                  y={y - 19}
                  width={116}
                  height={38}
                  rx={8}
                  fill={isActive ? (isFail ? '#B91C1C' : '#0F172A') : isLegalNext ? '#EFF6FF' : '#FFFFFF'}
                  stroke={isActive ? (isFail ? '#991B1B' : '#0F172A') : isLegalNext ? '#1E40AF' : '#CBD5E1'}
                  strokeWidth={isActive || isLegalNext ? 1.5 : 1}
                />
                <text
                  x={x}
                  y={y + 4}
                  textAnchor="middle"
                  fontSize={10.5}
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

      {/* Live Controls & Stress Scenarios */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-5 space-y-5">
          <div className="space-y-2.5">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'عمليات دورة الحياة (Idempotent)' : 'Lifecycle Operations (Idempotent)'}
            </h2>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={handleConnect}
                className="px-4 py-2 text-xs font-medium text-white bg-[#1E40AF] hover:bg-[#1E3A8A] rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap cursor-pointer"
              >
                {isAr ? 'Connect (محلي)' : 'Connect (Offline)'}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={handleDisconnect}
                className="px-4 py-2 text-xs font-medium text-slate-900 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap cursor-pointer"
              >
                Disconnect
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={handleManualFail}
                className="px-4 py-2 text-xs font-medium text-red-700 bg-red-50 border border-red-200 hover:bg-red-100 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap cursor-pointer"
              >
                {isAr ? 'حقن Timeout (FAILED)' : 'Inject Timeout'}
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
                  className="px-3 py-1.5 font-mono text-xs text-[#1E40AF] bg-blue-50 border border-blue-200 hover:bg-blue-100 rounded-md transition-colors whitespace-nowrap cursor-pointer"
                  dir="ltr"
                >
                  → {target}
                </button>
              ))}
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 space-y-2.5">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'اختبارات التنافس والرفض' : 'Adversarial & Race Scenarios'}
            </h2>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={handleIllegalJump}
                className="px-3 py-1.5 text-xs font-medium text-amber-800 bg-amber-50 border border-amber-200 hover:bg-amber-100 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
              >
                {isAr ? 'اختبر انتقالاً غير قانوني' : 'Try Illegal Transition'}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={handleRaceSimulation}
                className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
              >
                {isAr ? 'سباق Connect + Disconnect' : 'Run Connect/Disconnect Race'}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={handleCrashSimulation}
                className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
              >
                {isAr ? 'انهيار مكوّن أثناء الاتصال' : 'Simulate Component Crash'}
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

        {/* Resource Manager Snapshot */}
        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'مراقب الموارد (ResourceManager)' : 'Resource Manager'}
            </h2>
            <span className="text-xs font-mono text-slate-500 tabular-nums" dir="ltr">
              {snapshot.totalAcquired} acq / {snapshot.totalReleased} rel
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

      {/* Transition Audit History */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">
            {isAr ? 'سجل انتقالات الحالة' : 'Transition Audit Log'}
          </h2>
          <span className="text-xs text-slate-500 tabular-nums">{history.length}</span>
        </div>
        {history.length === 0 ? (
          <p className="p-6 text-xs text-slate-500 text-center">
            {isAr ? 'لم يتم تنفيذ أي انتقال بعد. اضغط Connect لبدء الاختبار.' : 'No transitions yet. Click Connect to start testing.'}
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
