import { useEffect, useMemo, useState } from 'react';
import {
  DEFAULT_DNS_CONFIG,
  DnsEngine,
  DnsEventType,
  IpStackMode,
  RoutingEngine,
  TunnelMode,
  TunnelState,
  attachDnsSha256Digest,
} from '../../core';
import { Lang } from '../lib/i18n';

interface RoutingDnsLabViewProps {
  lang: Lang;
  tunnelState: TunnelState;
}

export function RoutingDnsLabView({ lang, tunnelState }: RoutingDnsLabViewProps) {
  const isAr = lang === 'ar';

  const [mode, setMode] = useState<TunnelMode>('FULL_TUNNEL');
  const [ipStackMode, setIpStackMode] = useState<IpStackMode>('DUAL_STACK');
  const [allowedText, setAllowedText] = useState('0.0.0.0/0\n::/0');
  const [excludedText, setExcludedText] = useState('');
  const [excludedAppsText, setExcludedAppsText] = useState('');
  const [allowLanBypass, setAllowLanBypass] = useState(false);
  const [endpointIp, setEndpointIp] = useState('198.51.100.10');

  const [resolversText, setResolversText] = useState(DEFAULT_DNS_CONFIG.resolvers.join('\n'));
  const [dnsThroughTunnel, setDnsThroughTunnel] = useState(true);
  const [dnsEvent, setDnsEvent] = useState<DnsEventType>('NORMAL');
  const [dnsTunnelState, setDnsTunnelState] = useState<TunnelState>(
    tunnelState === TunnelState.DISCONNECTED ? TunnelState.CONNECTED : tunnelState
  );
  const [sha256Preview, setSha256Preview] = useState<string>('');

  const routingResult = useMemo(() => {
    const engine = new RoutingEngine();
    const parseLines = (txt: string) =>
      txt
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean);

    return engine.buildPlan({
      mode,
      ipStackMode,
      allowedCidrs: parseLines(allowedText),
      excludedCidrs: parseLines(excludedText),
      excludedApps: parseLines(excludedAppsText),
      allowLanBypass,
      serverEndpointIp: endpointIp.trim() || undefined,
    });
  }, [mode, ipStackMode, allowedText, excludedText, excludedAppsText, allowLanBypass, endpointIp]);

  const dnsConfig = useMemo(() => {
    const resolvers = resolversText
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
    return {
      resolvers,
      dnsThroughTunnel,
      timeoutMs: 2500,
      cacheTtlSeconds: 60,
      strictDropOnFailure: true,
      allowIpv6Resolvers: true,
    };
  }, [resolversText, dnsThroughTunnel]);

  useEffect(() => {
    let active = true;
    void attachDnsSha256Digest(dnsConfig).then((res) => {
      if (!active) return;
      setSha256Preview(res.ok && res.value.sha256Digest ? res.value.sha256Digest : 'UNAVAILABLE');
    });
    return () => {
      active = false;
    };
  }, [dnsConfig]);

  const dnsResult = useMemo(() => {
    const engine = new DnsEngine();
    return engine.evaluateQuery(dnsConfig, dnsTunnelState, dnsEvent);
  }, [dnsConfig, dnsTunnelState, dnsEvent]);

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-200">
        <h1 className="text-xl font-semibold text-slate-900">
          {isAr ? 'مدقق التوجيه (IPv4/IPv6 CIDR) ومحرك DNS (SHA-256)' : 'Routing Engine (BigInt CIDR) & DNS Validator'}
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          {isAr
            ? 'يكشف تداخل CIDR، حلقات التوجيه، تضارب Full/Split Tunnel، ويستخدم بصمة SHA-256 القياسية لسلامة DNS.'
            : 'Detects CIDR overlaps, routing loops, Full/Split conflicts, and computes WebCrypto SHA-256 integrity digests for DNS.'}
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-7 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'بناء خطة التوجيه (RoutingEngine)' : 'Routing Plan Builder'}
            </h2>
            <button
              type="button"
              onClick={() => {
                setMode('SPLIT_TUNNEL');
                setIpStackMode('IPV4_ONLY');
                setAllowedText('10.0.0.0/8\n10.2.0.0/16');
              }}
              className="text-xs font-medium text-[#1E40AF] hover:underline cursor-pointer"
            >
              {isAr ? 'حقن تداخل CIDR للاختبار' : 'Test CIDR Overlap'}
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label htmlFor="rt-mode" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'الوضع' : 'Tunnel Mode'}
              </label>
              <select
                id="rt-mode"
                value={mode}
                onChange={(e) => setMode(e.target.value as TunnelMode)}
                dir="ltr"
                className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg bg-white"
              >
                <option value="FULL_TUNNEL">FULL_TUNNEL</option>
                <option value="SPLIT_TUNNEL">SPLIT_TUNNEL</option>
              </select>
            </div>
            <div>
              <label htmlFor="rt-stack" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'المكدس' : 'IP Stack'}
              </label>
              <select
                id="rt-stack"
                value={ipStackMode}
                onChange={(e) => {
                  const next = e.target.value as IpStackMode;
                  setIpStackMode(next);
                  if (next === 'IPV4_ONLY') setAllowedText('0.0.0.0/0');
                  else if (next === 'IPV6_ONLY') setAllowedText('::/0');
                  else setAllowedText('0.0.0.0/0\n::/0');
                }}
                dir="ltr"
                className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg bg-white"
              >
                <option value="DUAL_STACK">DUAL_STACK</option>
                <option value="IPV4_ONLY">IPV4_ONLY</option>
                <option value="IPV6_ONLY">IPV6_ONLY</option>
              </select>
            </div>
            <div>
              <label htmlFor="rt-ep" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'IP الخادم (لكشف الحلقة)' : 'Server IP (Loop Check)'}
              </label>
              <input
                id="rt-ep"
                type="text"
                value={endpointIp}
                onChange={(e) => setEndpointIp(e.target.value)}
                dir="ltr"
                className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg bg-white"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="rt-allowed" className="block text-xs font-medium text-slate-700 mb-1">
                Allowed CIDRs
              </label>
              <textarea
                id="rt-allowed"
                rows={3}
                value={allowedText}
                onChange={(e) => setAllowedText(e.target.value)}
                dir="ltr"
                className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg bg-white"
              />
            </div>
            <div>
              <label htmlFor="rt-excl" className="block text-xs font-medium text-slate-700 mb-1">
                Excluded CIDRs
              </label>
              <textarea
                id="rt-excl"
                rows={3}
                value={excludedText}
                onChange={(e) => setExcludedText(e.target.value)}
                dir="ltr"
                placeholder="192.168.1.0/24"
                className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg bg-white"
              />
            </div>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-end gap-3">
            <div className="flex-1">
              <label htmlFor="rt-apps" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'تطبيقات مستثناة (Split Tunnel فقط)' : 'Excluded Apps (SPLIT_TUNNEL only)'}
              </label>
              <input
                id="rt-apps"
                type="text"
                value={excludedAppsText}
                onChange={(e) => setExcludedAppsText(e.target.value)}
                dir="ltr"
                placeholder="com.example.localapp"
                className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg bg-white"
              />
            </div>
            <label className="flex items-center gap-2 text-xs text-slate-700 pb-2 cursor-pointer whitespace-nowrap">
              <input
                type="checkbox"
                checked={allowLanBypass}
                onChange={(e) => setAllowLanBypass(e.target.checked)}
                className="accent-[#1E40AF]"
              />
              <span>allowLanBypass</span>
            </label>
          </div>

          {!routingResult.ok ? (
            <div className="p-3.5 rounded-lg bg-red-50 border border-red-200 text-xs font-mono text-red-800" dir="ltr">
              [{routingResult.error.code}] {routingResult.error.message}
            </div>
          ) : (
            <div className="space-y-3">
              <div className="text-xs text-emerald-700 font-medium">
                {routingResult.value.isFullTunnelEnforced
                  ? isAr ? 'تم التحقق: Full Tunnel صارم مفعّل دون أي استثناء.' : 'Validated: Strict Full Tunnel enforced with zero bypasses.'
                  : isAr ? 'تم التحقق: خطة توجيه مقيدة باستثناءات صريحة قابلة للتدقيق.' : 'Validated: Routing plan with explicit auditable exemptions.'}
              </div>
              <div className="border border-slate-200 rounded-lg overflow-hidden">
                <table className="w-full text-xs">
                  <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                    <tr>
                      <th className="px-3 py-2 text-start font-medium">CIDR</th>
                      <th className="px-3 py-2 text-start font-medium">{isAr ? 'الهدف' : 'Target'}</th>
                      <th className="px-3 py-2 text-start font-medium">{isAr ? 'السبب' : 'Reason'}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {routingResult.value.routes.map((r, idx) => (
                      <tr key={`${r.cidr.normalized}-${idx}`}>
                        <td className="px-3 py-2 font-mono text-slate-800" dir="ltr">{r.cidr.normalized}</td>
                        <td
                          className={`px-3 py-2 font-mono font-medium ${
                            r.target === 'TUNNEL'
                              ? 'text-emerald-700'
                              : r.target === 'BLACKHOLE'
                                ? 'text-red-700'
                                : 'text-amber-700'
                          }`}
                          dir="ltr"
                        >
                          {r.target}
                        </td>
                        <td className="px-3 py-2 text-slate-600">{r.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </section>

        <section className="xl:col-span-5 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900">
            {isAr ? 'محرك DNS (DnsEngine)' : 'DNS Policy Engine'}
          </h2>
          <div>
            <label htmlFor="dns-res" className="block text-xs font-medium text-slate-700 mb-1">
              {isAr ? 'خوادم DNS (IPv4/IPv6)' : 'DNS Resolvers (IPv4/IPv6)'}
            </label>
            <textarea
              id="dns-res"
              rows={2}
              value={resolversText}
              onChange={(e) => setResolversText(e.target.value)}
              dir="ltr"
              className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg bg-white"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="dns-state" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'حالة النفق' : 'Tunnel State'}
              </label>
              <select
                id="dns-state"
                value={dnsTunnelState}
                onChange={(e) => setDnsTunnelState(e.target.value as TunnelState)}
                dir="ltr"
                className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg bg-white"
              >
                <option value={TunnelState.CONNECTED}>CONNECTED</option>
                <option value={TunnelState.RECONNECTING}>RECONNECTING</option>
                <option value={TunnelState.DISCONNECTING}>DISCONNECTING</option>
                <option value={TunnelState.DISCONNECTED}>DISCONNECTED</option>
              </select>
            </div>
            <div>
              <label htmlFor="dns-ev" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'الحدث' : 'DNS Event'}
              </label>
              <select
                id="dns-ev"
                value={dnsEvent}
                onChange={(e) => setDnsEvent(e.target.value as DnsEventType)}
                dir="ltr"
                className="w-full px-3 py-2 font-mono text-xs border border-slate-300 rounded-lg bg-white"
              >
                <option value="NORMAL">NORMAL</option>
                <option value="TIMEOUT">TIMEOUT</option>
                <option value="CORRUPT_RESPONSE">CORRUPT_RESPONSE</option>
                <option value="UNREACHABLE">UNREACHABLE</option>
                <option value="CONFIG_TAMPERED">CONFIG_TAMPERED</option>
                <option value="NETWORK_SWITCH">NETWORK_SWITCH</option>
              </select>
            </div>
          </div>

          <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={dnsThroughTunnel}
              onChange={(e) => setDnsThroughTunnel(e.target.checked)}
              className="accent-[#1E40AF]"
            />
            <span>dnsThroughTunnel</span>
          </label>

          <p className="text-[11px] font-mono text-slate-500 truncate" dir="ltr">
            SHA-256: {sha256Preview}
          </p>

          <div
            className={`p-4 rounded-lg border space-y-1.5 ${
              dnsResult.allowed
                ? 'bg-emerald-50 border-emerald-200'
                : 'bg-red-50 border-red-200'
            }`}
          >
            <p
              className={`font-mono text-sm font-semibold ${
                dnsResult.allowed ? 'text-emerald-800' : 'text-red-800'
              }`}
              dir="ltr"
            >
              {dnsResult.action}
            </p>
            <p className="text-xs text-slate-700">{dnsResult.reason}</p>
            <p className="text-xs font-mono text-slate-600" dir="ltr">
              leakRiskDetected={String(dnsResult.leakRiskDetected)} · cacheCleared={String(dnsResult.cacheCleared)}
            </p>
          </div>
        </section>
      </div>
    </div>
  );
}
