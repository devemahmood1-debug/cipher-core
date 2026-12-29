import { useMemo, useState } from 'react';
import {
  ALL_TUNNEL_STATES,
  IpStackMode,
  NetworkKind,
  PacketProtocol,
  SECURE_DEFAULT_POLICY,
  SecurityEngine,
  TunnelState,
} from '../../core';
import { Lang } from '../lib/i18n';

interface SecurityLabViewProps {
  lang: Lang;
  tunnelState: TunnelState;
}

export function SecurityLabView({ lang, tunnelState }: SecurityLabViewProps) {
  const isAr = lang === 'ar';

  const [envTunnelState, setEnvTunnelState] = useState<TunnelState>(tunnelState);
  const [network, setNetwork] = useState<NetworkKind>('WIFI');
  const [tunInterfaceUp, setTunInterfaceUp] = useState(true);
  const [dnsHealthy, setDnsHealthy] = useState(true);
  const [ipv4RouteHealthy, setIpv4RouteHealthy] = useState(true);
  const [ipv6RouteHealthy, setIpv6RouteHealthy] = useState(true);
  const [configTampered, setConfigTampered] = useState(false);

  const [ipStackMode, setIpStackMode] = useState<IpStackMode>('DUAL_STACK');
  const [allowLanBypass, setAllowLanBypass] = useState(false);

  const [destIp, setDestIp] = useState('203.0.113.42');
  const [protocol, setProtocol] = useState<PacketProtocol>('TCP');
  const [isControlEndpoint, setIsControlEndpoint] = useState(false);

  const decision = useMemo(() => {
    const engine = new SecurityEngine({
      ...SECURE_DEFAULT_POLICY,
      ipStackMode,
      allowLanBypass,
    });
    return engine.evaluatePacket(
      {
        destinationIp: destIp,
        protocol,
        isTunnelControlEndpoint: isControlEndpoint,
      },
      {
        tunnelState: envTunnelState,
        tunInterfaceUp,
        dnsHealthy,
        network,
        configTampered,
        ipv4RouteHealthy,
        ipv6RouteHealthy,
      }
    );
  }, [
    envTunnelState,
    tunInterfaceUp,
    dnsHealthy,
    network,
    configTampered,
    ipv4RouteHealthy,
    ipv6RouteHealthy,
    ipStackMode,
    allowLanBypass,
    destIp,
    protocol,
    isControlEndpoint,
  ]);

  const applyPreset = (preset: 'healthy' | 'tun_drop' | 'handover' | 'ipv6_fail' | 'dns_fail' | 'tamper') => {
    setEnvTunnelState(TunnelState.CONNECTED);
    setNetwork('WIFI');
    setTunInterfaceUp(true);
    setDnsHealthy(true);
    setIpv4RouteHealthy(true);
    setIpv6RouteHealthy(true);
    setConfigTampered(false);
    setIsControlEndpoint(false);
    setIpStackMode('DUAL_STACK');

    if (preset === 'healthy') {
      setDestIp('203.0.113.42');
      setProtocol('TCP');
    } else if (preset === 'tun_drop') {
      setTunInterfaceUp(false);
      setDestIp('203.0.113.42');
      setProtocol('TCP');
    } else if (preset === 'handover') {
      setNetwork('TRANSITIONING');
      setDestIp('203.0.113.42');
      setProtocol('UDP');
    } else if (preset === 'ipv6_fail') {
      setIpv6RouteHealthy(false);
      setDestIp('2001:db8::99');
      setProtocol('TCP');
    } else if (preset === 'dns_fail') {
      setDnsHealthy(false);
      setDestIp('10.64.0.1');
      setProtocol('DNS');
    } else if (preset === 'tamper') {
      setConfigTampered(true);
      setDestIp('203.0.113.42');
      setProtocol('TCP');
    }
  };

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-200">
        <h1 className="text-xl font-semibold text-slate-900">
          {isAr ? 'مقيّم سياسات الأمان و Kill Switch (Fail-Closed)' : 'Security Engine & Kill Switch Policy Evaluator'}
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          {isAr
            ? 'لا يكتفي بمتغير boolean؛ يقيّم كل حزمة افتراضية مقابل 18 قاعدة حماية حقيقية داخل SecurityEngine.'
            : 'Evaluates modeled outbound packet decisions against all 18 real fail-closed SecurityEngine rules.'}
        </p>
      </div>

      {/* Quick fault scenarios */}
      <div className="flex flex-wrap gap-2">
        {[
          { id: 'healthy', label: isAr ? 'نفق سليم' : 'Healthy Tunnel' },
          { id: 'tun_drop', label: isAr ? 'فقدان واجهة TUN' : 'TUN Interface Lost' },
          { id: 'handover', label: isAr ? 'تبديل Wi-Fi ↔ 5G' : 'Wi-Fi ↔ Cellular Switch' },
          { id: 'ipv6_fail', label: isAr ? 'فشل مسار IPv6' : 'IPv6 Route Fail' },
          { id: 'dns_fail', label: isAr ? 'فشل DNS' : 'DNS Failure' },
          { id: 'tamper', label: isAr ? 'تلاعب بالإعدادات' : 'Config Tampered' },
        ].map((p) => (
          <button
            key={p.id}
            type="button"
            onClick={() => applyPreset(p.id as Parameters<typeof applyPreset>[0])}
            className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
          >
            {p.label}
          </button>
        ))}
      </div>

      {/* Decision Banner */}
      <section
        aria-live="polite"
        className={`p-6 rounded-xl border ${
          decision.verdict === 'DROP'
            ? 'bg-red-50/70 border-red-200'
            : decision.verdict === 'ALLOW_TUNNEL'
              ? 'bg-emerald-50/70 border-emerald-200'
              : 'bg-amber-50/70 border-amber-200'
        }`}
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <p className="text-xs font-medium text-slate-600">
              {isAr ? 'قرار المحرك الفعلي للحزمة' : 'Live SecurityEngine Decision'}
            </p>
            <p
              className={`mt-1 text-2xl font-mono font-semibold ${
                decision.verdict === 'DROP'
                  ? 'text-red-800'
                  : decision.verdict === 'ALLOW_TUNNEL'
                    ? 'text-emerald-800'
                    : 'text-amber-800'
              }`}
              dir="ltr"
            >
              {decision.verdict}
            </p>
          </div>
          <div className="text-start sm:text-end font-mono text-xs" dir="ltr">
            <p className="text-slate-800 font-semibold">{decision.ruleId}</p>
            {decision.errorCode && <p className="text-red-700 mt-0.5">{decision.errorCode}</p>}
          </div>
        </div>
        <p className="mt-3 text-sm text-slate-700">{decision.reason}</p>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Packet Input */}
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900">
            {isAr ? 'خصائص الحزمة الاختبارية' : 'Test Packet Context'}
          </h2>
          <div className="space-y-3">
            <div>
              <label htmlFor="sec-dest-ip" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'عنوان الوجهة (IPv4 أو IPv6)' : 'Destination IP (IPv4 or IPv6)'}
              </label>
              <input
                id="sec-dest-ip"
                type="text"
                value={destIp}
                onChange={(e) => setDestIp(e.target.value)}
                dir="ltr"
                className="w-full px-3 py-2 font-mono text-xs bg-white border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1E40AF]/30 focus:border-[#1E40AF]"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="sec-proto" className="block text-xs font-medium text-slate-700 mb-1">
                  {isAr ? 'البروتوكول' : 'Protocol'}
                </label>
                <select
                  id="sec-proto"
                  value={protocol}
                  onChange={(e) => setProtocol(e.target.value as PacketProtocol)}
                  dir="ltr"
                  className="w-full px-3 py-2 font-mono text-xs bg-white border border-slate-300 rounded-lg"
                >
                  <option value="TCP">TCP</option>
                  <option value="UDP">UDP</option>
                  <option value="DNS">DNS</option>
                  <option value="ICMP">ICMP</option>
                </select>
              </div>
              <div>
                <label htmlFor="sec-stack" className="block text-xs font-medium text-slate-700 mb-1">
                  {isAr ? 'وضع المكدس' : 'IP Stack Mode'}
                </label>
                <select
                  id="sec-stack"
                  value={ipStackMode}
                  onChange={(e) => setIpStackMode(e.target.value as IpStackMode)}
                  dir="ltr"
                  className="w-full px-3 py-2 font-mono text-xs bg-white border border-slate-300 rounded-lg"
                >
                  <option value="DUAL_STACK">DUAL_STACK</option>
                  <option value="IPV4_ONLY">IPV4_ONLY</option>
                  <option value="IPV6_ONLY">IPV6_ONLY</option>
                </select>
              </div>
            </div>

            <label className="flex items-center gap-2.5 text-xs text-slate-700 pt-1 cursor-pointer">
              <input
                type="checkbox"
                checked={isControlEndpoint}
                onChange={(e) => setIsControlEndpoint(e.target.checked)}
                className="rounded border-slate-300 accent-[#1E40AF]"
              />
              <span>{isAr ? 'مقبس محمي لنقطة نهاية النفق المشفر (VpnService.protect)' : 'Protected encrypted control endpoint socket'}</span>
            </label>
            <label className="flex items-center gap-2.5 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={allowLanBypass}
                onChange={(e) => setAllowLanBypass(e.target.checked)}
                className="rounded border-slate-300 accent-[#1E40AF]"
              />
              <span>{isAr ? 'السماح الصريح بالشبكة المحلية (allowLanBypass)' : 'Explicit LAN bypass (allowLanBypass)'}</span>
            </label>
          </div>
        </section>

        {/* Environment Fault Switches */}
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900">
            {isAr ? 'حالة البيئة وحقن الأعطال' : 'Environment State & Fault Injection'}
          </h2>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="env-fsm" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'حالة النفق' : 'Tunnel State'}
              </label>
              <select
                id="env-fsm"
                value={envTunnelState}
                onChange={(e) => setEnvTunnelState(e.target.value as TunnelState)}
                dir="ltr"
                className="w-full px-3 py-2 font-mono text-xs bg-white border border-slate-300 rounded-lg"
              >
                {ALL_TUNNEL_STATES.map((s) => (
                  <option key={s} value={s}>{s}</option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="env-net" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'حالة الشبكة' : 'Network'}
              </label>
              <select
                id="env-net"
                value={network}
                onChange={(e) => setNetwork(e.target.value as NetworkKind)}
                dir="ltr"
                className="w-full px-3 py-2 font-mono text-xs bg-white border border-slate-300 rounded-lg"
              >
                <option value="WIFI">WIFI</option>
                <option value="CELLULAR">CELLULAR</option>
                <option value="ETHERNET">ETHERNET</option>
                <option value="TRANSITIONING">TRANSITIONING</option>
                <option value="NONE">NONE</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 pt-1">
            {[
              { label: isAr ? 'واجهة TUN نشطة' : 'TUN interface up', value: tunInterfaceUp, set: setTunInterfaceUp },
              { label: isAr ? 'محلل DNS سليم' : 'DNS healthy', value: dnsHealthy, set: setDnsHealthy },
              { label: isAr ? 'مسار IPv4 سليم' : 'IPv4 route healthy', value: ipv4RouteHealthy, set: setIpv4RouteHealthy },
              { label: isAr ? 'مسار IPv6 سليم' : 'IPv6 route healthy', value: ipv6RouteHealthy, set: setIpv6RouteHealthy },
              { label: isAr ? 'محاكاة تلاعب بالإعدادات' : 'Config tampered', value: configTampered, set: setConfigTampered },
            ].map((item) => (
              <label key={item.label} className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={item.value}
                  onChange={(e) => item.set(e.target.checked)}
                  className="rounded border-slate-300 accent-[#1E40AF]"
                />
                <span>{item.label}</span>
              </label>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
