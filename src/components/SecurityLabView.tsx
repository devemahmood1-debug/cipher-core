import { useMemo, useState } from 'react';
import {
  ALL_TUNNEL_STATES,
  ControlEndpointToken,
  IpStackMode,
  NetworkKind,
  NetworkLifecycleState,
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
  const [networkLifecycle, setNetworkLifecycle] = useState<NetworkLifecycleState>('ACTIVE');
  const [tunInterfaceUp, setTunInterfaceUp] = useState(true);
  const [dnsHealthy, setDnsHealthy] = useState(true);
  const [ipv4RouteHealthy, setIpv4RouteHealthy] = useState(true);
  const [ipv6RouteHealthy, setIpv6RouteHealthy] = useState(true);
  const [configTampered, setConfigTampered] = useState(false);

  const [ipStackMode, setIpStackMode] = useState<IpStackMode>('DUAL_STACK');
  const [allowLanBypass, setAllowLanBypass] = useState(false);

  const [destIp, setDestIp] = useState('203.0.113.42');
  const [destPort, setDestPort] = useState(51820);
  const [protocol, setProtocol] = useState<PacketProtocol>('TCP');
  const [tokenMode, setTokenMode] = useState<'NONE' | 'VALID' | 'FORGED'>('NONE');
  const [downgradeFeedback, setDowngradeFeedback] = useState<string | null>(null);

  const engineBundle = useMemo(() => {
    const engine = new SecurityEngine({
      ...SECURE_DEFAULT_POLICY,
      ipStackMode,
      allowLanBypass,
    });
    const minted = engine.issueControlEndpointToken('203.0.113.42', 51820, 60_000);
    return { engine, validToken: minted.ok ? minted.value : undefined };
  }, [ipStackMode, allowLanBypass]);

  const activeToken: ControlEndpointToken | undefined =
    tokenMode === 'VALID'
      ? engineBundle.validToken
      : tokenMode === 'FORGED'
        ? {
            endpointIp: destIp,
            port: destPort,
            expiresAtMs: Date.now() + 60_000,
            __cipherControlTokenId: 'forged-ui-token-0000',
          }
        : undefined;

  const decision = useMemo(() => {
    return engineBundle.engine.evaluatePacket(
      {
        destinationIp: destIp,
        destinationPort: destPort,
        protocol,
        controlToken: activeToken,
      },
      {
        tunnelState: envTunnelState,
        tunInterfaceUp,
        dnsHealthy,
        network,
        networkLifecycle,
        configTampered,
        ipv4RouteHealthy,
        ipv6RouteHealthy,
      }
    );
  }, [
    engineBundle,
    destIp,
    destPort,
    protocol,
    activeToken,
    envTunnelState,
    tunInterfaceUp,
    dnsHealthy,
    network,
    networkLifecycle,
    configTampered,
    ipv4RouteHealthy,
    ipv6RouteHealthy,
  ]);

  const applyPreset = (
    preset: 'healthy' | 'tun_drop' | 'handover' | 'ipv6_fail' | 'dns_fail' | 'tamper' | 'control_valid' | 'control_forged'
  ) => {
    setEnvTunnelState(TunnelState.CONNECTED);
    setNetwork('WIFI');
    setNetworkLifecycle('ACTIVE');
    setTunInterfaceUp(true);
    setDnsHealthy(true);
    setIpv4RouteHealthy(true);
    setIpv6RouteHealthy(true);
    setConfigTampered(false);
    setTokenMode('NONE');
    setIpStackMode('DUAL_STACK');
    setDestPort(51820);

    if (preset === 'healthy') {
      setDestIp('203.0.113.42');
      setProtocol('TCP');
    } else if (preset === 'tun_drop') {
      setTunInterfaceUp(false);
      setDestIp('203.0.113.42');
      setProtocol('TCP');
    } else if (preset === 'handover') {
      setNetwork('CELLULAR');
      setNetworkLifecycle('REVALIDATING');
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
    } else if (preset === 'control_valid') {
      setEnvTunnelState(TunnelState.CONNECTING);
      setTunInterfaceUp(false);
      setDestIp('203.0.113.42');
      setProtocol('UDP');
      setTokenMode('VALID');
    } else if (preset === 'control_forged') {
      setEnvTunnelState(TunnelState.CONNECTING);
      setTunInterfaceUp(false);
      setDestIp('203.0.113.42');
      setProtocol('UDP');
      setTokenMode('FORGED');
    }
  };

  const handleTestDowngrade = () => {
    const res = engineBundle.engine.updatePolicy({
      ...engineBundle.engine.getPolicy(),
      killSwitchEnabled: false,
      dnsThroughTunnel: false,
    });
    setDowngradeFeedback(
      res.ok
        ? 'Unexpected downgrade accepted'
        : `[${res.error.code}] ${res.error.message}`
    );
  };

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-200">
        <h1 className="text-xl font-semibold text-slate-900">
          {isAr ? 'مقيّم سياسات الأمان ورموز التحكم (Fail-Closed)' : 'Security Policy Engine & Scoped Control Tokens'}
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          {isAr
            ? 'تمت إزالة تجاوز boolean؛ مقبس التحكم يحتاج رمز ControlEndpointToken صادراً من المحرك ومربوطاً بعنوان ومنفذ وTTL.'
            : 'Boolean bypass removed. Control egress requires an engine-minted, endpoint+port+TTL-scoped ControlEndpointToken.'}
        </p>
      </div>

      <div className="flex flex-wrap gap-2">
        {[
          { id: 'healthy', label: isAr ? 'نفق سليم' : 'Healthy Tunnel' },
          { id: 'tun_drop', label: isAr ? 'فقدان TUN' : 'TUN Lost' },
          { id: 'handover', label: isAr ? 'إعادة تحقق الشبكة' : 'REVALIDATING' },
          { id: 'ipv6_fail', label: isAr ? 'فشل IPv6' : 'IPv6 Fail' },
          { id: 'dns_fail', label: isAr ? 'فشل DNS' : 'DNS Fail' },
          { id: 'tamper', label: isAr ? 'تلاعب' : 'Tampered' },
          { id: 'control_valid', label: isAr ? 'رمز تحكم صالح' : 'Valid Token' },
          { id: 'control_forged', label: isAr ? 'رمز تحكم مزوّر' : 'Forged Token' },
        ].map((p) => (
          <button
            key={p.id}
            type="button"
            onClick={() => applyPreset(p.id as Parameters<typeof applyPreset>[0])}
            className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg cursor-pointer whitespace-nowrap"
          >
            {p.label}
          </button>
        ))}
        <button
          type="button"
          onClick={handleTestDowngrade}
          className="px-3 py-1.5 text-xs font-medium text-amber-800 bg-amber-50 border border-amber-200 hover:bg-amber-100 rounded-lg cursor-pointer whitespace-nowrap"
        >
          {isAr ? 'اختبر خفض السياسة بصمت' : 'Test Silent Downgrade'}
        </button>
      </div>

      {downgradeFeedback && (
        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs font-mono text-red-800" dir="ltr">
          {downgradeFeedback}
        </div>
      )}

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
              {isAr ? 'قرار المحرك (مقيّم سياسة في الذاكرة)' : 'SecurityEngine Policy Decision (In-Memory)'}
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
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900">
            {isAr ? 'سياق الحزمة ورمز التحكم' : 'Packet Context & Control Token'}
          </h2>
          <div className="grid grid-cols-3 gap-3">
            <div className="col-span-2">
              <label htmlFor="sec-dest-ip" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'عنوان الوجهة' : 'Destination IP'}
              </label>
              <input
                id="sec-dest-ip"
                type="text"
                value={destIp}
                onChange={(e) => setDestIp(e.target.value)}
                dir="ltr"
                className="w-full px-3 py-2 font-mono text-xs bg-white border border-slate-300 rounded-lg"
              />
            </div>
            <div>
              <label htmlFor="sec-port" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'المنفذ' : 'Port'}
              </label>
              <input
                id="sec-port"
                type="number"
                value={destPort}
                onChange={(e) => setDestPort(Number(e.target.value) || 0)}
                dir="ltr"
                className="w-full px-3 py-2 font-mono text-xs bg-white border border-slate-300 rounded-lg"
              />
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3">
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
                {isAr ? 'وضع المكدس' : 'IP Stack'}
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
            <div>
              <label htmlFor="sec-token" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'رمز التحكم' : 'Control Token'}
              </label>
              <select
                id="sec-token"
                value={tokenMode}
                onChange={(e) => setTokenMode(e.target.value as typeof tokenMode)}
                dir="ltr"
                className="w-full px-3 py-2 font-mono text-xs bg-white border border-slate-300 rounded-lg"
              >
                <option value="NONE">NONE</option>
                <option value="VALID">VALID (203.0.113.42:51820)</option>
                <option value="FORGED">FORGED</option>
              </select>
            </div>
          </div>

          <label className="flex items-center gap-2.5 text-xs text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={allowLanBypass}
              onChange={(e) => setAllowLanBypass(e.target.checked)}
              className="rounded border-slate-300 accent-[#1E40AF]"
            />
            <span>{isAr ? 'السماح الصريح بالشبكة المحلية (allowLanBypass)' : 'Explicit LAN bypass (allowLanBypass)'}</span>
          </label>
        </section>

        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900">
            {isAr ? 'حالة البيئة ودورة حياة الشبكة' : 'Environment & NetworkStateEngine Lifecycle'}
          </h2>
          <div className="grid grid-cols-3 gap-3">
            <div>
              <label htmlFor="env-fsm" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'حالة النفق' : 'Tunnel State'}
              </label>
              <select
                id="env-fsm"
                value={envTunnelState}
                onChange={(e) => setEnvTunnelState(e.target.value as TunnelState)}
                dir="ltr"
                className="w-full px-2.5 py-2 font-mono text-xs bg-white border border-slate-300 rounded-lg"
              >
                {ALL_TUNNEL_STATES.map((s) => (
                  <option key={s} value={s}>{s}</option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="env-net" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'النقل' : 'Transport'}
              </label>
              <select
                id="env-net"
                value={network}
                onChange={(e) => setNetwork(e.target.value as NetworkKind)}
                dir="ltr"
                className="w-full px-2.5 py-2 font-mono text-xs bg-white border border-slate-300 rounded-lg"
              >
                <option value="WIFI">WIFI</option>
                <option value="CELLULAR">CELLULAR</option>
                <option value="ETHERNET">ETHERNET</option>
                <option value="TRANSITIONING">TRANSITIONING</option>
                <option value="NONE">NONE</option>
              </select>
            </div>
            <div>
              <label htmlFor="env-life" className="block text-xs font-medium text-slate-700 mb-1">
                {isAr ? 'دورة الشبكة' : 'Lifecycle'}
              </label>
              <select
                id="env-life"
                value={networkLifecycle}
                onChange={(e) => setNetworkLifecycle(e.target.value as NetworkLifecycleState)}
                dir="ltr"
                className="w-full px-2.5 py-2 font-mono text-xs bg-white border border-slate-300 rounded-lg"
              >
                <option value="ACTIVE">ACTIVE</option>
                <option value="TRANSITIONING">TRANSITIONING</option>
                <option value="REVALIDATING">REVALIDATING</option>
                <option value="UNAVAILABLE">UNAVAILABLE</option>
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
