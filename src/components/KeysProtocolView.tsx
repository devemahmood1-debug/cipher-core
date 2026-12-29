import { useState } from 'react';
import {
  DiagnosticsEngine,
  KeyHandle,
  KeyManagementEngine,
  ServerConfigEngine,
  computeServerFingerprint,
} from '../../core';
import { WireGuardProtocolAdapter } from '../../protocol';
import { Lang } from '../lib/i18n';

interface KeysProtocolViewProps {
  lang: Lang;
  keyEngine: KeyManagementEngine;
  diagnostics: DiagnosticsEngine;
  serverEngine: ServerConfigEngine;
}

const OFFLINE_TEST_FIXTURE_BASE = {
  serverId: 'offline-schema-fixture-01',
  country: 'TestOnly',
  city: 'LocalSandbox',
  endpoint: '198.51.100.10:51820',
  publicKey: 'c3Ryb25nLXRlc3Qta2V5LWZvci1vZmZsaW5lLTAwMDE=',
  protocol: 'WIREGUARD' as const,
  supportedIpVersions: [4, 6] as const,
  mtu: 1420,
  healthState: 'UNVERIFIED_OFFLINE' as const,
  lastVerifiedTimestamp: null,
  configurationVersion: 1,
};

export function KeysProtocolView({
  lang,
  keyEngine,
  diagnostics,
  serverEngine,
}: KeysProtocolViewProps) {
  const isAr = lang === 'ar';
  const [handles, setHandles] = useState<readonly KeyHandle[]>(() => keyEngine.listHandles());
  const [keyMessage, setKeyMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [serverJson, setServerJson] = useState(() =>
    JSON.stringify(
      {
        ...OFFLINE_TEST_FIXTURE_BASE,
        integrityFingerprint: computeServerFingerprint(OFFLINE_TEST_FIXTURE_BASE),
      },
      null,
      2
    )
  );
  const [serverMsg, setServerMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [importedServers, setImportedServers] = useState(() => serverEngine.list());
  const [wgCheckMsg, setWgCheckMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const syncHandles = () => setHandles([...keyEngine.listHandles()]);

  const handleGenerate = () => {
    const res = keyEngine.generateKeySlot();
    setKeyMessage(
      res.ok
        ? { ok: true, text: isAr ? `تم إنشاء مقبض مفتاح معزول: ${res.value.keyId}` : `Created isolated handle: ${res.value.keyId}` }
        : { ok: false, text: `[${res.error.code}] ${res.error.message}` }
    );
    syncHandles();
  };

  const handleRotate = () => {
    const res = keyEngine.rotateKey();
    setKeyMessage(
      res.ok
        ? { ok: true, text: isAr ? `تم تدوير المفتاح إلى ${res.value.keyId} وتصفير المفتاح السابق.` : `Rotated to ${res.value.keyId}; previous slot zeroized.` }
        : { ok: false, text: `[${res.error.code}] ${res.error.message}` }
    );
    syncHandles();
  };

  const handleAttemptExport = () => {
    const res = keyEngine.attemptExportPrivateKey('ui-workbench');
    if (!res.ok) {
      setKeyMessage({ ok: false, text: `[${res.error.code}] ${res.error.message}` });
    }
    syncHandles();
  };

  const handleRevoke = (keyId: string) => {
    const res = keyEngine.revokeKey(keyId);
    setKeyMessage(
      res.ok
        ? { ok: true, text: isAr ? `تم إبطال وتصفير ${keyId}` : `Revoked & zeroized ${keyId}` }
        : { ok: false, text: `[${res.error.code}] ${res.error.message}` }
    );
    syncHandles();
  };

  const handleImportServer = () => {
    const res = serverEngine.importJson(serverJson);
    if (res.ok) {
      setServerMsg({
        ok: true,
        text: isAr
          ? `تم التحقق من مخطط السجل المحلي "${res.value.serverId}" (غير متصل فعلياً).`
          : `Schema validated offline fixture "${res.value.serverId}" (not live).`,
      });
      setImportedServers([...serverEngine.list()]);
    } else {
      setServerMsg({ ok: false, text: `[${res.error.code}] ${res.error.message}` });
    }
  };

  const handleWireGuardRawKeyTest = () => {
    const wg = new WireGuardProtocolAdapter();
    const res = wg.validateConfig({
      privateKeyHandleId: OFFLINE_TEST_FIXTURE_BASE.publicKey,
      addresses: ['10.8.0.2/32'],
      dnsServers: ['10.64.0.1'],
      mtu: 1420,
      peer: {
        publicKey: OFFLINE_TEST_FIXTURE_BASE.publicKey,
        endpoint: OFFLINE_TEST_FIXTURE_BASE.endpoint,
        allowedIps: ['0.0.0.0/0', '::/0'],
        persistentKeepaliveSeconds: 25,
      },
    });
    setWgCheckMsg(
      res.ok
        ? { ok: true, text: 'Accepted' }
        : { ok: false, text: `[${res.error.code}] ${res.error.message}` }
    );
  };

  const logEntries = diagnostics.getEntries().slice(-6).reverse();

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-200">
        <h1 className="text-xl font-semibold text-slate-900">
          {isAr ? 'إدارة المفاتيح، حدود WireGuard، ومدقق ملفات الخوادم' : 'Key Management, WireGuard Boundary & Server Import'}
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          {isAr
            ? 'لا يتم تخزين أو تصدير المفاتيح الخاصة كنصوص صريحة. ملفات الخوادم هنا نماذج اختبار مخطط (RFC 5737) وليست خوادم متصلة.'
            : 'Private keys are never exposed outside isolated handles. Server JSON uses RFC 5737 test addresses — zero live VPN servers.'}
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Key Management */}
        <section className="xl:col-span-6 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'مفاتيح معزولة (KeyManagementEngine)' : 'Isolated Key Slots'}
            </h2>
            <span className="text-xs text-slate-500 font-mono" dir="ltr">CSPRNG · No export</span>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={handleGenerate}
              className="px-3.5 py-2 text-xs font-medium text-white bg-[#1E40AF] hover:bg-[#1E3A8A] rounded-lg cursor-pointer whitespace-nowrap"
            >
              {isAr ? 'توليد مقبض جديد' : 'Generate Key Slot'}
            </button>
            <button
              type="button"
              onClick={handleRotate}
              className="px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer whitespace-nowrap"
            >
              {isAr ? 'تدوير المفتاح' : 'Rotate Key'}
            </button>
            <button
              type="button"
              onClick={handleAttemptExport}
              className="px-3.5 py-2 text-xs font-medium text-amber-800 bg-amber-50 border border-amber-200 hover:bg-amber-100 rounded-lg cursor-pointer whitespace-nowrap"
            >
              {isAr ? 'محاولة تصدير Private Key' : 'Attempt Private Key Export'}
            </button>
          </div>

          {keyMessage && (
            <div
              className={`p-3 rounded-lg border text-xs font-mono ${
                keyMessage.ok
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                  : 'bg-red-50 border-red-200 text-red-800'
              }`}
              dir="ltr"
            >
              {keyMessage.text}
            </div>
          )}

          {handles.length === 0 ? (
            <p className="text-xs text-slate-500 py-5 text-center border border-dashed border-slate-200 rounded-lg">
              {isAr ? 'لا توجد مقابض مفاتيح بعد. أنشئ مقبضاً للاختبار.' : 'No key handles yet. Generate one to test lifecycle.'}
            </p>
          ) : (
            <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
              {handles.map((h) => (
                <div key={h.keyId} className="px-3 py-2.5 flex items-center justify-between gap-3 text-xs">
                  <div className="font-mono" dir="ltr">
                    <span className="font-medium text-slate-900">{h.keyId}</span>
                    <span className="text-slate-300 mx-1.5">·</span>
                    <span
                      className={
                        h.status === 'ACTIVE'
                          ? 'text-emerald-700'
                          : h.status === 'ROTATED'
                            ? 'text-amber-700'
                            : 'text-red-700'
                      }
                    >
                      {h.status}
                    </span>
                    <span className="text-slate-400 ms-2">{h.publicKeyBase64.slice(0, 10)}…</span>
                  </div>
                  {h.status !== 'REVOKED' && (
                    <button
                      type="button"
                      onClick={() => handleRevoke(h.keyId)}
                      className="text-red-700 hover:underline font-medium cursor-pointer"
                    >
                      {isAr ? 'إبطال' : 'Revoke'}
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}

          {/* WireGuard Boundary Quick Check */}
          <div className="pt-4 border-t border-slate-200 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-900">
                {isAr ? 'عقد WireGuard (منع المفتاح الخام)' : 'WireGuard Contract Check'}
              </span>
              <button
                type="button"
                onClick={handleWireGuardRawKeyTest}
                className="text-xs font-medium text-[#1E40AF] hover:underline cursor-pointer"
              >
                {isAr ? 'اختبر تمرير مفتاح خام' : 'Test Raw Key Rejection'}
              </button>
            </div>
            {wgCheckMsg && (
              <p className="p-2.5 rounded-lg bg-red-50 border border-red-200 text-xs font-mono text-red-800" dir="ltr">
                {wgCheckMsg.text}
              </p>
            )}
          </div>
        </section>

        {/* Server Import Validator */}
        <section className="xl:col-span-6 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'استيراد مخطط خادم محلي (Offline Fixture)' : 'Offline Server Schema Validator'}
            </h2>
            <span className="text-xs text-amber-700 font-medium">
              {isAr ? 'غير متصل فعلياً' : 'Non-live test fixture'}
            </span>
          </div>

          <textarea
            aria-label={isAr ? 'بيانات JSON للتحقق' : 'Server config JSON payload'}
            rows={10}
            value={serverJson}
            onChange={(e) => setServerJson(e.target.value)}
            dir="ltr"
            className="w-full p-3 font-mono text-xs bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1E40AF]/30"
          />

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={handleImportServer}
              className="px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg cursor-pointer"
            >
              {isAr ? 'تحقق واستورد' : 'Validate & Import'}
            </button>
            <button
              type="button"
              onClick={() =>
                setServerJson(
                  '{"__proto__":{"tampered":true},"serverId":"bad-01","endpoint":"127.0.0.1:0"}'
                )
              }
              className="px-3 py-2 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg cursor-pointer"
            >
              {isAr ? 'حمولة __proto__ تالفة' : 'Load Malformed Payload'}
            </button>
          </div>

          {serverMsg && (
            <div
              className={`p-3 rounded-lg border text-xs font-mono ${
                serverMsg.ok
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                  : 'bg-red-50 border-red-200 text-red-800'
              }`}
              dir="ltr"
            >
              {serverMsg.text}
            </div>
          )}

          {importedServers.length > 0 && (
            <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg">
              {importedServers.map((s) => (
                <div key={s.serverId} className="px-3 py-2 flex items-center justify-between text-xs font-mono" dir="ltr">
                  <span className="text-slate-800">{s.serverId} · {s.endpoint}</span>
                  <span className="text-slate-500">{s.healthState}</span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Redacted Diagnostics Preview */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">
            {isAr ? 'سجل التشخيص المنقّح (صفر أسرار)' : 'Redacted Diagnostics Log (Zero Secrets)'}
          </h2>
          <span className="text-xs font-mono text-slate-500" dir="ltr">privateKey → [REDACTED]</span>
        </div>
        {logEntries.length === 0 ? (
          <p className="p-5 text-xs text-slate-500 text-center">
            {isAr ? 'لا توجد أحداث مسجلة بعد.' : 'No diagnostic events recorded yet.'}
          </p>
        ) : (
          <div className="divide-y divide-slate-100 font-mono text-xs" dir="ltr">
            {logEntries.map((entry) => (
              <div key={entry.id} className="px-5 py-2.5 flex flex-wrap gap-x-3 gap-y-1">
                <span className="text-slate-400">#{entry.id}</span>
                <span
                  className={
                    entry.level === 'SECURITY'
                      ? 'text-amber-700 font-semibold'
                      : entry.level === 'ERROR'
                        ? 'text-red-700 font-semibold'
                        : 'text-slate-600'
                  }
                >
                  {entry.level}
                </span>
                <span className="text-slate-800">{entry.component}: {entry.message}</span>
                {entry.context && (
                  <span className="text-slate-500">{JSON.stringify(entry.context)}</span>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
