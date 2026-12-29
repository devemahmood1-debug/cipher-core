import { useState } from 'react';
import {
  DiagnosticsEngine,
  KeyHandle,
  KeyManagementEngine,
  ServerConfigEngine,
  TrustRootStore,
  extractCanonicalServerPayload,
  generateEd25519TestKeyPair,
  signEd25519Payload,
} from '../../core';
import { WireGuardProtocolAdapter } from '../../protocol';
import { Lang } from '../lib/i18n';

interface KeysProtocolViewProps {
  lang: Lang;
  keyEngine: KeyManagementEngine;
  diagnostics: DiagnosticsEngine;
  trustStore: TrustRootStore;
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
  configurationVersion: 1 as const,
};

export function KeysProtocolView({
  lang,
  keyEngine,
  diagnostics,
  trustStore,
  serverEngine,
}: KeysProtocolViewProps) {
  const isAr = lang === 'ar';
  const [handles, setHandles] = useState<readonly KeyHandle[]>(() => keyEngine.listHandles());
  const [keyMessage, setKeyMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [serverJson, setServerJson] = useState(() =>
    JSON.stringify(OFFLINE_TEST_FIXTURE_BASE, null, 2)
  );
  const [serverMsg, setServerMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [importedServers, setImportedServers] = useState(() => serverEngine.list());
  const [wgCheckMsg, setWgCheckMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const syncHandles = () => setHandles([...keyEngine.listHandles()]);

  const handleGenerateDev = () => {
    const res = keyEngine.generateDevKeySlot();
    setKeyMessage(
      res.ok
        ? {
            ok: true,
            text: `Created ${res.value.keyId} (${res.value.environment}, publicKeyBase64=null, zeroization=${res.value.zeroizationGuarantee})`,
          }
        : { ok: false, text: `[${res.error.code}] ${res.error.message}` }
    );
    syncHandles();
  };

  const handleTryProdKey = () => {
    const res = keyEngine.generateProductionKey();
    setKeyMessage(
      res.ok
        ? { ok: true, text: 'Unexpected success' }
        : { ok: false, text: `[${res.error.code}] ${res.error.message}` }
    );
    syncHandles();
  };

  const handleRotate = () => {
    const res = keyEngine.rotateDevKey();
    setKeyMessage(
      res.ok
        ? { ok: true, text: `Rotated to ${res.value.keyId}; previous entropy slot best-effort zeroized.` }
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
        ? { ok: true, text: `Revoked & best-effort zeroized ${keyId}` }
        : { ok: false, text: `[${res.error.code}] ${res.error.message}` }
    );
    syncHandles();
  };

  const handleSignWithEphemeralEd25519 = async () => {
    const kp = await generateEd25519TestKeyPair();
    if (!kp.ok) {
      setServerMsg({ ok: false, text: `[${kp.error.code}] ${kp.error.message}` });
      return;
    }
    const keyId = `ephemeral-ed25519-${trustStore.listKeys().length + 1}`;
    trustStore.addTrustedKey({
      keyId,
      algorithm: 'Ed25519',
      publicKeySpkiBase64: kp.value.publicKeySpkiBase64,
    });
    const canonical = extractCanonicalServerPayload(OFFLINE_TEST_FIXTURE_BASE);
    const sig = await signEd25519Payload(canonical, kp.value.privateKey);
    if (!sig.ok) {
      setServerMsg({ ok: false, text: `[${sig.error.code}] ${sig.error.message}` });
      return;
    }
    setServerJson(
      JSON.stringify(
        {
          ...OFFLINE_TEST_FIXTURE_BASE,
          healthState: 'VERIFIED', // intentionally spoofed to prove engine overrides to UNVERIFIED_OFFLINE
          signature: {
            keyId,
            algorithm: 'Ed25519',
            signatureBase64: sig.value,
          },
        },
        null,
        2
      )
    );
    setServerMsg({
      ok: true,
      text: `Signed with ephemeral WebCrypto Ed25519 key "${keyId}" (added to session TrustRootStore). Click Validate & Import.`,
    });
  };

  const handleImportServer = async () => {
    const res = await serverEngine.importJson(serverJson);
    if (res.ok) {
      setServerMsg({
        ok: true,
        text: `Imported "${res.value.serverId}" · auth=${res.value.authenticityStatus} · health=${res.value.healthState}`,
      });
      setImportedServers([...serverEngine.list()]);
    } else {
      setServerMsg({ ok: false, text: `[${res.error.code}] ${res.error.message}` });
    }
  };

  const handleWireGuardCheck = async (mode: 'raw' | 'execute') => {
    const wg = new WireGuardProtocolAdapter();
    if (mode === 'raw') {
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
    } else {
      const res = await wg.prepareSession({
        privateKeyHandleId: 'dev-key-v1',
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
          ? { ok: true, text: 'Session created' }
          : { ok: false, text: `[${res.error.code}] ${res.error.message}` }
      );
    }
  };

  const logEntries = diagnostics.getEntries().slice(-6).reverse();

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-200">
        <h1 className="text-xl font-semibold text-slate-900">
          {isAr ? 'إدارة المفاتيح، التوقيع Ed25519، وحد WireGuard' : 'Key Management, Ed25519 TrustRoot & WireGuard Boundary'}
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          {isAr
            ? 'لا يتم اختراع مفاتيح عامة وهمية في JS؛ وتُرفض ملفات الخوادم غير الموقّعة افتراضياً حتى تُوقَّع بمفتاح موثوق في TrustRootStore.'
            : 'Never invents fake random WireGuard public keys in JS. Unsigned server configs are rejected by default without a TrustRootStore Ed25519 signature.'}
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-6 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'مفاتيح التطوير المعزولة (KeyManagementEngine)' : 'Key Management (Honest JS Boundary)'}
            </h2>
            <span className="text-xs text-amber-700 font-mono" dir="ltr">BEST_EFFORT_JS</span>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={handleGenerateDev}
              className="px-3.5 py-2 text-xs font-medium text-white bg-[#1E40AF] hover:bg-[#1E3A8A] rounded-lg cursor-pointer whitespace-nowrap"
            >
              {isAr ? 'توليد Dev Slot' : 'Generate Dev Slot'}
            </button>
            <button
              type="button"
              onClick={handleTryProdKey}
              className="px-3.5 py-2 text-xs font-medium text-red-700 bg-red-50 border border-red-200 hover:bg-red-100 rounded-lg cursor-pointer whitespace-nowrap"
            >
              {isAr ? 'طلب مفتاح إنتاج (يرفض)' : 'Try Prod Key (Fails Closed)'}
            </button>
            <button
              type="button"
              onClick={handleRotate}
              className="px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg cursor-pointer whitespace-nowrap"
            >
              {isAr ? 'تدوير' : 'Rotate'}
            </button>
            <button
              type="button"
              onClick={handleAttemptExport}
              className="px-3.5 py-2 text-xs font-medium text-amber-800 bg-amber-50 border border-amber-200 hover:bg-amber-100 rounded-lg cursor-pointer whitespace-nowrap"
            >
              {isAr ? 'محاولة تصدير' : 'Try Export'}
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
              {isAr ? 'لا توجد مقابض مفاتيح بعد.' : 'No dev key handles yet.'}
            </p>
          ) : (
            <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg overflow-hidden">
              {handles.map((h) => (
                <div key={h.keyId} className="px-3 py-2.5 flex items-center justify-between gap-3 text-xs">
                  <div className="font-mono min-w-0" dir="ltr">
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
                    <span className="text-slate-400 ms-2">
                      pub={h.publicKeyBase64 ?? 'null (native X25519 required)'}
                    </span>
                  </div>
                  {h.status !== 'REVOKED' && (
                    <button
                      type="button"
                      onClick={() => handleRevoke(h.keyId)}
                      className="text-red-700 hover:underline font-medium cursor-pointer shrink-0"
                    >
                      {isAr ? 'إبطال' : 'Revoke'}
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}

          <div className="pt-4 border-t border-slate-200 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-900">
                {isAr ? 'عقد WireGuard (NOT IMPLEMENTED)' : 'WireGuard Boundary (NOT IMPLEMENTED)'}
              </span>
              <div className="flex gap-3">
                <button
                  type="button"
                  onClick={() => handleWireGuardCheck('raw')}
                  className="text-xs font-medium text-[#1E40AF] hover:underline cursor-pointer"
                >
                  {isAr ? 'رفض مفتاح خام' : 'Reject Raw Key'}
                </button>
                <button
                  type="button"
                  onClick={() => handleWireGuardCheck('execute')}
                  className="text-xs font-medium text-amber-800 hover:underline cursor-pointer"
                >
                  {isAr ? 'محاولة إنشاء جلسة' : 'Try prepareSession()'}
                </button>
              </div>
            </div>
            {wgCheckMsg && (
              <p className="p-2.5 rounded-lg bg-red-50 border border-red-200 text-xs font-mono text-red-800" dir="ltr">
                {wgCheckMsg.text}
              </p>
            )}
          </div>
        </section>

        <section className="xl:col-span-6 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">
              {isAr ? 'استيراد خادم موقّع بـ Ed25519' : 'Signed Server Import (Ed25519 TrustRootStore)'}
            </h2>
            <span className="text-xs text-slate-500 font-mono" dir="ltr">
              roots={trustStore.listKeys().length}
            </span>
          </div>

          <textarea
            aria-label={isAr ? 'بيانات JSON للتحقق' : 'Server config JSON payload'}
            rows={10}
            value={serverJson}
            onChange={(e) => setServerJson(e.target.value)}
            dir="ltr"
            className="w-full p-3 font-mono text-xs bg-slate-50 border border-slate-300 rounded-lg"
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
              onClick={handleSignWithEphemeralEd25519}
              className="px-3.5 py-2 text-xs font-medium text-[#1E40AF] bg-blue-50 border border-blue-200 hover:bg-blue-100 rounded-lg cursor-pointer"
            >
              {isAr ? 'توقيع بمفتاح Ed25519 مؤقت' : 'Sign with Ephemeral Ed25519'}
            </button>
            <button
              type="button"
              onClick={() =>
                setServerJson('{"nested":{"__proto__":{"tampered":true}},"serverId":"bad-01"}')
              }
              className="px-3 py-2 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg cursor-pointer"
            >
              {isAr ? 'حمولة __proto__ متداخلة' : 'Nested __proto__'}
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
                <div key={s.serverId} className="px-3 py-2 flex items-center justify-between gap-2 text-xs font-mono" dir="ltr">
                  <span className="text-slate-800 truncate">{s.serverId} · {s.authenticityStatus}</span>
                  <span className="text-slate-500 shrink-0">{s.healthState}</span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">
            {isAr ? 'سجل التشخيص المنقّح (صفر أسرار)' : 'Redacted Diagnostics Log (Zero Secrets)'}
          </h2>
          <span className="text-xs font-mono text-slate-500" dir="ltr">PEM · Bearer · WG → [REDACTED]</span>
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
