/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  FileCheck2,
  KeyRound,
  LayoutGrid,
  Menu,
  Network,
  Shield,
  X,
} from 'lucide-react';
import {
  DiagnosticsEngine,
  KeyManagementEngine,
  ResourceManager,
  ServerConfigEngine,
  TrustRootStore,
  TunnelEngine,
} from '../core';
import { COPY, Lang, ViewId } from './lib/i18n';
import { LiveCheckResult, runLiveBrowserSuite } from './lib/browserSuite';
import { OverviewView } from './components/OverviewView';
import { TunnelLabView } from './components/TunnelLabView';
import { SecurityLabView } from './components/SecurityLabView';
import { RoutingDnsLabView } from './components/RoutingDnsLabView';
import { KeysProtocolView } from './components/KeysProtocolView';
import { VerificationDocsView } from './components/VerificationDocsView';

const NAV_ITEMS: ReadonlyArray<{ id: ViewId; icon: typeof LayoutGrid }> = [
  { id: 'overview', icon: LayoutGrid },
  { id: 'tunnel', icon: Activity },
  { id: 'security', icon: Shield },
  { id: 'routing', icon: Network },
  { id: 'keys', icon: KeyRound },
  { id: 'verification', icon: FileCheck2 },
];

export default function App() {
  const [lang, setLang] = useState<Lang>('ar');
  const [activeView, setActiveView] = useState<ViewId>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [liveChecks, setLiveChecks] = useState<LiveCheckResult[] | null>(null);
  const [runningSuite, setRunningSuite] = useState(false);
  const [allowSimInLab, setAllowSimInLab] = useState(false);
  const [, setTick] = useState(0);

  // Core engine instances kept strictly decoupled from React rendering.
  // TunnelEngine rebuilds cleanly when the user toggles explicit simulation opt-in.
  const sharedCore = useMemo(() => {
    const diagnostics = new DiagnosticsEngine();
    const resources = new ResourceManager();
    const keys = new KeyManagementEngine({ diagnostics });
    const trustStore = new TrustRootStore();
    const servers = new ServerConfigEngine(trustStore);
    return { diagnostics, resources, keys, trustStore, servers };
  }, []);

  const tunnelEngine = useMemo(() => {
    return new TunnelEngine({
      diagnostics: sharedCore.diagnostics,
      resources: sharedCore.resources,
      allowSimulatedBackend: allowSimInLab,
    });
  }, [sharedCore, allowSimInLab]);

  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
  }, [lang]);

  const refreshCore = () => setTick((t) => t + 1);

  const handleRunSuite = async () => {
    setRunningSuite(true);
    const results = await runLiveBrowserSuite();
    setLiveChecks(results);
    setRunningSuite(false);
    setActiveView('verification');
  };

  const t = COPY[lang];
  const tunnelState = tunnelEngine.getState();
  const activeResources = sharedCore.resources.snapshot().activeCount;
  const history = tunnelEngine.getHistory();

  const renderNav = (onSelect?: () => void) => (
    <nav className="flex flex-col gap-1" aria-label={lang === 'ar' ? 'التنقل الرئيسي' : 'Primary navigation'}>
      {NAV_ITEMS.map(({ id, icon: Icon }) => {
        const active = activeView === id;
        return (
          <button
            key={id}
            type="button"
            onClick={() => {
              setActiveView(id);
              onSelect?.();
            }}
            className={`flex items-center gap-2.5 px-3 py-2 text-sm font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer text-start ${
              active
                ? 'bg-slate-900 text-white'
                : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
            }`}
          >
            <Icon className="w-4 h-4 shrink-0" />
            <span className="truncate">{t.nav[id]}</span>
          </button>
        );
      })}
    </nav>
  );

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-[#0F172A] flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col w-64 shrink-0 bg-white border-e border-slate-200 p-5 sticky top-0 h-screen justify-between">
        <div className="space-y-8">
          <div>
            <p className="text-base font-bold tracking-tight text-slate-900 font-mono" dir="ltr">
              {t.brand}
            </p>
            <p className="mt-1 text-xs text-slate-500 leading-relaxed">
              {t.offlineScope}
            </p>
          </div>
          {renderNav()}
        </div>

        <div className="pt-4 border-t border-slate-200 space-y-2 text-xs text-slate-500">
          <div className="flex items-center justify-between">
            <span>{lang === 'ar' ? 'وضع الشبكة' : 'Network Mode'}</span>
            <span className="font-mono text-slate-800" dir="ltr">Offline</span>
          </div>
          <div className="flex items-center justify-between">
            <span>{lang === 'ar' ? 'حالة النفق' : 'Tunnel'}</span>
            <span className="font-mono text-slate-800" dir="ltr">{tunnelState}</span>
          </div>
          <div className="flex items-center justify-between">
            <span>{lang === 'ar' ? 'نفق حقيقي؟' : 'Real Tunnel?'}</span>
            <span className="font-mono text-amber-700" dir="ltr">
              {tunnelEngine.isAuthenticatedRealTunnel() ? 'YES' : 'NO'}
            </span>
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/40"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-64 max-w-[80vw] bg-white h-full p-5 flex flex-col justify-between shadow-xl">
            <div className="space-y-6">
              <div className="flex items-center justify-between">
                <span className="font-mono font-bold text-sm text-slate-900" dir="ltr">
                  {t.brand}
                </span>
                <button
                  type="button"
                  onClick={() => setMobileMenuOpen(false)}
                  aria-label={t.closeMenu}
                  className="p-2 text-slate-600 hover:text-slate-900 rounded-lg cursor-pointer"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>
              {renderNav(() => setMobileMenuOpen(false))}
            </div>
            <p className="text-xs text-slate-500">{t.offlineScope}</p>
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-30 h-14 bg-white/95 backdrop-blur border-b border-slate-200 px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label={t.menuLabel}
              className="lg:hidden p-2 -ms-2 text-slate-600 hover:text-slate-900 rounded-lg cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>
            <span className="text-sm font-medium text-slate-900 truncate whitespace-nowrap">
              {t.nav[activeView]}
            </span>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setLang((prev) => (prev === 'ar' ? 'en' : 'ar'))}
              className="px-3 py-1.5 text-xs font-mono font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {t.langSwitch}
            </button>
            <button
              type="button"
              disabled={runningSuite}
              onClick={handleRunSuite}
              className="px-3.5 py-1.5 text-xs font-medium text-white bg-[#1E40AF] hover:bg-[#1E3A8A] rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
            >
              {runningSuite ? t.runningSuite : t.runSuite}
            </button>
          </div>
        </header>

        <main className="flex-1 w-full max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-7">
          {activeView === 'overview' && (
            <OverviewView
              lang={lang}
              tunnelState={tunnelState}
              activeResources={activeResources}
              liveChecks={liveChecks}
              onNavigate={setActiveView}
              onRunSuite={handleRunSuite}
            />
          )}
          {activeView === 'tunnel' && (
            <TunnelLabView
              lang={lang}
              tunnelEngine={tunnelEngine}
              resourceManager={sharedCore.resources}
              tunnelState={tunnelState}
              history={history}
              allowSimInLab={allowSimInLab}
              onToggleAllowSim={(next) => {
                void sharedCore.resources.releaseAll();
                setAllowSimInLab(next);
              }}
              onRefresh={refreshCore}
            />
          )}
          {activeView === 'security' && (
            <SecurityLabView lang={lang} tunnelState={tunnelState} />
          )}
          {activeView === 'routing' && (
            <RoutingDnsLabView lang={lang} tunnelState={tunnelState} />
          )}
          {activeView === 'keys' && (
            <KeysProtocolView
              lang={lang}
              keyEngine={sharedCore.keys}
              diagnostics={sharedCore.diagnostics}
              trustStore={sharedCore.trustStore}
              serverEngine={sharedCore.servers}
            />
          )}
          {activeView === 'verification' && (
            <VerificationDocsView
              lang={lang}
              liveChecks={liveChecks}
              running={runningSuite}
              onRunSuite={handleRunSuite}
            />
          )}
        </main>
      </div>
    </div>
  );
}
