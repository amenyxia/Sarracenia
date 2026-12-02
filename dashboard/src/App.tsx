import { useCallback, useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { ApiClient, verifyApiKey } from './api';
import { ConfirmDialog, ConfirmFn, ConfirmOptions } from './components/ConfirmDialog';
import { MenuIcon, SettingsIcon } from './components/Icons';
import { LoginScreen } from './components/LoginScreen';
import { SettingsModal } from './components/SettingsModal';
import { NAV_ITEMS, Sidebar } from './components/Sidebar';
import { ToastList } from './components/Toast';
import { AccessListsPage } from './pages/AccessListsPage';
import { ApiKeysPage } from './pages/ApiKeysPage';
import { ApplicationPage } from './pages/ApplicationPage';
import { ConfigPage } from './pages/ConfigPage';
import { MarkovPage } from './pages/MarkovPage';
import { StatsPage } from './pages/StatsPage';
import { TemplatesPage } from './pages/TemplatesPage';
import {
  DashboardSettings,
  applyThemePalette,
  loadSettings,
  resolveActivePalette,
  saveSettings,
} from './settings';
import { PageId, ToastKind, ToastMessage } from './types';
import { eraseCookie, getCookie, setCookie } from './utils';

const API_KEY_COOKIE = 'sarr-api-key';

export function App() {
  const [apiKey, setApiKey] = useState<string | null>(null);
  const [scopes, setScopes] = useState<Set<string>>(new Set());
  const [authChecking, setAuthChecking] = useState(true);
  const [loginLoading, setLoginLoading] = useState(false);
  const [loginError, setLoginError] = useState('');
  const [activePage, setActivePage] = useState<PageId | null>(null);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [settings, setSettings] = useState<DashboardSettings>(() => loadSettings());

  const [confirmRequest, setConfirmRequest] = useState<ConfirmOptions | null>(null);
  const confirmResolverRef = useRef<((accepted: boolean) => void) | null>(null);

  const confirm = useCallback<ConfirmFn>((options) => {
    return new Promise<boolean>((resolve) => {
      confirmResolverRef.current = resolve;
      setConfirmRequest(options);
    });
  }, []);

  const handleConfirmResolve = useCallback((accepted: boolean) => {
    setConfirmRequest(null);
    confirmResolverRef.current?.(accepted);
    confirmResolverRef.current = null;
  }, []);

  useEffect(() => {
    saveSettings(settings);
    applyThemePalette(resolveActivePalette(settings), settings.compactTables);

    if (settings.theme !== 'auto' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-color-scheme: light)');
    const onSystemChange = () => {
      applyThemePalette(resolveActivePalette(settings), settings.compactTables);
    };
    mq.addEventListener('change', onSystemChange);
    return () => mq.removeEventListener('change', onSystemChange);
  }, [settings]);

  const notify = useCallback((text: string, kind: ToastKind = 'success') => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev.slice(-3), { id, text, kind }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3200);
  }, []);

  const logout = useCallback(() => {
    eraseCookie(API_KEY_COOKIE);
    setApiKey(null);
    setScopes(new Set());
    setActivePage(null);
    setMobileNavOpen(false);
  }, []);

  const hasScope = useCallback(
    (scope: string) => scopes.has('*') || scopes.has(scope),
    [scopes]
  );

  const visibleNavItems = useMemo(
    () => NAV_ITEMS.filter((item) => hasScope(item.scope)),
    [hasScope]
  );

  const authenticate = useCallback(async (key: string) => {
    setLoginLoading(true);
    setLoginError('');
    try {
      const me = await verifyApiKey(key);
      const nextScopes = new Set(me.scopes);
      setCookie(API_KEY_COOKIE, key, 365);
      setApiKey(key);
      setScopes(nextScopes);
      const firstVisible = NAV_ITEMS.find(
        (item) => nextScopes.has('*') || nextScopes.has(item.scope)
      );
      setActivePage(firstVisible ? firstVisible.id : null);
    } catch (err) {
      eraseCookie(API_KEY_COOKIE);
      setLoginError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setLoginLoading(false);
    }
  }, []);

  useEffect(() => {
    const saved = getCookie(API_KEY_COOKIE);
    if (!saved) {
      setAuthChecking(false);
      return;
    }
    void authenticate(saved).finally(() => setAuthChecking(false));
  }, [authenticate]);

  const api = useMemo(() => {
    if (!apiKey) return null;
    return new ApiClient(apiKey, logout);
  }, [apiKey, logout]);

  if (authChecking) {
    return (
      <div class="login-shell">
        <p class="muted text-sm">Connecting...</p>
      </div>
    );
  }

  if (!api) {
    return (
      <>
        <LoginScreen onLogin={authenticate} error={loginError} loading={loginLoading} />
        <ToastList toasts={toasts} />
      </>
    );
  }

  const currentNav = visibleNavItems.find((item) => item.id === activePage);

  return (
    <div class="app-shell">
      <Sidebar
        activePage={activePage}
        visibleItems={visibleNavItems}
        mobileOpen={mobileNavOpen}
        onSelect={(page) => {
          setActivePage(page);
          setMobileNavOpen(false);
        }}
        onCloseMobile={() => setMobileNavOpen(false)}
        onOpenSettings={() => {
          setMobileNavOpen(false);
          setSettingsOpen(true);
        }}
        onLogout={logout}
      />

      <div class="main-column">
        <header class="topbar">
          <div class="topbar-left">
            <button
              type="button"
              class="btn btn-ghost btn-icon-only mobile-menu-btn"
              onClick={() => setMobileNavOpen((v) => !v)}
              aria-label="Toggle navigation"
            >
              <MenuIcon />
            </button>
            <h1 class="topbar-title">{currentNav ? currentNav.label : 'No permissions'}</h1>
          </div>

          <button
            type="button"
            class="btn btn-ghost btn-icon-only"
            onClick={() => setSettingsOpen(true)}
            title="Dashboard settings"
            aria-label="Dashboard settings"
          >
            <SettingsIcon />
          </button>
        </header>

        <main class="main-content">
          {activePage === 'stats' && (
            <StatsPage
              api={api}
              settings={settings}
              canReadAccess={hasScope('access:read')}
              canWriteAccess={hasScope('access:write')}
              notify={notify}
            />
          )}
          {activePage === 'access' && (
            <AccessListsPage
              api={api}
              canWrite={hasScope('access:write')}
              confirm={confirm}
              notify={notify}
            />
          )}
          {activePage === 'templates' && (
            <TemplatesPage
              api={api}
              canWrite={hasScope('templates:write')}
              confirm={confirm}
              notify={notify}
            />
          )}
          {activePage === 'markov' && (
            <MarkovPage
              api={api}
              canWrite={hasScope('markov:write')}
              confirm={confirm}
              notify={notify}
            />
          )}
          {activePage === 'keys' && (
            <ApiKeysPage api={api} confirm={confirm} notify={notify} />
          )}
          {activePage === 'config' && <ConfigPage api={api} notify={notify} />}
          {activePage === 'application' && (
            <ApplicationPage api={api} confirm={confirm} notify={notify} />
          )}
          {activePage === null && (
            <section class="panel">
              <div class="panel-body">
                <p class="muted">This API key has no scopes that match a dashboard view.</p>
              </div>
            </section>
          )}
        </main>
      </div>

      <SettingsModal
        open={settingsOpen}
        settings={settings}
        onChange={setSettings}
        onClose={() => setSettingsOpen(false)}
      />

      <ConfirmDialog request={confirmRequest} onResolve={handleConfirmResolve} />

      <ToastList toasts={toasts} />
    </div>
  );
}
