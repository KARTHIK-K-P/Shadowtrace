import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, AlertTriangle, CheckCircle2 } from 'lucide-react';
import { apiFetch, detectTarget } from './lib/api.js';
import ParticleCanvas from './components/ParticleCanvas.jsx';
import AuthPage from './components/AuthPage.jsx';
import AuthCallback from './components/AuthCallback.jsx';
import Header from './components/Header.jsx';
import HoverAgentBar from './components/HoverAgentBar.jsx';
import SearchBar from './components/SearchBar.jsx';
import ResultsDashboard from './components/ResultsDashboard.jsx';
import { AboutModal, DownloadAppModal, ProfileModal } from './components/Modals.jsx';
import InPageHoverTooltip from './components/InPageHoverTooltip.jsx';
import BoxSelectOverlay from './components/BoxSelectOverlay.jsx';
import BoxSelectResultsModal from './components/BoxSelectResultsModal.jsx';
import { formatShortcutFromEvent } from './components/HotkeyRecorder.jsx';

export default function App() {
  const [route, setRoute] = useState(() => window.location.pathname);
  const [booting, setBooting] = useState(true);
  const [user, setUser] = useState(null);
  const [googleEnabled, setGoogleEnabled] = useState(true);
  const [authError, setAuthError] = useState('');

  const [cacheCount, setCacheCount] = useState(0);
  const [recentIps, setRecentIps] = useState([]);
  const [results, setResults] = useState([]);
  const [scanning, setScanning] = useState(false);
  const [scanCount, setScanCount] = useState(0);

  const [aboutOpen, setAboutOpen] = useState(false);
  const [avatarOpen, setAvatarOpen] = useState(false);
  const [downloadOpen, setDownloadOpen] = useState(false);
  const [installPrompt, setInstallPrompt] = useState(null);
  const [isInstalled, setIsInstalled] = useState(() => {
    try {
      return (
        window.matchMedia?.('(display-mode: standalone)')?.matches ||
        window.navigator?.standalone === true
      );
    } catch {
      return false;
    }
  });
  const [toasts, setToasts] = useState([]);
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem('shadowtrace_theme') === 'light' ? 'light' : 'dark';
    } catch {
      return 'dark';
    }
  });
  const [agentStatus, setAgentStatus] = useState({
    active: false,
    connected: false,
    check_mode: 'auto',
    hover_mode: 'auto',
    hover_hotkey: 'Ctrl+Alt+X',
    box_hotkey: 'Ctrl+Alt+B',
  });
  const [boxSelectOpen, setBoxSelectOpen] = useState(false);
  const [boxExtracted, setBoxExtracted] = useState(null);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      localStorage.setItem('shadowtrace_theme', theme);
    } catch {}
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((t) => (t === 'dark' ? 'light' : 'dark'));
  }, []);

  useEffect(() => {
    const onBeforeInstall = (e) => {
      e.preventDefault();
      setInstallPrompt(e);
    };
    const onInstalled = () => {
      setInstallPrompt(null);
      setIsInstalled(true);
      setDownloadOpen(false);
    };
    window.addEventListener('beforeinstallprompt', onBeforeInstall);
    window.addEventListener('appinstalled', onInstalled);
    return () => {
      window.removeEventListener('beforeinstallprompt', onBeforeInstall);
      window.removeEventListener('appinstalled', onInstalled);
    };
  }, []);

  const showToast = useCallback((msg, type = 'success') => {
    const id = `${Date.now()}-${Math.random()}`;
    setToasts((prev) => [...prev, { id, msg, type }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3500);
  }, []);

  const navigate = useCallback((path) => {
    if (window.location.pathname !== path) {
      window.history.pushState({}, '', path);
    }
    setRoute(path);
  }, []);

  useEffect(() => {
    const onPop = () => setRoute(window.location.pathname);
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const loadCacheCount = useCallback(async () => {
    try {
      const res = await apiFetch('/api/cache/stats');
      if (res.ok) {
        const d = await res.json();
        setCacheCount(d.size || 0);
      }
    } catch {}
  }, []);

  const loadRecentIps = useCallback(async () => {
    try {
      const res = await apiFetch('/api/recent_ips');
      if (res.ok) {
        const d = await res.json();
        setRecentIps(d.recent_ips || []);
      }
    } catch {}
  }, []);

  const loadMe = useCallback(async () => {
    try {
      const csrfRes = await fetch('/api/auth/csrf', { credentials: 'include' });
      if (csrfRes.ok) {
        const csrfData = await csrfRes.json();
        setGoogleEnabled(Boolean(csrfData.google_enabled));
      }
    } catch {}

    try {
      const res = await apiFetch('/api/auth/me');
      if (res.status === 401) {
        setUser(null);
        if (window.location.pathname !== '/auth/callback') navigate('/login');
        return false;
      }
      if (res.ok) {
        const data = await res.json();
        setUser(data);
        if (data.preferences) {
          setAgentStatus((prev) => ({
            ...prev,
            hover_mode: data.preferences.hover_mode || 'auto',
            hover_hotkey: data.preferences.hover_hotkey || 'Ctrl+Alt+X',
            box_hotkey: data.preferences.box_hotkey || 'Ctrl+Alt+B',
          }));
        }
        if (!data.has_key_1 && !data.has_key_2) {
          showToast(
            data.is_guest
              ? 'Guest mode: add temporary Open API keys in the top-right menu (cleared on exit).'
              : 'Add your Open API Key 1 / Key 2 in the top-right menu to get started.',
            'warning'
          );
        }
        await Promise.all([data.is_guest ? Promise.resolve(setRecentIps([])) : loadRecentIps(), loadCacheCount()]);
        if (window.location.pathname === '/login' || window.location.pathname === '/auth/callback') {
          navigate('/');
        }
        return true;
      }
    } catch {}
    return false;
  }, [loadCacheCount, loadRecentIps, navigate, showToast]);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get('error')) setAuthError(params.get('error'));
    (async () => {
      if (window.location.pathname !== '/auth/callback') {
        await loadMe();
      }
      setBooting(false);
    })();
  }, [loadMe]);

  const handleScan = async (items, onAfterSuccess) => {
    setScanning(true);
    setScanCount(Math.min(items.length, 300));
    try {
      const res = await apiFetch('/api/check/batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ items: items.slice(0, 300) }),
      });
      if (res.status === 401) {
        setUser(null);
        navigate('/login');
        return;
      }
      const payload = await res.json().catch(() => null);
      if (!res.ok || !Array.isArray(payload)) {
        showToast((payload && payload.error) || 'Scan failed', 'error');
        return;
      }
      setResults(payload);
      showToast(`Scanned ${payload.length} entries`);
      onAfterSuccess?.();

      const targetsToSave = payload
        .map((r) => r.ip)
        .filter((t) => detectTarget(t) !== 'invalid')
        .slice(0, 10);
      if (targetsToSave.length && !user?.is_guest) {
        await apiFetch('/api/recent_ips', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ips: targetsToSave }),
        });
        await loadRecentIps();
      }
      await loadCacheCount();
    } catch (e) {
      showToast(`Error scanning: ${e.message}`, 'error');
    } finally {
      setScanning(false);
    }
  };

  const handleLogout = async () => {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } finally {
      setUser(null);
      setResults([]);
      setRecentIps([]);
      setBoxSelectOpen(false);
      setBoxExtracted(null);
      navigate('/login');
    }
  };

  // Global Box Select hotkey inside the browser app
  useEffect(() => {
    if (!user) return;
    const onKeyDown = (e) => {
      if (document.querySelector('.hk-capture-btn.recording')) return;
      const combo = formatShortcutFromEvent(e);
      if (!combo) return;
      const targetBox = agentStatus.box_hotkey || user?.preferences?.box_hotkey || 'Ctrl+Alt+B';
      if (combo.toLowerCase() === targetBox.toLowerCase()) {
        e.preventDefault();
        setBoxExtracted(null);
        setBoxSelectOpen(true);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [user, agentStatus.box_hotkey]);

  // Sync browser tab focus so desktop helper yields browser shortcuts while web tab is focused
  useEffect(() => {
    if (!user) return;
    const reportFocus = (focused) => {
      apiFetch('/api/agent/web-focus', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ focused }),
      }).catch(() => {});
    };
    reportFocus(document.hasFocus() && !document.hidden);
    const onFocus = () => reportFocus(true);
    const onBlur = () => reportFocus(false);
    const onVis = () => reportFocus(document.hasFocus() && !document.hidden);
    window.addEventListener('focus', onFocus);
    window.addEventListener('blur', onBlur);
    document.addEventListener('visibilitychange', onVis);
    return () => {
      window.removeEventListener('focus', onFocus);
      window.removeEventListener('blur', onBlur);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [user]);

  const triggerInstallApp = useCallback(async () => {
    if (!installPrompt) return;
    try {
      installPrompt.prompt();
      const choice = await installPrompt.userChoice;
      if (choice?.outcome === 'accepted') {
        setInstallPrompt(null);
        setIsInstalled(true);
        setDownloadOpen(false);
        showToast('ShadowTrace App installed!');
      }
    } catch {}
  }, [installPrompt, showToast]);

  const handleOpenDownload = useCallback(async () => {
    if (installPrompt) {
      await triggerInstallApp();
      return;
    }
    setDownloadOpen(true);
  }, [installPrompt, triggerInstallApp]);

  if (route === '/auth/callback') {
    return (
      <AuthCallback
        onAuthenticated={async () => {
          await loadMe();
          navigate('/');
        }}
        onError={(err) => {
          setAuthError(err);
          navigate('/login');
        }}
      />
    );
  }

  if (booting) {
    return (
      <div className="callback-screen">
        <div className="callback-box">
          <div className="spinner" />
          <p>Loading ShadowTrace…</p>
        </div>
      </div>
    );
  }

  if (!user || route === '/login') {
    return (
      <>
        <AuthPage
          googleEnabled={googleEnabled}
          initialError={authError}
          theme={theme}
          onToggleTheme={toggleTheme}
          onOpenDownload={handleOpenDownload}
          onAuthenticated={async () => {
            setAuthError('');
            await loadMe();
            navigate('/');
          }}
        />
        <DownloadAppModal
          open={downloadOpen}
          onClose={() => setDownloadOpen(false)}
          canInstall={Boolean(installPrompt)}
          isInstalled={isInstalled}
          onInstallApp={triggerInstallApp}
          showToast={showToast}
        />
        <div className="toast-stack">
          {toasts.map((t) => (
            <div key={t.id} className={`toast ${t.type}`}>
              {t.type === 'success' && <CheckCircle2 size={16} />}
              {t.type === 'error' && <AlertCircle size={16} />}
              {t.type === 'warning' && <AlertTriangle size={16} />}
              <span>{t.msg}</span>
            </div>
          ))}
        </div>
      </>
    );
  }

  return (
    <div className="app-shell">
      <ParticleCanvas className="bg-canvas" countDivisor={26000} />

      <Header
        user={user}
        cacheCount={cacheCount}
        theme={theme}
        onToggleTheme={toggleTheme}
        onUserRefresh={loadMe}
        onCacheRefresh={loadCacheCount}
        onOpenAbout={() => setAboutOpen(true)}
        onOpenDownload={handleOpenDownload}
        onOpenAvatar={() => setAvatarOpen(true)}
        onLogout={handleLogout}
        showToast={showToast}
      />

      <main className="main-container">
        <HoverAgentBar
          user={user}
          showToast={showToast}
          onStatusChange={setAgentStatus}
          onOpenBoxSelect={() => {
            setBoxExtracted(null);
            setBoxSelectOpen(true);
          }}
          onAuthError={() => {
            setUser(null);
            navigate('/login');
          }}
        />

        <SearchBar
          recentIps={recentIps}
          hasAnyKey={Boolean(user.has_key_1 || user.has_key_2)}
          scanning={scanning}
          onScan={handleScan}
          onAuthError={() => {
            setUser(null);
            navigate('/login');
          }}
          showToast={showToast}
        />

        <ResultsDashboard
          results={results}
          scanning={scanning}
          scanCount={scanCount}
          onClearResults={() => {
            setResults([]);
            showToast('Results cleared');
          }}
          onAuthError={() => {
            setUser(null);
            navigate('/login');
          }}
          showToast={showToast}
        />
      </main>

      <footer className="site-footer">
        <div className="foot-brand">ShadowTrace</div>
        <div className="foot-copy">
          © {new Date().getFullYear()} ShadowTrace. All rights reserved. · IP geolocation by{' '}
          <a href="https://ipinfo.io/" target="_blank" rel="noopener noreferrer">
            IPinfo
          </a>
        </div>
      </footer>

      <AboutModal open={aboutOpen} onClose={() => setAboutOpen(false)} />
      <DownloadAppModal
        open={downloadOpen}
        onClose={() => setDownloadOpen(false)}
        canInstall={Boolean(installPrompt)}
        isInstalled={isInstalled}
        onInstallApp={triggerInstallApp}
        showToast={showToast}
      />
      <ProfileModal
        open={avatarOpen}
        user={user}
        onClose={() => setAvatarOpen(false)}
        onUpdated={loadMe}
        showToast={showToast}
      />

      <InPageHoverTooltip
        active={Boolean(agentStatus.active) && !boxSelectOpen}
        checkMode={agentStatus.check_mode || agentStatus.hover_mode || 'auto'}
        hoverHotkey={agentStatus.hover_hotkey || 'Ctrl+Alt+X'}
      />

      <BoxSelectOverlay
        open={boxSelectOpen}
        boxHotkey={agentStatus.box_hotkey || 'Ctrl+Alt+B'}
        onCancel={() => setBoxSelectOpen(false)}
        onExtracted={(items) => {
          setBoxSelectOpen(false);
          setBoxExtracted(items);
        }}
        showToast={showToast}
      />

      <BoxSelectResultsModal
        open={Boolean(boxExtracted)}
        extractedItems={boxExtracted}
        onClose={() => setBoxExtracted(null)}
        onSelectAgain={() => {
          setBoxExtracted(null);
          setBoxSelectOpen(true);
        }}
        onAuthError={() => {
          setUser(null);
          setBoxExtracted(null);
          navigate('/login');
        }}
        showToast={showToast}
      />

      <div className="toast-stack">
        {toasts.map((t) => (
          <div key={t.id} className={`toast ${t.type}`}>
            {t.type === 'success' && <CheckCircle2 size={16} />}
            {t.type === 'error' && <AlertCircle size={16} />}
            {t.type === 'warning' && <AlertTriangle size={16} />}
            <span>{t.msg}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
