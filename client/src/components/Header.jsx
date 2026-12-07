import React, { useEffect, useRef, useState } from 'react';
import {
  Camera,
  Check,
  ChevronDown,
  Database,
  Download,
  Eraser,
  Eye,
  EyeOff,
  Info,
  KeyRound,
  LogOut,
  Moon,
  Sun,
  Trash2,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';

export default function Header({
  user,
  cacheCount,
  theme = 'dark',
  onToggleTheme,
  onUserRefresh,
  onCacheRefresh,
  onOpenAbout,
  onOpenDownload,
  onOpenAvatar,
  onLogout,
  showToast,
}) {
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [key1, setKey1] = useState('');
  const [key2, setKey2] = useState('');
  const [show1, setShow1] = useState(false);
  const [show2, setShow2] = useState(false);
  const [saving, setSaving] = useState(false);
  const wrapRef = useRef(null);

  useEffect(() => {
    const onDocClick = (e) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target)) {
        setDropdownOpen(false);
      }
    };
    document.addEventListener('click', onDocClick);
    return () => document.removeEventListener('click', onDocClick);
  }, []);

  const hasAnyKey = Boolean(user?.has_key_1 || user?.has_key_2);
  const isGuest = Boolean(user?.is_guest);

  const saveKeys = async () => {
    if (!key1.trim() && !key2.trim()) {
      showToast('Enter at least one Open API Key', 'error');
      return;
    }
    setSaving(true);
    try {
      const res = await apiFetch('/api/keys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key_1: key1.trim(), api_key_2: key2.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        showToast(data.message || 'Open API keys saved & auto-detected');
        setKey1('');
        setKey2('');
        await onUserRefresh();
        await onCacheRefresh();
      } else {
        showToast(data.error || 'Error saving keys', 'error');
      }
    } catch {
      showToast('Network error saving keys', 'error');
    } finally {
      setSaving(false);
    }
  };

  const clearKeys = async () => {
    if (!window.confirm('Remove both saved Open API keys?')) return;
    try {
      const res = await apiFetch('/api/keys', { method: 'DELETE' });
      if (res.ok) {
        showToast('Open API keys cleared');
        await onUserRefresh();
        await onCacheRefresh();
      }
    } catch {
      showToast('Error clearing keys', 'error');
    }
  };

  const clearCache = async () => {
    try {
      const res = await apiFetch('/api/cache/clear', { method: 'POST' });
      if (res.ok) {
        await onCacheRefresh();
        showToast('Your scan cache was cleared');
      }
    } catch {
      showToast('Error clearing cache', 'error');
    }
  };

  return (
    <header className="app-header">
      <div className="header-inner">
        <div className="brand-row header-logo" onClick={() => window.location.reload()}>
          <img src="/static/shadowtrace-logo.svg" alt="ShadowTrace" />
          <div>
            <h1>ShadowTrace</h1>
            <div className="tagline">Real-time Threat Intelligence</div>
          </div>
        </div>

        <div className="header-actions">
          {onToggleTheme && (
            <button
              type="button"
              className="icon-btn"
              onClick={onToggleTheme}
              title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
              aria-label="Toggle theme"
            >
              {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
            </button>
          )}
          {onOpenDownload && (
            <button
              type="button"
              className="pill-btn"
              onClick={onOpenDownload}
              title="Download or Install ShadowTrace App (Mobile & Desktop)"
            >
              <Download size={14} />
              <span>App</span>
            </button>
          )}
          <button type="button" className="pill-btn" onClick={onOpenAbout} title="About ShadowTrace">
            <Info size={14} />
            <span className="hide-xs">About</span>
          </button>

          <div className="key-dropdown" ref={wrapRef}>
            <button
              type="button"
              className="pill-btn accent"
              onClick={(e) => {
                e.stopPropagation();
                setDropdownOpen((o) => !o);
              }}
            >
              <span className={`status-dot ${hasAnyKey ? 'active' : ''}`} />
              <span>{hasAnyKey ? 'Keys Active' : 'Open API Keys'}</span>
              <ChevronDown size={13} />
            </button>

            {dropdownOpen && (
              <div className="key-popover" onClick={(e) => e.stopPropagation()}>
                <div className="key-popover-head">
                  <div>
                    <div className="kp-title">
                      <KeyRound size={15} /> Open API Keys
                    </div>
                    <div className="kp-sub">
                      {isGuest
                        ? 'Guest session only · Keys stay in memory & clear on exit'
                        : 'Use your own public keys · Auto-detected per slot'}
                    </div>
                  </div>
                </div>

                {isGuest && (
                  <div className="guest-key-notice">
                    Guest users get no saved profile or saved keys. Keys entered here stay in memory only until you exit.
                  </div>
                )}

                <div className="key-card">
                  <div className="key-card-top">
                    <span className={`status-dot ${user?.has_key_1 ? 'active' : ''}`} />
                    <span className="kc-name">Open API Key 1</span>
                    <span className={`role-pill ${user?.has_key_1 ? '' : 'empty'}`}>
                      {user?.has_key_1 ? user.key_1_type || 'Detected' : 'Auto-detect'}
                    </span>
                    <span className="kc-val">{user?.has_key_1 ? user.key_1_masked : 'Not set'}</span>
                  </div>
                  <div className="key-input-wrap">
                    <input
                      type={show1 ? 'text' : 'password'}
                      value={key1}
                      onChange={(e) => setKey1(e.target.value)}
                      placeholder="Paste open public API key 1"
                      autoComplete="new-password"
                      spellCheck={false}
                    />
                    <button
                      type="button"
                      className="eye-btn"
                      onClick={() => setShow1((s) => !s)}
                      aria-label="Toggle Open API Key 1 visibility"
                    >
                      {show1 ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                  </div>
                  <div className="kc-hint">Supports public threat-intel keys in any slot order</div>
                </div>

                <div className="key-card">
                  <div className="key-card-top">
                    <span className={`status-dot ${user?.has_key_2 ? 'active' : ''}`} />
                    <span className="kc-name">Open API Key 2</span>
                    <span className={`role-pill ${user?.has_key_2 ? '' : 'empty'}`}>
                      {user?.has_key_2 ? user.key_2_type || 'Detected' : 'Auto-detect'}
                    </span>
                    <span className="kc-val">{user?.has_key_2 ? user.key_2_masked : 'Not set'}</span>
                  </div>
                  <div className="key-input-wrap">
                    <input
                      type={show2 ? 'text' : 'password'}
                      value={key2}
                      onChange={(e) => setKey2(e.target.value)}
                      placeholder="Paste open public API key 2"
                      autoComplete="new-password"
                      spellCheck={false}
                    />
                    <button
                      type="button"
                      className="eye-btn"
                      onClick={() => setShow2((s) => !s)}
                      aria-label="Toggle Open API Key 2 visibility"
                    >
                      {show2 ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                  </div>
                  <div className="kc-hint">Each user runs &amp; caches scans with their own keys</div>
                </div>

                <div className="key-btn-row">
                  <button type="button" className="btn btn-primary flex-1" disabled={saving} onClick={saveKeys}>
                    <Check size={14} /> {saving ? 'Saving…' : isGuest ? 'Use in Memory' : 'Save Keys'}
                  </button>
                  <button type="button" className="btn btn-danger" onClick={clearKeys}>
                    <Trash2 size={14} /> Clear
                  </button>
                </div>

                <div className="key-cache-bar">
                  <span className="cache-pill">
                    <Database size={13} /> {cacheCount} your cached
                  </span>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={clearCache}>
                    <Eraser size={13} /> Clear My Cache
                  </button>
                </div>
              </div>
            )}
          </div>

          <button
            type="button"
            className={`user-chip ${isGuest ? 'guest' : ''}`}
            onClick={() => {
              if (isGuest) {
                showToast('Guest users have no saved profile. Sign in to customize your profile.', 'warning');
              } else {
                onOpenAvatar();
              }
            }}
            title={isGuest ? 'Guest session (no saved profile)' : 'Edit profile & avatar'}
          >
            <span className="avatar">
              {user?.avatar_url ? (
                <img src={user.avatar_url} alt={user.username} />
              ) : (
                <span>{(user?.username || '?').slice(0, 1).toUpperCase()}</span>
              )}
              {!isGuest && <span className="avatar-overlay"><Camera size={11} /></span>}
            </span>
            <span className="uname">{user?.username || ''}</span>
            {isGuest && <span className="guest-pill">No profile</span>}
          </button>

          <button
            type="button"
            className="icon-btn"
            onClick={onLogout}
            title={isGuest ? 'Exit Guest session' : 'Log out'}
            aria-label={isGuest ? 'Exit Guest session' : 'Log out'}
          >
            <LogOut size={15} />
          </button>
        </div>
      </div>
    </header>
  );
}
