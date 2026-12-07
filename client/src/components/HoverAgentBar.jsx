import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Key,
  Keyboard,
  MousePointer,
  Play,
  Scan,
  Settings,
  Square,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';
import HotkeyRecorder from './HotkeyRecorder.jsx';

const MODES = [
  {
    id: 'auto',
    title: 'Auto hover',
    badge: 'Default',
    icon: MousePointer,
    desc: 'Reputation appears automatically when the cursor rests on an indicator.',
  },
  {
    id: 'hotkey',
    title: 'Manual hotkey',
    icon: Keyboard,
    desc: 'Record your own key combination, then press it while hovering over an indicator.',
  },
  {
    id: 'box',
    title: 'Box mode',
    icon: Scan,
    desc: 'Drag a box over any area to detect and check all indicators inside at once.',
  },
];

export default function HoverAgentBar({
  user,
  showToast,
  onAuthError,
  onStatusChange,
  onOpenBoxSelect,
}) {
  const [status, setStatus] = useState({
    active: false,
    connected: false,
    auto: true,
    helper_running: false,
    check_mode: user?.preferences?.check_mode || user?.preferences?.hover_mode || 'auto',
    hover_mode: user?.preferences?.hover_mode || 'auto',
    hover_hotkey: user?.preferences?.hover_hotkey || 'Ctrl+Alt+X',
    box_hotkey: user?.preferences?.box_hotkey || 'Ctrl+Alt+B',
    hotkey_conflicts: null,
  });
  const [token, setToken] = useState('');
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [savedLabel, setSavedLabel] = useState('');
  const [prefError, setPrefError] = useState('');
  const savedTimerRef = useRef(null);
  const prefSeqRef = useRef(0);
  const statusRef = useRef(status);
  statusRef.current = status;

  const refresh = useCallback(async () => {
    const reqSeq = prefSeqRef.current;
    try {
      const res = await apiFetch('/api/agent/status');
      if (res.status === 401) {
        onAuthError();
        return;
      }
      if (res.ok) {
        const next = await res.json();
        if (reqSeq !== prefSeqRef.current) return;
        setStatus(next);
        onStatusChange?.(next);
      }
    } catch {}
  }, [onAuthError, onStatusChange]);

  useEffect(() => {
    refresh();
    const id = setInterval(refresh, 4000);
    return () => {
      clearInterval(id);
      clearTimeout(savedTimerRef.current);
    };
  }, [refresh]);

  const showSavedBadge = (msg) => {
    clearTimeout(savedTimerRef.current);
    setSavedLabel(msg);
    savedTimerRef.current = setTimeout(() => setSavedLabel(''), 2500);
  };

  const applyPreferences = async (patch) => {
    setPrefError('');
    const cur = statusRef.current;
    const nextPrefs = {
      check_mode: patch.check_mode ?? cur.check_mode ?? 'auto',
      hover_mode: patch.check_mode ?? cur.check_mode ?? 'auto',
      hover_hotkey: patch.hover_hotkey ?? cur.hover_hotkey ?? 'Ctrl+Alt+X',
      box_hotkey: patch.box_hotkey ?? cur.box_hotkey ?? 'Ctrl+Alt+B',
    };

    if (nextPrefs.hover_hotkey.toLowerCase() === nextPrefs.box_hotkey.toLowerCase()) {
      setPrefError('Manual hotkey and Box mode hotkey cannot be the same combination.');
      return;
    }

    const mySeq = ++prefSeqRef.current;

    // Optimistically apply immediately in UI without restart
    setStatus((prev) => {
      const merged = { ...prev, ...nextPrefs };
      onStatusChange?.(merged);
      return merged;
    });

    try {
      const res = await apiFetch('/api/preferences', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(nextPrefs),
      });
      const data = await res.json().catch(() => ({}));
      if (mySeq !== prefSeqRef.current) return;
      if (!res.ok) {
        setPrefError(data.error || 'Could not update settings');
        await refresh();
        return;
      }
      const savedPrefs = data.preferences || nextPrefs;
      setStatus((prev) => {
        const merged = { ...prev, ...savedPrefs };
        onStatusChange?.(merged);
        return merged;
      });
      showSavedBadge(user?.is_guest ? 'Saved (session only)' : 'Saved');
    } catch {
      if (mySeq === prefSeqRef.current) {
        setPrefError('Network error saving settings');
      }
    }
  };

  const startAgent = async () => {
    const res = await apiFetch('/api/agent/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    if (res.ok) {
      const data = await res.json().catch(() => ({}));
      const prefs = data.preferences || {};
      const activeMode = prefs.check_mode || prefs.hover_mode || checkMode;
      const activeHk = prefs.hover_hotkey || hk;
      const activeBoxHk = prefs.box_hotkey || boxHk;
      setStatus((prev) => {
        const next = {
          ...prev,
          active: true,
          check_mode: activeMode,
          hover_mode: activeMode,
          hover_hotkey: activeHk,
          box_hotkey: activeBoxHk,
        };
        onStatusChange?.(next);
        return next;
      });
      const modeName =
        activeMode === 'auto'
          ? 'Auto hover'
          : activeMode === 'hotkey'
          ? `Manual hotkey (${activeHk})`
          : `Box mode (${activeBoxHk})`;
      showToast(`Started in ${modeName}`);
      await refresh();
      if (activeMode === 'box') {
        onOpenBoxSelect?.();
      }
    } else {
      const d = await res.json().catch(() => ({}));
      showToast(d.error || 'Could not start lookup', 'error');
    }
  };

  const stopAgent = async () => {
    const res = await apiFetch('/api/agent/stop', { method: 'POST' });
    if (res.ok) {
      setStatus((prev) => {
        const next = { ...prev, active: false };
        onStatusChange?.(next);
        return next;
      });
      showToast('Check mode stopped');
      refresh();
    } else {
      showToast('Could not stop lookup', 'error');
    }
  };

  const createToken = async () => {
    const res = await apiFetch('/api/agent/token', { method: 'POST' });
    if (!res.ok) {
      showToast('Could not create helper token', 'error');
      return;
    }
    const data = await res.json();
    setToken(data.token || '');
  };

  const copyToken = async () => {
    try {
      await navigator.clipboard.writeText(token);
      showToast('Helper token copied');
    } catch {
      showToast('Copy failed', 'error');
    }
  };

  const checkMode = status.check_mode || status.hover_mode || 'auto';
  const hk = status.hover_hotkey || 'Ctrl+Alt+X';
  const boxHk = status.box_hotkey || 'Ctrl+Alt+B';

  let dotClass = 'ag-dot';
  let title = 'Lookup engine: Stopped';
  let sub = 'Click Start, or pick one of the three check modes below.';

  if (status.active) {
    dotClass = status.connected ? 'ag-dot on' : 'ag-dot wait';
    const modeLabel =
      checkMode === 'auto'
        ? 'Auto hover'
        : checkMode === 'hotkey'
        ? `Manual hotkey (${hk})`
        : `Box mode (${boxHk})`;
    title = `Lookup engine: Active · ${modeLabel}`;
    sub =
      checkMode === 'auto'
        ? 'Rest your cursor (~300 ms) on any indicator to see its reputation; move away to close.'
        : checkMode === 'hotkey'
        ? `Hover over an indicator and press ${hk} to check its reputation.`
        : `Press ${boxHk} or click Drag Box to select an area and check all indicators inside.`;
  }

  return (
    <section className="agent-panel">
      <div className="agent-main">
        <span className={dotClass} />
        <div className="agent-text">
          <div className="ag-title">
            {title}
            {savedLabel && (
              <span className="ag-saved-pill" role="status">
                <Check size={11} /> {savedLabel}
              </span>
            )}
          </div>
          <div className="ag-sub">{sub}</div>
        </div>
        <div className="ag-actions">
          {!status.auto && (
            <>
              <a className="ag-link" href="/api/download/helper" download="shadowtrace_agent.py">
                <Download size={14} /> Helper
              </a>
              <button type="button" className="btn btn-secondary btn-sm" onClick={createToken}>
                <Key size={13} /> Helper token
              </button>
            </>
          )}
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={onOpenBoxSelect}
            title={`Drag box overlay (${boxHk})`}
          >
            <Scan size={13} /> Drag Box
          </button>
          <button
            type="button"
            className={`btn btn-secondary btn-sm ${settingsOpen ? 'active-toggle' : ''}`}
            onClick={() => setSettingsOpen((o) => !o)}
          >
            <Settings size={13} /> Settings {settingsOpen ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
          </button>
          {!status.active ? (
            <button type="button" className="btn btn-success btn-sm" onClick={startAgent}>
              <Play size={13} /> Start
            </button>
          ) : (
            <button type="button" className="btn btn-danger btn-sm" onClick={stopAgent}>
              <Square size={13} /> Stop
            </button>
          )}
        </div>
      </div>

      {(status.hotkey_conflicts?.hover || status.hotkey_conflicts?.box) && (
        <div className="ag-conflict-banner">
          <AlertTriangle size={14} />
          <span>
            OS hotkey conflict:{' '}
            {status.hotkey_conflicts.hover && `Manual (${status.hotkey_conflicts.hover}) `}
            {status.hotkey_conflicts.box && `Box (${status.hotkey_conflicts.box}) `}
            is already in use by another app. Record a different combination below.
          </span>
        </div>
      )}

      {!status.auto && token && (
        <div className="ag-token-row">
          <input type="text" readOnly value={token} />
          <button type="button" className="btn btn-secondary btn-sm" onClick={copyToken}>
            <Copy size={13} /> Copy
          </button>
        </div>
      )}

      {settingsOpen && (
        <div className="dash-settings">
          <div className="ds-head">
            <div className="mode-section-label">Check Modes</div>
            <span className="ds-persist-note">
              {user?.is_guest
                ? 'Guest session: changes apply immediately (not saved after exit)'
                : 'Changes apply immediately without restart'}
            </span>
          </div>

          {prefError && <div className="alert-box error" style={{ marginBottom: '0.75rem' }}>{prefError}</div>}

          <div className="mode-cards-grid">
            {MODES.map((m) => {
              const Icon = m.icon;
              const isSelected = checkMode === m.id;
              return (
                <button
                  key={m.id}
                  type="button"
                  aria-pressed={isSelected}
                  className={`mode-card ${isSelected ? 'selected' : ''}`}
                  onClick={() => applyPreferences({ check_mode: m.id })}
                >
                  <div className="mode-card-top">
                    <span className="mode-icon">
                      <Icon size={16} />
                    </span>
                    <div className="mode-titles">
                      <div className="mode-name">
                        {m.title}
                        {m.badge && <span className="mode-default-pill">{m.badge}</span>}
                        {isSelected && <span className="mode-selected-pill">Selected</span>}
                      </div>
                      <div className="mode-desc">{m.desc}</div>
                    </div>
                    <span className={`mode-radio ${isSelected ? 'on' : ''}`} />
                  </div>
                </button>
              );
            })}
          </div>

          {checkMode === 'hotkey' && (
            <div className="hotkey-box">
              <HotkeyRecorder
                label="Manual Hotkey Combination"
                value={hk}
                defaultValue="Ctrl+Alt+X"
                otherHotkey={boxHk}
                otherLabel="Box mode"
                osConflict={status.hotkey_conflicts?.hover}
                onChange={(combo) => applyPreferences({ check_mode: 'hotkey', hover_hotkey: combo })}
              />
            </div>
          )}

          {checkMode === 'box' && (
            <div className="hotkey-box">
              <HotkeyRecorder
                label="Box Mode Hotkey Combination"
                value={boxHk}
                defaultValue="Ctrl+Alt+B"
                otherHotkey={hk}
                otherLabel="Manual hotkey"
                osConflict={status.hotkey_conflicts?.box}
                onChange={(combo) => applyPreferences({ check_mode: 'box', box_hotkey: combo })}
              />
              <div className="box-mode-cta-row">
                <span className="hk-subnote">
                  Press <b>{boxHk}</b> anywhere on screen or click the button to drag a selection box.
                </span>
                <button type="button" className="btn btn-primary btn-sm" onClick={onOpenBoxSelect}>
                  <Scan size={13} /> Drag Box Now
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
