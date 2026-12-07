import React, { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Keyboard, RotateCcw } from 'lucide-react';

export const RESERVED_SHORTCUTS = new Map([
  ['Ctrl+C', 'Copy'],
  ['Ctrl+V', 'Paste'],
  ['Ctrl+X', 'Cut'],
  ['Ctrl+A', 'Select All'],
  ['Ctrl+Z', 'Undo'],
  ['Ctrl+Y', 'Redo'],
  ['Ctrl+W', 'Close Tab'],
  ['Ctrl+T', 'New Tab'],
  ['Ctrl+N', 'New Window'],
  ['Ctrl+R', 'Reload Page'],
  ['Ctrl+F', 'Find in Page'],
  ['Ctrl+S', 'Save Page'],
  ['Ctrl+P', 'Print'],
  ['Ctrl+L', 'Focus Address Bar'],
  ['Ctrl+H', 'Browser History'],
  ['Ctrl+J', 'Downloads'],
  ['Ctrl+Q', 'Quit Browser'],
  ['Ctrl+Shift+I', 'DevTools'],
  ['Ctrl+Shift+J', 'DevTools Console'],
  ['Ctrl+Shift+T', 'Reopen Closed Tab'],
  ['Ctrl+Shift+N', 'New Incognito Window'],
  ['Alt+F4', 'Close Window'],
  ['Alt+Tab', 'Switch Window'],
  ['Meta+C', 'Copy'],
  ['Meta+V', 'Paste'],
  ['Meta+X', 'Cut'],
  ['Meta+W', 'Close Tab'],
  ['Meta+Q', 'Quit App'],
  ['Meta+T', 'New Tab'],
  ['Meta+R', 'Reload'],
  ['Meta+L', 'Lock Screen'],
  ['Meta+D', 'Show Desktop'],
  ['Meta+E', 'File Manager'],
  ['Meta+Tab', 'Switch Window'],
  ['Ctrl+Alt+T', 'Open Terminal'],
  ['Ctrl+Alt+L', 'Lock Screen'],
  ['Ctrl+Alt+D', 'Show Desktop'],
  ['Ctrl+Alt+Delete', 'System Security / Task Manager'],
  ['Ctrl+Shift+Escape', 'Task Manager'],
  ['Alt+Space', 'Window Menu'],
  ['F11', 'Fullscreen'],
  ['F12', 'DevTools'],
]);

function extractKeyName(e) {
  if (e.code) {
    if (e.code.startsWith('Key')) return e.code.slice(3).toUpperCase();
    if (e.code.startsWith('Digit')) return e.code.slice(5);
    if (/^F\d{1,2}$/.test(e.code)) return e.code;
    const codeMap = {
      Space: 'Space',
      Tab: 'Tab',
      Enter: 'Enter',
      Backquote: '`',
      Minus: '-',
      Equal: '=',
      BracketLeft: '[',
      BracketRight: ']',
      Backslash: '\\',
      Semicolon: ';',
      Quote: "'",
      Comma: ',',
      Period: '.',
      Slash: '/',
    };
    if (codeMap[e.code]) return codeMap[e.code];
  }
  const k = e.key || '';
  if (['Control', 'Shift', 'Alt', 'Meta', 'Dead', 'Unidentified'].includes(k)) return '';
  if (k === ' ') return 'Space';
  if (k.length === 1) return k.toUpperCase();
  return k[0].toUpperCase() + k.slice(1);
}

export function formatShortcutFromEvent(e) {
  const mods = [];
  if (e.ctrlKey) mods.push('Ctrl');
  if (e.altKey) mods.push('Alt');
  if (e.shiftKey) mods.push('Shift');
  if (e.metaKey) mods.push('Meta');
  const mainKey = extractKeyName(e);
  if (!mainKey) return null;
  const isFunctionKey = /^F([2-9]|1[0-2])$/.test(mainKey);
  if (!mods.length && !isFunctionKey) return null;
  return [...mods, mainKey].join('+');
}

function cleanHotkeyStr(s) {
  return String(s || '').replace(/[<>]/g, '').trim().toLowerCase();
}

export function getShortcutWarning(value, { otherHotkey, otherLabel = 'the other ShadowTrace shortcut', osConflict } = {}) {
  if (!value) return null;
  if (otherHotkey && cleanHotkeyStr(value) === cleanHotkeyStr(otherHotkey)) {
    return {
      level: 'error',
      message: `${value} is already in use by ${otherLabel}. Pick a different combination.`,
    };
  }
  if (osConflict && cleanHotkeyStr(osConflict) === cleanHotkeyStr(value)) {
    return {
      level: 'warning',
      message: `${value} is already in use by the system or another desktop application.`,
    };
  }
  const reserved = RESERVED_SHORTCUTS.get(value);
  if (reserved) {
    return {
      level: 'warning',
      message: `${value} is already in use as a system/browser shortcut (${reserved}). Choose another combination to avoid conflicts.`,
    };
  }
  return null;
}

export default function HotkeyRecorder({
  label,
  value,
  defaultValue,
  otherHotkey,
  otherLabel,
  osConflict,
  onChange,
  disabled = false,
}) {
  const [recording, setRecording] = useState(false);
  const [hint, setHint] = useState('');
  const wrapRef = useRef(null);
  const swallowKeyUpRef = useRef(false);

  useEffect(() => {
    if (!recording) return;

    const onKeyDown = (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (e.key === 'Escape') {
        swallowKeyUpRef.current = true;
        setRecording(false);
        setHint('');
        return;
      }
      const combo = formatShortcutFromEvent(e);
      if (!combo) {
        setHint('Press a modifier (Ctrl, Alt, Shift) + key, or F2–F12 (Esc to cancel)');
        return;
      }
      swallowKeyUpRef.current = true;
      onChange(combo);
      setRecording(false);
      setHint('');
    };

    const onKeyUp = (e) => {
      e.preventDefault();
      e.stopPropagation();
      swallowKeyUpRef.current = false;
    };

    const onMouseDownOutside = (e) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target)) {
        setRecording(false);
        setHint('');
      }
    };

    window.addEventListener('keydown', onKeyDown, true);
    window.addEventListener('keyup', onKeyUp, true);
    document.addEventListener('mousedown', onMouseDownOutside, true);
    return () => {
      window.removeEventListener('keydown', onKeyDown, true);
      window.removeEventListener('keyup', onKeyUp, true);
      document.removeEventListener('mousedown', onMouseDownOutside, true);
    };
  }, [recording, onChange]);

  const warning = getShortcutWarning(value, { otherHotkey, otherLabel, osConflict });

  return (
    <div ref={wrapRef} className={`hk-recorder ${disabled ? 'disabled' : ''}`}>
      <div className="hk-label-row">
        <span className="hk-label">{label}</span>
        {defaultValue && value !== defaultValue && (
          <button
            type="button"
            className="hk-reset-btn"
            disabled={disabled}
            onClick={() => onChange(defaultValue)}
            title={`Reset to default (${defaultValue})`}
          >
            <RotateCcw size={11} /> Reset to default
          </button>
        )}
      </div>

      <div className="hk-input-row">
        <button
          type="button"
          className={`hk-capture-btn ${recording ? 'recording' : ''}`}
          disabled={disabled}
          onClick={() => {
            if (swallowKeyUpRef.current) {
              swallowKeyUpRef.current = false;
              return;
            }
            setRecording((r) => !r);
            setHint('');
          }}
        >
          <Keyboard size={14} />
          <span className="hk-combo">
            {recording ? 'Press keys now… (Esc to cancel)' : value || 'None set'}
          </span>
          <span className="hk-badge">{recording ? 'Listening…' : 'Record key'}</span>
        </button>
      </div>

      {hint && <div className="hk-hint">{hint}</div>}
      {warning && (
        <div className={`hk-warning ${warning.level}`}>
          <AlertTriangle size={13} />
          <span>{warning.message}</span>
        </div>
      )}
    </div>
  );
}
