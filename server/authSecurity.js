import crypto from 'node:crypto';
import { supabaseAdmin } from './config.js';

// ============ PREFERENCES (THREE CHECK MODES & HOTKEYS) ============
export const DEFAULT_HOVER_HOTKEY = process.platform === 'darwin' ? 'Ctrl+Shift+X' : 'Ctrl+Alt+X';
export const DEFAULT_BOX_HOTKEY = process.platform === 'darwin' ? 'Ctrl+Shift+B' : 'Ctrl+Alt+B';
export const VALID_CHECK_MODES = new Set(['auto', 'hotkey', 'box']);

export function defaultPreferences() {
  return {
    check_mode: 'auto', // 'auto' | 'hotkey' | 'box'
    hover_mode: 'auto', // legacy alias synced with check_mode
    hover_hotkey: DEFAULT_HOVER_HOTKEY,
    box_hotkey: DEFAULT_BOX_HOTKEY,
  };
}

const SPECIAL_KEY_MAP = {
  ctrl: 'Ctrl',
  control: 'Ctrl',
  alt: 'Alt',
  option: 'Alt',
  shift: 'Shift',
  meta: 'Meta',
  cmd: 'Meta',
  super: 'Meta',
  esc: 'Escape',
  escape: 'Escape',
  space: 'Space',
  enter: 'Enter',
  return: 'Enter',
  tab: 'Tab',
};

export function normalizeHotkeyDisplay(raw, fallback = DEFAULT_HOVER_HOTKEY) {
  const cleaned = String(raw || '')
    .replace(/[<>]/g, '')
    .trim();
  if (!cleaned) return fallback;
  const parts = cleaned
    .split('+')
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length < 2) return fallback;

  const mods = [];
  let mainKey = '';
  for (const part of parts) {
    const low = part.toLowerCase();
    const mappedMod = SPECIAL_KEY_MAP[low];
    if (mappedMod && ['Ctrl', 'Alt', 'Shift', 'Meta'].includes(mappedMod)) {
      if (!mods.includes(mappedMod)) mods.push(mappedMod);
    } else {
      mainKey = SPECIAL_KEY_MAP[low] || (part.length === 1 ? part.toUpperCase() : part[0].toUpperCase() + part.slice(1));
    }
  }
  if (!mods.length || !mainKey) return fallback;

  const order = ['Ctrl', 'Alt', 'Shift', 'Meta'];
  mods.sort((a, b) => order.indexOf(a) - order.indexOf(b));
  return [...mods, mainKey].join('+');
}

export function hotkeyToAgentFormat(displayHotkey, fallback = '<ctrl>+<alt>+x') {
  const norm = normalizeHotkeyDisplay(displayHotkey, '');
  if (!norm) return fallback;
  return norm
    .split('+')
    .map((part) => {
      const low = part.toLowerCase();
      if (['ctrl', 'alt', 'shift', 'meta'].includes(low)) return `<${low}>`;
      if (low.length > 1) return `<${low}>`;
      return low;
    })
    .join('+');
}

export function normalizePreferences(raw, base = defaultPreferences()) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const requestedMode = src.check_mode ?? src.hover_mode;
  const check_mode = VALID_CHECK_MODES.has(requestedMode) ? requestedMode : base.check_mode || 'auto';
  const hover_hotkey = src.hover_hotkey
    ? normalizeHotkeyDisplay(src.hover_hotkey, base.hover_hotkey)
    : base.hover_hotkey;
  const box_hotkey = src.box_hotkey
    ? normalizeHotkeyDisplay(src.box_hotkey, base.box_hotkey)
    : base.box_hotkey;
  return {
    check_mode,
    hover_mode: check_mode,
    hover_hotkey,
    box_hotkey,
  };
}

// In-memory prefs cache for signed-in users (backed by Supabase auth user_metadata)
const USER_PREFS_CACHE = new Map();

export function seedUserPrefsCache(userId, userMetadata) {
  if (!userId) return;
  const saved = userMetadata?.shadowtrace_prefs;
  if (saved && typeof saved === 'object') {
    USER_PREFS_CACHE.set(userId, normalizePreferences(saved));
  }
}

export async function getSignedInUserPrefs(userId) {
  if (!userId) return defaultPreferences();
  if (USER_PREFS_CACHE.has(userId)) {
    return USER_PREFS_CACHE.get(userId);
  }
  try {
    const { data, error } = await supabaseAdmin.auth.admin.getUserById(userId);
    if (!error && data?.user) {
      const prefs = normalizePreferences(data.user.user_metadata?.shadowtrace_prefs);
      USER_PREFS_CACHE.set(userId, prefs);
      return prefs;
    }
  } catch {}
  const def = defaultPreferences();
  USER_PREFS_CACHE.set(userId, def);
  return def;
}

export async function saveSignedInUserPrefs(userId, nextPrefs) {
  const current = await getSignedInUserPrefs(userId);
  const merged = normalizePreferences(nextPrefs, current);
  USER_PREFS_CACHE.set(userId, merged);
  try {
    const { data } = await supabaseAdmin.auth.admin.getUserById(userId);
    const existingMeta = data?.user?.user_metadata || {};
    await supabaseAdmin.auth.admin.updateUserById(userId, {
      user_metadata: {
        ...existingMeta,
        shadowtrace_prefs: merged,
      },
    });
  } catch (e) {
    console.warn('Could not persist preferences to Supabase user_metadata:', e?.message || e);
  }
  return merged;
}

// ============ GUEST SESSIONS (EPHEMERAL IN-MEMORY ONLY) ============
const GUEST_SESSIONS = new Map();
const GUEST_IDLE_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours

export function isGuestId(userId) {
  return typeof userId === 'string' && userId.startsWith('guest_');
}

export function createGuestSession() {
  pruneStaleGuests();
  const id = `guest_${crypto.randomUUID()}`;
  const now = Date.now();
  const guest = {
    id,
    is_guest: true,
    username: 'Guest',
    email: null,
    avatar_url: null,
    api_key_1: '',
    api_key_2: '',
    preferences: defaultPreferences(),
    created_at: new Date(now).toISOString(),
    lastActive: now,
  };
  GUEST_SESSIONS.set(id, guest);
  return guest;
}

export function getGuestSession(guestId) {
  if (!isGuestId(guestId)) return null;
  const g = GUEST_SESSIONS.get(guestId);
  if (!g) return null;
  if (Date.now() - g.lastActive > GUEST_IDLE_TTL_MS) {
    GUEST_SESSIONS.delete(guestId);
    return null;
  }
  g.lastActive = Date.now();
  return g;
}

export function updateGuestKeys(guestId, { key1, key2, clear = false }) {
  const g = getGuestSession(guestId);
  if (!g) return null;
  if (clear) {
    g.api_key_1 = '';
    g.api_key_2 = '';
  } else {
    if (key1) g.api_key_1 = key1;
    if (key2) g.api_key_2 = key2;
  }
  g.lastActive = Date.now();
  return g;
}

export function updateGuestPrefs(guestId, nextPrefs) {
  const g = getGuestSession(guestId);
  if (!g) return null;
  g.preferences = normalizePreferences(nextPrefs, g.preferences);
  g.lastActive = Date.now();
  return g.preferences;
}

export function deleteGuestSession(guestId) {
  if (!isGuestId(guestId)) return false;
  return GUEST_SESSIONS.delete(guestId);
}

function pruneStaleGuests() {
  const now = Date.now();
  for (const [id, g] of GUEST_SESSIONS.entries()) {
    if (now - g.lastActive > GUEST_IDLE_TTL_MS) {
      GUEST_SESSIONS.delete(id);
    }
  }
}
