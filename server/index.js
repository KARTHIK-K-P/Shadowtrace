import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import multer from 'multer';
import sharp from 'sharp';
import * as XLSX from 'xlsx';

import {
  ALLOWED_ORIGINS,
  APP_BASE_URL,
  AUTO_START_HELPER,
  GOOGLE_OAUTH_ENABLED,
  HELPER_HOTKEY,
  IS_LOCAL_RUN,
  PORT,
  SECRET_KEY,
  SUPABASE_PUBLISHABLE_KEY,
  SUPABASE_SERVICE_KEY,
  SUPABASE_URL,
  supabaseAdmin,
  supabaseAuth,
} from './config.js';
import {
  clearSessionCookies,
  csrfAndOriginMiddleware,
  ensureCsrfCookie,
  isRateLimited,
  loginRequired,
  sessionMiddleware,
  setSessionCookies,
} from './session.js';
import {
  createGuestSession,
  deleteGuestSession,
  getGuestSession,
  getSignedInUserPrefs,
  hotkeyToAgentFormat,
  isGuestId,
  normalizeHotkeyDisplay,
  normalizePreferences,
  saveSignedInUserPrefs,
  seedUserPrefsCache,
  updateGuestKeys,
  updateGuestPrefs,
} from './authSecurity.js';
import { extractFromUpload } from './iocExtractor.js';
import {
  batchCheck,
  clearUserCache,
  countUserCache,
  detectTargetType,
  keyRoleLabel,
  maskKey,
  pacedBulkCheck,
  runCheck,
} from './reputation.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const STATIC_DIR = path.join(ROOT_DIR, 'static');
const CLIENT_DIST = path.join(ROOT_DIR, 'client', 'dist');

const app = express();
app.set('trust proxy', 1);

app.use(
  helmet({
    frameguard: { action: 'deny' },
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
        imgSrc: ["'self'", 'data:', 'blob:', 'https://*.supabase.co'],
        connectSrc: ["'self'"],
        frameAncestors: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
      },
    },
    crossOriginEmbedderPolicy: false,
  })
);

app.use(
  cors({
    origin(origin, cb) {
      if (!origin || ALLOWED_ORIGINS.has(origin)) return cb(null, true);
      return cb(new Error('Origin not allowed by CORS'));
    },
    credentials: true,
  })
);

app.use(cookieParser());
app.use(express.json({ limit: '4mb' }));
app.use(sessionMiddleware(SECRET_KEY));
app.use(csrfAndOriginMiddleware);

// Serve static assets (logo, downloadable hover helper)
app.use('/static', express.static(STATIC_DIR));

app.get('/api/download/helper', (_req, res) => {
  const filePath = path.join(STATIC_DIR, 'shadowtrace_agent.py');
  return res.download(filePath, 'shadowtrace_agent.py');
});

// ============ HELPERS ============
function getRequestBaseUrl(req) {
  if (IS_LOCAL_RUN) {
    const host = req.get('host');
    if (host) return `${req.protocol}://${host}`.replace(/\/+$/, '');
  }
  return APP_BASE_URL;
}

async function getCurrentUser(userId) {
  if (!userId) return null;
  if (isGuestId(userId)) return getGuestSession(userId);
  try {
    const { data, error } = await supabaseAdmin.from('profiles').select('*').eq('id', userId).single();
    if (error) return null;
    return data;
  } catch {
    return null;
  }
}

async function resolveActorAndPrefs(userId) {
  if (!userId) return { user: null, prefs: null, isGuest: false };
  if (isGuestId(userId)) {
    const guest = getGuestSession(userId);
    if (!guest) return { user: null, prefs: null, isGuest: true };
    return { user: guest, prefs: guest.preferences, isGuest: true };
  }
  const user = await getCurrentUser(userId);
  if (!user) return { user: null, prefs: null, isGuest: false };
  const prefs = await getSignedInUserPrefs(userId);
  return { user, prefs, isGuest: false };
}

async function ensureProfile(sbUser) {
  const userId = sbUser.id;
  const email = sbUser.email || null;
  const nowIso = new Date().toISOString();
  seedUserPrefsCache(userId, sbUser.user_metadata);

  try {
    const { data: existing } = await supabaseAdmin.from('profiles').select('*').eq('id', userId).maybeSingle();
    if (existing) {
      await supabaseAdmin.from('profiles').update({ last_login: nowIso }).eq('id', userId);
      return { ...existing, last_login: nowIso };
    }
  } catch (e) {
    console.error('Profile lookup error:', e.message);
  }

  let baseUsername = email ? email.split('@')[0] : `user_${userId.slice(0, 8)}`;
  baseUsername = baseUsername.replace(/[^a-zA-Z0-9_.-]/g, '') || `user_${userId.slice(0, 8)}`;
  let username = baseUsername;
  let counter = 1;
  while (true) {
    const { data: rows } = await supabaseAdmin.from('profiles').select('id').eq('username', username);
    if (!rows || rows.length === 0) break;
    username = `${baseUsername}${counter++}`;
  }

  const newProfile = {
    id: userId,
    email,
    username,
    created_at: nowIso,
    last_login: nowIso,
  };
  const { error: insertErr } = await supabaseAdmin.from('profiles').insert(newProfile);
  if (insertErr) {
    throw new Error(`Could not create user profile: ${insertErr.message}`);
  }
  return newProfile;
}

function safeExportCell(val) {
  if (val === null || val === undefined) return '';
  const s = String(val);
  if (s && ['=', '+', '-', '@', '\t', '\r'].includes(s[0])) return `'${s}`;
  return s;
}

// ============ HOVER-LOOKUP AGENT STATE ============
const AGENT_STATE = new Map(); // userId -> { active, lastSeen, startedAt }
let localLastSeen = 0;
const AGENT_TOKEN_SECRET = crypto.createHmac('sha256', SECRET_KEY).update('shadowtrace-agent-v1').digest();
const AGENT_TOKEN_MAX_AGE_MS = 90 * 24 * 3600 * 1000;
const LOCAL_AGENT_SECRET = crypto.randomBytes(32).toString('base64url');
let helperProc = null;

function createAgentToken(uid) {
  const payload = Buffer.from(JSON.stringify({ uid, ts: Date.now() }), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', AGENT_TOKEN_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyAgentToken(token) {
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.', 2);
  const expected = crypto.createHmac('sha256', AGENT_TOKEN_SECRET).update(payload).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!parsed?.uid || Date.now() - parsed.ts > AGENT_TOKEN_MAX_AGE_MS) return null;
    return parsed.uid;
  } catch {
    return null;
  }
}

function getLocalAgentUid() {
  let best = null;
  for (const [uid, st] of AGENT_STATE.entries()) {
    if (st.active && (!best || st.startedAt > best.startedAt)) {
      best = { uid, startedAt: st.startedAt };
    }
  }
  return best ? best.uid : null;
}

function hotkeyLabel() {
  const hk = HELPER_HOTKEY || (process.platform === 'darwin' ? '<ctrl>+<shift>+x' : '<ctrl>+<alt>+x');
  return hk
    .split('+')
    .map((p) => {
      const clean = p.replace(/[<>]/g, '').trim();
      return clean.length > 1 ? clean[0].toUpperCase() + clean.slice(1) : clean.toUpperCase();
    })
    .join('+');
}

function agentRequired(req, res, next) {
  const localSecret = String(req.headers['x-local-secret'] || '');
  if (localSecret) {
    const ip = req.ip || req.socket?.remoteAddress || '';
    const isLocalIp = ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(ip);
    const a = Buffer.from(localSecret);
    const b = Buffer.from(LOCAL_AGENT_SECRET);
    if (!isLocalIp || a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.status(401).json({ error: 'Invalid local helper secret' });
    }
    req.agentLocal = true;
    req.agentUid = getLocalAgentUid();
    return next();
  }
  const auth = String(req.headers.authorization || '');
  const token = auth.toLowerCase().startsWith('bearer ') ? auth.slice(7).trim() : '';
  const uid = verifyAgentToken(token);
  if (!uid) return res.status(401).json({ error: 'Invalid or expired agent token' });
  req.agentLocal = false;
  req.agentUid = uid;
  return next();
}

function stopHelper() {
  if (helperProc && !helperProc.killed) {
    try {
      helperProc.kill();
    } catch {}
    helperProc = null;
  }
}

let signalHooksBound = false;

function startHelper() {
  if (helperProc && !helperProc.killed) return;
  const script = path.join(STATIC_DIR, 'shadowtrace_agent.py');
  if (!fs.existsSync(script)) return;
  const venvPy = path.join(ROOT_DIR, '.venv', 'bin', 'python');
  const winVenvPy = path.join(ROOT_DIR, '.venv', 'Scripts', 'python.exe');
  const pythonBin = fs.existsSync(venvPy) ? venvPy : fs.existsSync(winVenvPy) ? winVenvPy : 'python3';

  const env = {
    ...process.env,
    SHADOWTRACE_SERVER: `http://127.0.0.1:${PORT}`,
    SHADOWTRACE_LOCAL_SECRET: LOCAL_AGENT_SECRET,
  };
  if (HELPER_HOTKEY) env.SHADOWTRACE_HOTKEY = HELPER_HOTKEY;

  try {
    helperProc = spawn(pythonBin, [script, '--local'], { env, stdio: 'inherit' });
    helperProc.on('exit', () => {
      helperProc = null;
    });
    if (!signalHooksBound) {
      signalHooksBound = true;
      process.on('exit', stopHelper);
      process.on('SIGINT', () => {
        stopHelper();
        process.exit(0);
      });
      process.on('SIGTERM', () => {
        stopHelper();
        process.exit(0);
      });
    }
  } catch (e) {
    console.warn(`⚠️  Could not start hover-lookup helper: ${e.message}`);
  }
}

// ============ AUTH ROUTES ============
app.get('/api/auth/csrf', (req, res) => {
  const csrf = ensureCsrfCookie(res, req);
  res.json({
    csrf_token: csrf,
    google_enabled: GOOGLE_OAUTH_ENABLED,
  });
});

app.get('/api/auth/google', (req, res) => {
  if (!GOOGLE_OAUTH_ENABLED) return res.status(400).json({ error: 'Google sign-in is not enabled' });
  const redirectTo = `${getRequestBaseUrl(req)}/auth/callback`;
  const authUrl = `${SUPABASE_URL}/auth/v1/authorize?provider=google&redirect_to=${encodeURIComponent(redirectTo)}`;
  return res.redirect(authUrl);
});

app.post('/api/auth/session', async (req, res) => {
  const { access_token: accessToken, refresh_token: refreshToken } = req.body || {};
  if (!accessToken) return res.status(400).json({ error: 'access_token required' });
  try {
    const { data, error } = await supabaseAuth.auth.getUser(accessToken);
    if (error || !data?.user) return res.status(401).json({ error: error?.message || 'Invalid token' });
    const prevUid = req.sessionData?.user_id;
    if (isGuestId(prevUid)) {
      deleteGuestSession(prevUid);
      clearUserCache(prevUid);
      AGENT_STATE.delete(prevUid);
    }
    const profile = await ensureProfile(data.user);
    setSessionCookies(res, req, {
      user_id: profile.id,
      username: profile.username,
      email: profile.email,
      is_guest: false,
      refresh_token: refreshToken || null,
    });
    return res.json({ status: 'success', username: profile.username });
  } catch (e) {
    console.error('Session creation error:', e.message);
    return res.status(401).json({ error: 'Sign-in failed' });
  }
});

app.post('/api/auth/guest', (req, res) => {
  const prevUid = req.sessionData?.user_id;
  if (isGuestId(prevUid)) {
    deleteGuestSession(prevUid);
    clearUserCache(prevUid);
    AGENT_STATE.delete(prevUid);
  }
  const guest = createGuestSession();
  setSessionCookies(res, req, {
    user_id: guest.id,
    username: 'Guest',
    email: null,
    is_guest: true,
  });
  return res.json({ status: 'success', username: 'Guest', is_guest: true });
});

app.post('/api/auth/logout', (req, res) => {
  const uid = req.sessionData?.user_id;
  if (uid) {
    AGENT_STATE.delete(uid);
    if (isGuestId(uid)) {
      deleteGuestSession(uid);
      clearUserCache(uid);
    }
  }
  clearSessionCookies(res);
  res.json({ status: 'success' });
});

app.get('/api/auth/me', loginRequired, async (req, res) => {
  const uid = req.sessionData.user_id;
  const { user, prefs, isGuest } = await resolveActorAndPrefs(uid);
  if (!user) {
    clearSessionCookies(res);
    return res.status(401).json({ error: 'User not found' });
  }
  ensureCsrfCookie(res, req);
  return res.json({
    is_guest: isGuest,
    username: user.username,
    email: user.email || null,
    avatar_url: user.avatar_url || null,
    has_key_1: Boolean(user.api_key_1),
    has_key_2: Boolean(user.api_key_2),
    key_1_masked: maskKey(user.api_key_1 || ''),
    key_2_masked: maskKey(user.api_key_2 || ''),
    key_1_type: keyRoleLabel(user.api_key_1 || ''),
    key_2_type: keyRoleLabel(user.api_key_2 || ''),
    member_since: isGuest ? null : user.created_at,
    preferences: prefs,
  });
});

// ============ PROFILE & AVATAR API ============
async function updateProfileName(req, res) {
  if (isGuestId(req.sessionData.user_id)) {
    return res.status(403).json({ error: 'Guest users do not have a saved profile. Sign in to edit a profile.' });
  }
  const raw = String(req.body?.username || '').trim().replace(/\s+/g, ' ');
  if (raw.length < 2 || raw.length > 32) {
    return res.status(400).json({ error: 'Display name must be between 2 and 32 characters.' });
  }
  if (!/^[a-zA-Z0-9_.\- ]+$/.test(raw)) {
    return res.status(400).json({ error: 'Display name can only use letters, numbers, spaces, dots, underscores, or hyphens.' });
  }
  const userId = req.sessionData.user_id;
  try {
    const { data: conflict } = await supabaseAdmin
      .from('profiles')
      .select('id')
      .neq('id', userId)
      .ilike('username', raw)
      .limit(1);
    if (conflict && conflict.length > 0) {
      return res.status(409).json({ error: 'That display name is already in use. Please choose another.' });
    }
    const { error: upErr } = await supabaseAdmin
      .from('profiles')
      .update({ username: raw })
      .eq('id', userId);
    if (upErr) throw upErr;

    setSessionCookies(res, req, { ...req.sessionData, username: raw });
    return res.json({ status: 'success', username: raw });
  } catch (e) {
    console.error('Profile update error:', e.message);
    return res.status(500).json({ error: 'Could not update your profile name.' });
  }
}

app.patch('/api/user/profile', loginRequired, updateProfileName);
app.post('/api/user/profile', loginRequired, updateProfileName);

const avatarUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
});

app.post('/api/user/avatar', loginRequired, avatarUpload.single('avatar'), async (req, res) => {
  if (isGuestId(req.sessionData.user_id)) {
    return res.status(403).json({ error: 'Guest users do not have a saved profile.' });
  }
  if (!req.file) return res.status(400).json({ error: 'No image uploaded' });
  if (!req.file.mimetype?.startsWith('image/')) {
    return res.status(400).json({ error: 'File must be an image' });
  }
  try {
    const processed = await sharp(req.file.buffer, { limitInputPixels: 25_000_000 })
      .resize(300, 300, { fit: 'inside', withoutEnlargement: true })
      .jpeg({ quality: 85 })
      .toBuffer();

    const userId = req.sessionData.user_id;
    const storagePath = `${userId}/avatar.jpg`;
    const { error: upErr } = await supabaseAdmin.storage.from('avatars').upload(storagePath, processed, {
      contentType: 'image/jpeg',
      upsert: true,
    });
    if (upErr) throw upErr;

    const { data: pub } = supabaseAdmin.storage.from('avatars').getPublicUrl(storagePath);
    const publicUrl = `${pub.publicUrl}?t=${Math.floor(Date.now() / 1000)}`;
    await supabaseAdmin.from('profiles').update({ avatar_url: publicUrl }).eq('id', userId);
    return res.json({ status: 'success', avatar_url: publicUrl });
  } catch (e) {
    console.error('Avatar upload error:', e.message);
    return res.status(400).json({ error: 'Failed to process avatar image' });
  }
});

app.delete('/api/user/avatar', loginRequired, async (req, res) => {
  const userId = req.sessionData.user_id;
  if (isGuestId(userId)) {
    return res.status(403).json({ error: 'Guest users do not have a saved profile.' });
  }
  try {
    await supabaseAdmin.storage.from('avatars').remove([`${userId}/avatar.jpg`]);
  } catch {}
  await supabaseAdmin.from('profiles').update({ avatar_url: null }).eq('id', userId);
  res.json({ status: 'success' });
});

// ============ OPEN API KEYS ============
app.post('/api/keys', loginRequired, async (req, res) => {
  const key1 = String(req.body?.api_key_1 || '').trim();
  const key2 = String(req.body?.api_key_2 || '').trim();
  if (!key1 && !key2) return res.status(400).json({ error: 'Enter at least one key' });
  const userId = req.sessionData.user_id;
  if (isGuestId(userId)) {
    const guest = updateGuestKeys(userId, { key1, key2 });
    if (!guest) return res.status(401).json({ error: 'Guest session expired' });
    clearUserCache(userId);
    return res.json({
      status: 'success',
      message: 'Keys active in memory for this guest session (cleared on exit)',
      key_1_type: keyRoleLabel(key1),
      key_2_type: keyRoleLabel(key2),
    });
  }
  const update = {};
  if (key1) update.api_key_1 = key1;
  if (key2) update.api_key_2 = key2;
  await supabaseAdmin.from('profiles').update(update).eq('id', userId);
  clearUserCache(userId);
  res.json({
    status: 'success',
    message: 'Open API keys saved & auto-detected',
    key_1_type: keyRoleLabel(key1),
    key_2_type: keyRoleLabel(key2),
  });
});

app.delete('/api/keys', loginRequired, async (req, res) => {
  const userId = req.sessionData.user_id;
  if (isGuestId(userId)) {
    updateGuestKeys(userId, { clear: true });
    clearUserCache(userId);
    return res.json({ status: 'success' });
  }
  await supabaseAdmin.from('profiles').update({ api_key_1: null, api_key_2: null }).eq('id', userId);
  clearUserCache(userId);
  res.json({ status: 'success' });
});

// ============ RECENT IPS ============
app.get('/api/recent_ips', loginRequired, async (req, res) => {
  if (isGuestId(req.sessionData.user_id)) {
    return res.json({ recent_ips: [] });
  }
  const user = await getCurrentUser(req.sessionData.user_id);
  res.json({ recent_ips: user?.recent_ips || [] });
});

app.post('/api/recent_ips', loginRequired, async (req, res) => {
  if (isGuestId(req.sessionData.user_id)) {
    return res.json({ status: 'success', recent_ips: [] });
  }
  const newIps = Array.isArray(req.body?.ips) ? req.body.ips : [];
  const user = await getCurrentUser(req.sessionData.user_id);
  const existing = Array.isArray(user?.recent_ips) ? [...user.recent_ips] : [];
  for (const ip of newIps) {
    if (ip && !existing.includes(ip)) existing.unshift(ip);
  }
  const trimmed = existing.slice(0, 50);
  await supabaseAdmin.from('profiles').update({ recent_ips: trimmed }).eq('id', req.sessionData.user_id);
  res.json({ status: 'success', recent_ips: trimmed });
});

// ============ PER-USER CACHE ============
app.get('/api/cache/stats', loginRequired, (req, res) => {
  res.json({ size: countUserCache(req.sessionData.user_id) });
});

app.post('/api/cache/clear', loginRequired, (req, res) => {
  clearUserCache(req.sessionData.user_id);
  res.json({ status: 'success' });
});

// ============ REPUTATION CHECK API ============
app.post('/api/check', loginRequired, async (req, res) => {
  const target = req.body?.ip || req.body?.target;
  if (!target) return res.status(400).json({ error: 'A target (IP, domain, URL, or file hash) is required' });
  const user = await getCurrentUser(req.sessionData.user_id);
  if (!user) return res.status(401).json({ error: 'User profile not found' });
  const result = await runCheck(target, [user.api_key_1 || '', user.api_key_2 || ''], null, user.id);
  res.json(result);
});

app.post('/api/check/batch', loginRequired, async (req, res) => {
  const items = (Array.isArray(req.body?.items) ? req.body.items : [])
    .map((x) => String(x || '').trim())
    .filter(Boolean)
    .slice(0, 300);
  const isDomain = Boolean(req.body?.is_domain);
  if (!items.length) return res.status(400).json({ error: 'No items provided' });
  const user = await getCurrentUser(req.sessionData.user_id);
  if (!user) return res.status(401).json({ error: 'User profile not found' });
  const results = await batchCheck(items, [user.api_key_1 || '', user.api_key_2 || ''], isDomain, user.id);
  res.json(results);
});

app.post('/api/check/domain', loginRequired, async (req, res) => {
  const domain = req.body?.domain;
  if (!domain) return res.status(400).json({ error: 'Domain required' });
  const user = await getCurrentUser(req.sessionData.user_id);
  if (!user) return res.status(401).json({ error: 'User profile not found' });
  const result = await runCheck(domain, [user.api_key_1 || '', user.api_key_2 || ''], 'domain', user.id);
  res.json(result);
});

// ============ FILE UPLOAD ============
const docUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 16 * 1024 * 1024 },
});

app.post('/api/upload', loginRequired, docUpload.single('file'), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  try {
    const result = await extractFromUpload(req.file.originalname || '', req.file.buffer);
    result.ips = result.items;
    result.count = result.items.length;
    if (!result.items.length) {
      result.message = 'No IPs, domains, URLs or file hashes found in this file';
    }
    return res.json(result);
  } catch (e) {
    return res.status(400).json({ error: e.message || 'Could not read this file.' });
  }
});

// ============ EXPORTS ============
app.post('/api/export/csv', loginRequired, (req, res) => {
  const results = req.body?.data;
  if (!Array.isArray(results) || !results.length) return res.status(400).json({ error: 'No data' });
  const cols = ['ip', 'domain', 'country_name', 'isp', 'reputation', 'abuse_score', 'total_reports'];
  const csvEscape = (v) => `"${safeExportCell(v).replace(/"/g, '""')}"`;
  const lines = [cols.join(','), ...results.map((r) => cols.map((k) => csvEscape(r?.[k] ?? '')).join(','))];
  const ts = new Date().toISOString().replace(/[:T-]/g, '').slice(0, 15);
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="shadowtrace_${ts}.csv"`);
  res.send(lines.join('\r\n'));
});

app.post('/api/export/excel', loginRequired, (req, res) => {
  const results = req.body?.data;
  if (!Array.isArray(results) || !results.length) return res.status(400).json({ error: 'No data' });
  const safeRows = results.map((r) => {
    const out = {};
    for (const [k, v] of Object.entries(r || {})) out[k] = safeExportCell(v);
    return out;
  });
  const wb = XLSX.utils.book_new();
  const ws = XLSX.utils.json_to_sheet(safeRows);
  XLSX.utils.book_append_sheet(wb, ws, 'ShadowTrace_Report');
  const buf = XLSX.write(wb, { type: 'buffer', bookType: 'xlsx' });
  const ts = new Date().toISOString().replace(/[:T-]/g, '').slice(0, 15);
  res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.setHeader('Content-Disposition', `attachment; filename="shadowtrace_${ts}.xlsx"`);
  res.send(buf);
});

app.post('/api/export/json', loginRequired, (req, res) => {
  const results = req.body?.data || [];
  const ts = new Date().toISOString().replace(/[:T-]/g, '').slice(0, 15);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="shadowtrace_${ts}.json"`);
  res.send(JSON.stringify(results, null, 2));
});

// ============ PREFERENCES (HOVER MODE & HOTKEYS) ============
app.get('/api/preferences', loginRequired, async (req, res) => {
  const uid = req.sessionData.user_id;
  const { prefs, isGuest } = await resolveActorAndPrefs(uid);
  if (!prefs) return res.status(401).json({ error: 'Session not found' });
  res.json({ ...prefs, is_guest: isGuest, saved: !isGuest });
});

async function savePreferencesRoute(req, res) {
  const uid = req.sessionData.user_id;
  const { user, prefs: current, isGuest } = await resolveActorAndPrefs(uid);
  if (!user || !current) return res.status(401).json({ error: 'Session not found' });

  const next = normalizePreferences(req.body || {}, current);
  if (next.hover_hotkey.toLowerCase() === next.box_hotkey.toLowerCase()) {
    return res.status(400).json({ error: 'Hover hotkey and Box Select hotkey cannot be the same combination.' });
  }

  const updated = isGuest ? updateGuestPrefs(uid, next) : await saveSignedInUserPrefs(uid, next);
  return res.json({
    status: 'success',
    preferences: updated,
    is_guest: isGuest,
    saved: !isGuest,
  });
}

app.put('/api/preferences', loginRequired, savePreferencesRoute);
app.post('/api/preferences', loginRequired, savePreferencesRoute);

// ============ HOVER-LOOKUP AGENT ROUTES ============
app.post('/api/agent/token', loginRequired, (req, res) => {
  res.json({ token: createAgentToken(req.sessionData.user_id) });
});

app.post('/api/agent/start', loginRequired, async (req, res) => {
  const uid = req.sessionData.user_id;
  const { user, prefs: current, isGuest } = await resolveActorAndPrefs(uid);
  if (!user || !current) return res.status(401).json({ error: 'Session not found' });

  let prefs = current;
  if (req.body && (req.body.check_mode || req.body.hover_mode || req.body.hover_hotkey || req.body.box_hotkey)) {
    const candidate = normalizePreferences(req.body, current);
    if (candidate.hover_hotkey.toLowerCase() === candidate.box_hotkey.toLowerCase()) {
      return res.status(400).json({ error: 'Manual hotkey and Box mode hotkey cannot be the same combination.' });
    }
    prefs = isGuest ? updateGuestPrefs(uid, candidate) : await saveSignedInUserPrefs(uid, candidate);
  }

  const prev = AGENT_STATE.get(uid) || {};
  AGENT_STATE.set(uid, {
    ...prev,
    active: true,
    lastSeen: prev.lastSeen || 0,
    startedAt: Date.now(),
    conflicts: prev.conflicts || null,
  });
  if (AUTO_START_HELPER && (!helperProc || helperProc.killed)) {
    startHelper();
  }
  res.json({ active: true, preferences: prefs, saved: !isGuest });
});

app.post('/api/agent/stop', loginRequired, (req, res) => {
  const prev = AGENT_STATE.get(req.sessionData.user_id) || { lastSeen: 0, startedAt: 0 };
  AGENT_STATE.set(req.sessionData.user_id, { ...prev, active: false });
  res.json({ active: false });
});

app.post('/api/agent/web-focus', loginRequired, (req, res) => {
  const uid = req.sessionData.user_id;
  const prev = AGENT_STATE.get(uid) || { active: false, lastSeen: 0, startedAt: 0 };
  AGENT_STATE.set(uid, {
    ...prev,
    webFocused: Boolean(req.body?.focused),
    webFocusTs: Date.now(),
  });
  res.json({ ok: true });
});

app.get('/api/agent/status', loginRequired, async (req, res) => {
  const now = Date.now();
  const uid = req.sessionData.user_id;
  const st = AGENT_STATE.get(uid) || { active: false, lastSeen: 0 };
  const connected = now - st.lastSeen < 10_000 || now - localLastSeen < 10_000;
  const { prefs, isGuest } = await resolveActorAndPrefs(uid);
  const effectivePrefs = prefs || { check_mode: 'auto', hover_mode: 'auto', hover_hotkey: hotkeyLabel(), box_hotkey: 'Ctrl+Alt+B' };
  const checkMode = effectivePrefs.check_mode || effectivePrefs.hover_mode || 'auto';
  res.json({
    active: Boolean(st.active),
    connected,
    auto: AUTO_START_HELPER,
    helper_running: Boolean(helperProc && !helperProc.killed),
    check_mode: checkMode,
    hover_mode: checkMode,
    hover_hotkey: effectivePrefs.hover_hotkey,
    box_hotkey: effectivePrefs.box_hotkey,
    hotkey_label: effectivePrefs.hover_hotkey || hotkeyLabel(),
    box_hotkey_label: effectivePrefs.box_hotkey,
    hotkey_conflicts: st.conflicts || null,
    is_guest: Boolean(isGuest),
  });
});

app.get('/api/agent/state', agentRequired, async (req, res) => {
  const rawHoverConflict = String(req.query?.conflict_hover || '').trim();
  const rawBoxConflict = String(req.query?.conflict_box || '').trim();
  const conflictHover = rawHoverConflict ? normalizeHotkeyDisplay(rawHoverConflict, rawHoverConflict) : null;
  const conflictBox = rawBoxConflict ? normalizeHotkeyDisplay(rawBoxConflict, rawBoxConflict) : null;
  const conflicts = conflictHover || conflictBox ? { hover: conflictHover, box: conflictBox } : null;

  let active = false;
  if (req.agentLocal) {
    localLastSeen = Date.now();
    if (req.agentUid) {
      const st = AGENT_STATE.get(req.agentUid) || { active: false, lastSeen: 0, startedAt: 0 };
      st.conflicts = conflicts;
      AGENT_STATE.set(req.agentUid, st);
      active = Boolean(st.active);
    }
  } else {
    const st = AGENT_STATE.get(req.agentUid) || { active: false, lastSeen: 0, startedAt: 0 };
    st.lastSeen = Date.now();
    st.conflicts = conflicts;
    AGENT_STATE.set(req.agentUid, st);
    active = Boolean(st.active);
  }

  const { prefs } = req.agentUid ? await resolveActorAndPrefs(req.agentUid) : { prefs: null };
  const checkMode = prefs?.check_mode || prefs?.hover_mode || 'auto';
  const hoverLabel = prefs?.hover_hotkey || hotkeyLabel();
  const boxLabel = prefs?.box_hotkey || (process.platform === 'darwin' ? 'Ctrl+Shift+B' : 'Ctrl+Alt+B');

  const st = req.agentUid ? AGENT_STATE.get(req.agentUid) : null;
  const webFocused = Boolean(st?.webFocused && Date.now() - (st?.webFocusTs || 0) < 60_000);

  return res.json({
    active,
    web_focused: webFocused,
    check_mode: checkMode,
    hover_mode: checkMode,
    hover_hotkey: hotkeyToAgentFormat(hoverLabel),
    box_hotkey: hotkeyToAgentFormat(boxLabel, '<ctrl>+<alt>+b'),
    hover_hotkey_label: hoverLabel,
    box_hotkey_label: boxLabel,
  });
});

async function streamBulkIndicators(req, res, userId, apiKeys) {
  const rawItems = Array.isArray(req.body?.items) ? req.body.items : [];
  const items = rawItems
    .map((x) => String(x || '').trim())
    .filter((x) => Boolean(x) && x.length <= 2048 && detectTargetType(x))
    .slice(0, 300);

  if (!items.length) {
    return res.status(400).json({ error: 'No valid indicators provided' });
  }

  res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();

  const writeLine = (obj) => {
    if (!res.writableEnded) {
      res.write(`${JSON.stringify(obj)}\n`);
    }
  };

  // Deduplicate count preview
  const dedupedCount = new Set(
    items.map((item) => {
      const t = detectTargetType(item);
      return `${t}:${t === 'url' ? item : item.toLowerCase()}`;
    })
  ).size;

  writeLine({ type: 'start', total: dedupedCount });

  const results = await pacedBulkCheck(items, apiKeys, userId, ({ completed, total, result, index }) => {
    writeLine({ type: 'progress', completed, total, index, result });
  });

  writeLine({ type: 'done', total: results.length, results });
  res.end();
}

app.post('/api/check/bulk-stream', loginRequired, async (req, res) => {
  if (req.body?.screenshot || req.body?.image) {
    return res.status(400).json({ error: 'Screenshots are not accepted — send only extracted indicators.' });
  }
  const user = await getCurrentUser(req.sessionData.user_id);
  if (!user) return res.status(401).json({ error: 'User profile not found' });
  return streamBulkIndicators(req, res, user.id, [user.api_key_1 || '', user.api_key_2 || '']);
});

app.post('/api/agent/lookup', agentRequired, async (req, res) => {
  const st = req.agentUid ? AGENT_STATE.get(req.agentUid) : null;
  if (!st?.active) {
    return res.status(403).json({ error: 'ShadowTrace is stopped. Press Start in the web app.' });
  }
  const target = String(req.body?.target || '').trim();
  if (!target || target.length > 2048) return res.status(400).json({ error: 'Invalid target' });
  if (isRateLimited(`agent:${req.agentUid}`, 40, 60)) {
    return res.status(429).json({ error: 'Rate limit exceeded — slow down' });
  }
  const ttype = detectTargetType(target);
  if (!ttype) return res.status(400).json({ error: 'Not an IP, domain, URL or file hash' });

  const user = await getCurrentUser(req.agentUid);
  if (!user) return res.status(500).json({ error: 'Could not load your API keys' });
  const r = await runCheck(target, [user.api_key_1 || '', user.api_key_2 || ''], ttype, req.agentUid);
  return res.json({
    target: r.ip || target,
    type: ttype,
    detail: r.domain || 'Unknown',
    country_code: r.country_code || '',
    country_name: r.country_name || 'Unknown',
    isp: r.isp || 'N/A',
    abuse_score: r.abuse_score ?? -1,
    total_reports: r.total_reports ?? 0,
    reputation: r.reputation || 'Error',
    verdict: r.verdict || 'unknown',
    source: r.source || 'None',
  });
});

app.post('/api/agent/box-lookup', agentRequired, async (req, res) => {
  const st = req.agentUid ? AGENT_STATE.get(req.agentUid) : null;
  if (!st?.active) {
    return res.status(403).json({ error: 'ShadowTrace is stopped. Press Start in the web app.' });
  }
  if (req.body?.screenshot || req.body?.image) {
    return res.status(400).json({ error: 'Screenshots are not accepted — send only extracted indicators.' });
  }
  if (isRateLimited(`agent_box:${req.agentUid}`, 12, 60)) {
    return res.status(429).json({ error: 'Box Select rate limit exceeded — wait a moment' });
  }
  const user = await getCurrentUser(req.agentUid);
  if (!user) return res.status(500).json({ error: 'Could not load your API keys' });
  return streamBulkIndicators(req, res, req.agentUid, [user.api_key_1 || '', user.api_key_2 || '']);
});

// Multer & global error handler
app.use((err, _req, res, _next) => {
  if (err?.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ error: 'File too large' });
  }
  if (err?.message?.includes('CORS')) {
    return res.status(403).json({ error: err.message });
  }
  console.error('Unhandled error:', err);
  return res.status(500).json({ error: 'Internal server error' });
});

// Serve built React frontend
if (fs.existsSync(CLIENT_DIST)) {
  app.use(express.static(CLIENT_DIST));
  app.get('*', (_req, res) => {
    res.sendFile(path.join(CLIENT_DIST, 'index.html'));
  });
} else {
  app.get('*', (_req, res) => {
    res.status(200).send('ShadowTrace API running. Run `npm run build` to build the React client, or `npm run dev`.');
  });
}

async function start() {
  console.log('\n' + '='.repeat(64));
  console.log('🔍 ShadowTrace — Express + React Server');
  console.log('='.repeat(64));
  try {
    const { error } = await supabaseAdmin.from('profiles').select('id').limit(1);
    if (error) throw error;
    console.log("✅ Supabase connected, 'profiles' table reachable");
  } catch (e) {
    console.error('❌ Supabase connection failed:', e.message);
    process.exit(1);
  }

  const onListen = () => {
    console.log(`📍 Open: ${typeof PORT === 'number' ? `http://127.0.0.1:${PORT}` : PORT}`);
    console.log(`🖥️  OS: ${os.platform()} | Hotkey: ${hotkeyLabel()}`);
    if (AUTO_START_HELPER) {
      setTimeout(startHelper, 1500);
    }
  };
  if (typeof PORT === 'number') {
    app.listen(PORT, '0.0.0.0', onListen);
  } else {
    app.listen(PORT, onListen);
  }
}

if (process.env.SHADOWTRACE_NO_LISTEN !== '1') {
  start();
}

export { app };
