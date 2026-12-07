import 'dotenv/config';
import { createClient } from '@supabase/supabase-js';
import WebSocket from 'ws';

const rawPort = (process.env.PORT || '').trim();
export const PORT = rawPort && Number.isNaN(Number(rawPort)) ? rawPort : Number(rawPort || 7860);
export const SECRET_KEY = process.env.SECRET_KEY || '';
export const SUPABASE_URL = (process.env.SUPABASE_URL || '').replace(/\/+$/, '');
export const SUPABASE_SERVICE_KEY = (
  process.env.SUPABASE_SERVICE_KEY ||
  process.env.SUPABASE_SECRET_KEY ||
  ''
).trim();
export const SUPABASE_PUBLISHABLE_KEY = (process.env.SUPABASE_PUBLISHABLE_KEY || '').trim();
export const APP_BASE_URL = (process.env.APP_BASE_URL || `http://127.0.0.1:${typeof PORT === 'number' ? PORT : 7860}`).replace(/\/+$/, '');
export const GOOGLE_OAUTH_ENABLED = (process.env.GOOGLE_OAUTH_ENABLED || 'true').toLowerCase() === 'true';

let parsedHost = '';
try {
  parsedHost = new URL(APP_BASE_URL).hostname;
} catch {
  parsedHost = '';
}
export const IS_LOCAL_RUN = ['127.0.0.1', 'localhost', '::1'].includes(parsedHost);
export const AUTO_START_HELPER =
  (process.env.AUTO_START_HELPER || (IS_LOCAL_RUN ? 'true' : 'false')).toLowerCase() === 'true';
export const HELPER_HOTKEY = (process.env.HELPER_HOTKEY || '').trim();

export const ALLOWED_ORIGINS = new Set([APP_BASE_URL]);
for (const extra of (process.env.EXTRA_ORIGINS || '').split(',')) {
  const clean = extra.trim().replace(/\/+$/, '');
  if (clean) ALLOWED_ORIGINS.add(clean);
}
if (IS_LOCAL_RUN) {
  const p = typeof PORT === 'number' ? PORT : 7860;
  ALLOWED_ORIGINS.add(`http://127.0.0.1:${p}`);
  ALLOWED_ORIGINS.add(`http://localhost:${p}`);
  ALLOWED_ORIGINS.add('http://127.0.0.1:5173');
  ALLOWED_ORIGINS.add('http://localhost:5173');
}

export function validateConfig() {
  if (!SECRET_KEY) {
    console.error('❌ SECRET_KEY is not set in .env — refusing to start with an unstable key.');
    process.exit(1);
  }
  if (!SUPABASE_URL || !SUPABASE_SERVICE_KEY) {
    console.error('❌ SUPABASE_URL / SUPABASE_SECRET_KEY (or SUPABASE_SERVICE_KEY) missing in .env.');
    process.exit(1);
  }
  if (SUPABASE_SERVICE_KEY.startsWith('sb_publishable_')) {
    console.error('❌ SUPABASE_SERVICE_KEY / SUPABASE_SECRET_KEY looks like a PUBLISHABLE key.');
    process.exit(1);
  }
}

validateConfig();

export const supabaseAdmin = createClient(SUPABASE_URL, SUPABASE_SERVICE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false },
  realtime: { transport: WebSocket },
});

export const supabaseAuth = createClient(
  SUPABASE_URL,
  SUPABASE_PUBLISHABLE_KEY || SUPABASE_SERVICE_KEY,
  {
    auth: { persistSession: false, autoRefreshToken: false },
    realtime: { transport: WebSocket },
  }
);
