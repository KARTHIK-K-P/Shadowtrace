import crypto from 'node:crypto';
import { ALLOWED_ORIGINS, APP_BASE_URL } from './config.js';

export const SESSION_COOKIE = 'shadowtrace_session';
export const CSRF_COOKIE = 'shadowtrace_csrf';
export const SESSION_TTL_MS = 365 * 24 * 60 * 60 * 1000; // 365 days sliding until explicit logout

function sign(payloadB64, secret) {
  return crypto.createHmac('sha256', secret).update(payloadB64).digest('base64url');
}

export function encodeSession(data, secret) {
  const now = Date.now();
  const payload = {
    ...data,
    iat: data.iat || now,
    exp: now + SESSION_TTL_MS,
  };
  const b64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = sign(b64, secret);
  return `${b64}.${sig}`;
}

export function decodeSession(token, secret) {
  if (!token || typeof token !== 'string') return null;
  const dot = token.indexOf('.');
  if (dot <= 0) return null;
  const b64 = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expected = sign(b64, secret);
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(b64, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed !== 'object') return null;
    if (typeof parsed.exp === 'number' && Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function isHttpsRequest(req) {
  return APP_BASE_URL.startsWith('https://') || req.secure || req.headers['x-forwarded-proto'] === 'https';
}

export function setSessionCookies(res, req, sessionData) {
  const secure = isHttpsRequest(req);
  const csrf = sessionData.csrf || crypto.randomBytes(24).toString('base64url');
  const payload = { ...sessionData, csrf };
  const token = encodeSession(payload, req.app.locals.secretKey);
  const isGuest = Boolean(sessionData.is_guest);

  const sessionCookieOpts = {
    httpOnly: true,
    sameSite: 'lax',
    secure,
    path: '/',
  };
  const csrfCookieOpts = {
    httpOnly: false,
    sameSite: 'lax',
    secure,
    path: '/',
  };
  if (!isGuest) {
    sessionCookieOpts.maxAge = SESSION_TTL_MS;
    csrfCookieOpts.maxAge = SESSION_TTL_MS;
  }

  res.cookie(SESSION_COOKIE, token, sessionCookieOpts);
  res.cookie(CSRF_COOKIE, csrf, csrfCookieOpts);
  return payload;
}

export function ensureCsrfCookie(res, req) {
  const existing = req.cookies?.[CSRF_COOKIE];
  if (existing && typeof existing === 'string' && existing.length >= 16) return existing;
  const csrf = crypto.randomBytes(24).toString('base64url');
  res.cookie(CSRF_COOKIE, csrf, {
    httpOnly: false,
    sameSite: 'lax',
    secure: isHttpsRequest(req),
    maxAge: SESSION_TTL_MS,
    path: '/',
  });
  return csrf;
}

export function clearSessionCookies(res) {
  res.clearCookie(SESSION_COOKIE, { path: '/' });
  res.clearCookie(CSRF_COOKIE, { path: '/' });
}

export function sessionMiddleware(secretKey) {
  return (req, res, next) => {
    req.app.locals.secretKey = secretKey;
    const raw = req.cookies?.[SESSION_COOKIE];
    const sess = decodeSession(raw, secretKey);
    req.sessionData = sess;
    // Sliding refresh on authenticated requests so active users never get logged out
    if (sess && sess.user_id) {
      setSessionCookies(res, req, sess);
    }
    next();
  };
}

export function isAllowedOrigin(originOrRef, req) {
  if (!originOrRef) return true;
  try {
    const parsed = new URL(originOrRef);
    const base = `${parsed.protocol}//${parsed.host}`;
    if (ALLOWED_ORIGINS.has(base)) return true;
    const hostBase = `${req.protocol}://${req.get('host')}`;
    return base === hostBase;
  } catch {
    return false;
  }
}

export function csrfAndOriginMiddleware(req, res, next) {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
  if (!req.path.startsWith('/api/')) return next();
  if (req.path.startsWith('/api/agent/') && (req.headers['x-local-secret'] || req.headers.authorization)) {
    return next();
  }
  const origin = req.headers.origin || req.headers.referer;
  if (origin && !isAllowedOrigin(origin, req)) {
    return res.status(403).json({ error: 'Cross-origin request blocked' });
  }
  const cookieCsrf = req.sessionData?.csrf || req.cookies?.[CSRF_COOKIE] || '';
  const headerCsrf = String(req.headers['x-csrf-token'] || '');
  if (cookieCsrf) {
    const a = Buffer.from(cookieCsrf);
    const b = Buffer.from(headerCsrf);
    if (!headerCsrf || a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.status(403).json({ error: 'Invalid or missing CSRF token' });
    }
  }
  return next();
}

export function loginRequired(req, res, next) {
  if (!req.sessionData?.user_id) {
    if (req.path.startsWith('/api/')) {
      return res.status(401).json({ error: 'Not authenticated' });
    }
    return res.redirect('/login');
  }
  return next();
}

// Sliding-window rate limiter
const rateBuckets = new Map();

export function isRateLimited(bucketKey, limit, windowSeconds) {
  const now = Date.now();
  const cutoff = now - windowSeconds * 1000;
  let list = rateBuckets.get(bucketKey);
  if (!list) {
    list = [];
    rateBuckets.set(bucketKey, list);
  }
  while (list.length && list[0] < cutoff) list.shift();
  if (list.length >= limit) return true;
  list.push(now);
  return false;
}
