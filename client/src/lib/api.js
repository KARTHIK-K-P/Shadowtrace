export function getCookie(name) {
  const prefix = `${name}=`;
  for (const part of document.cookie.split(';')) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }
  return '';
}

export async function ensureCsrf() {
  const existing = getCookie('shadowtrace_csrf');
  if (existing) return existing;
  try {
    const res = await fetch('/api/auth/csrf', { credentials: 'include' });
    const data = await res.json();
    return data.csrf_token || getCookie('shadowtrace_csrf');
  } catch {
    return '';
  }
}

export async function apiFetch(url, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = new Headers(options.headers || {});
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    const csrf = getCookie('shadowtrace_csrf') || (await ensureCsrf());
    if (csrf && !headers.has('X-CSRF-Token')) {
      headers.set('X-CSRF-Token', csrf);
    }
  }
  return fetch(url, {
    credentials: 'include',
    ...options,
    headers,
  });
}

// ============ IOC PARSING & REFANGING ============
export function refang(s) {
  return String(s || '')
    .replace(/hxxp/gi, 'http')
    .replace(/\[\s*:\/\/\s*\]/g, '://')
    .replace(/\[\s*:\s*\]/g, ':')
    .replace(/\[\s*@\s*\]/g, '@')
    .replace(/\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[\s*dot\s*\]|\(\s*dot\s*\)/gi, '.');
}

const EXCLUDED_DOMAIN_SUFFIXES = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'csv', 'tsv', 'log', 'json',
  'xml', 'yaml', 'yml', 'md', 'rtf', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'bmp', 'webp',
  'ico', 'exe', 'dll', 'bat', 'cmd', 'sh', 'ps1', 'py', 'js', 'ts', 'jsx', 'tsx', 'css',
  'html', 'htm', 'php', 'asp', 'aspx', 'jsp', 'java', 'class', 'jar', 'rar', 'gz', 'tar',
  'tgz', '7z', 'iso', 'img', 'bin', 'dat', 'tmp', 'bak', 'cfg', 'conf', 'ini', 'sys',
  'lnk', 'msi', 'apk', 'dmg', 'pem', 'crt', 'cer', 'pfx', 'sql', 'db',
]);

const BOX_OCT = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const BOX_IP_RE = new RegExp(`(?<![\\d.])${BOX_OCT}(?:\\.${BOX_OCT}){3}(?!\\d|\\.\\d)`, 'g');
const BOX_HASH_RE = /(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Fa-f0-9])/g;
const BOX_URL_RE = /https?:\/\/[^\s<>"'`{}|\\^]+/gi;
const BOX_DOMAIN_RE =
  /(?<![A-Za-z0-9_-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9_-])/g;

export function extractBoxIndicators(rawText) {
  const text = refang(rawText);
  const out = [];
  const seen = new Set();

  const push = (indicator, type) => {
    const key = `${type}:${type === 'url' ? indicator : indicator.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ indicator, type });
  };

  for (const m of text.matchAll(BOX_URL_RE)) {
    const u = m[0].replace(/[.,;:!?)\]}'"]+$/, '');
    if (u.length > 8) push(u, 'url');
  }
  const rest = text.replace(BOX_URL_RE, ' ');

  for (const m of rest.matchAll(BOX_IP_RE)) {
    push(m[0], 'ip');
  }
  for (const m of rest.matchAll(BOX_HASH_RE)) {
    push(m[0].toLowerCase(), 'hash');
  }
  for (const m of rest.matchAll(BOX_DOMAIN_RE)) {
    const d = m[0].toLowerCase();
    const tld = d.split('.').pop();
    if (EXCLUDED_DOMAIN_SUFFIXES.has(tld)) continue;
    push(d, 'domain');
  }
  return out.slice(0, 300);
}

export function formatBoxVerdict(r) {
  if (r?.verdict && ['malicious', 'suspicious', 'clean', 'unknown'].includes(r.verdict)) {
    return r.verdict;
  }
  if (!r || r.reputation === 'Queued' || r.reputation === 'No API Keys' || r.reputation === 'Not Found') {
    return 'unknown';
  }
  const sc = r.abuse_score ?? -1;
  if (sc < 0) return 'unknown';
  if (sc >= 50) return 'malicious';
  if (sc >= 1) return 'suspicious';
  return 'clean';
}

const RE = {
  ip: /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/,
  hash: /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i,
  domain: /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i,
};

export function isValidIPv4(ip) {
  return RE.ip.test(String(ip || '').trim());
}

export function detectTarget(x) {
  let v = refang(String(x || '').trim()).replace(/^["'<(\[]+|["'>)\]]+$/g, '').trim();
  v = v.replace(/^(https?):\/+/i, (_, proto) => `${proto.toLowerCase()}://`);
  if (!v) return 'invalid';
  if (RE.ip.test(v)) return 'ip';
  if (RE.hash.test(v)) return 'hash';
  if (/^https?:\/\//i.test(v)) return 'url';
  const bare = v.split(/[/?]/)[0];
  const hostOnly = bare.split(':')[0];
  if ((/[/?]/.test(v) || bare.includes(':')) && RE.domain.test(hostOnly)) return 'url';
  return RE.domain.test(v) ? 'domain' : 'invalid';
}

export function expandRange(rangeStr) {
  const match = rangeStr.match(/^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (!match || !isValidIPv4(match[1]) || !isValidIPv4(match[2])) return [];
  const ipToInt = (ip) =>
    ip.split('.').reduce((acc, oct) => ((acc << 8) | Number(oct)) >>> 0, 0);
  const intToIp = (val) =>
    `${(val >>> 24) & 255}.${(val >>> 16) & 255}.${(val >>> 8) & 255}.${val & 255}`;
  let s = ipToInt(match[1]);
  let e = ipToInt(match[2]);
  if (s > e) [s, e] = [e, s];
  const out = [];
  for (let i = s; i <= e && out.length < 300; i++) out.push(intToIp(i));
  return out;
}

export function parseSearchInput(text) {
  const out = [];
  const seen = new Set();
  for (const raw of refang(text).split(/[\s,;]+/)) {
    let p = raw.replace(/^["'<(\[]+|["'>)\]]+$/g, '');
    if (!p) continue;
    if (!/^https?:\/\//i.test(p)) p = p.replace(/[.,:;!?]+$/, '');
    if (!p) continue;
    const list = /^\d{1,3}(?:\.\d{1,3}){3}-\d{1,3}(?:\.\d{1,3}){3}$/.test(p) ? expandRange(p) : [p];
    for (const x of list) {
      if (!seen.has(x)) {
        seen.add(x);
        out.push(x);
      }
    }
  }
  return out.slice(0, 300);
}

export function smartCleanPaste(raw) {
  const text = String(raw || '').replace(/\r\n?/g, '\n');
  if (!text.includes('\t')) return refang(text).trim();
  return text
    .split('\n')
    .map((line) => {
      for (const part of line.split('\t')) {
        const hits = parseSearchInput(part).filter((x) => detectTarget(x) !== 'invalid');
        if (hits.length) return hits.join('\n');
      }
      return '';
    })
    .filter(Boolean)
    .join('\n');
}

export function getFlagEmoji(code) {
  if (!code || code.length !== 2) return '🌐';
  const offset = 127397;
  return String.fromCodePoint(code.toUpperCase().charCodeAt(0) + offset, code.toUpperCase().charCodeAt(1) + offset);
}

export function getTypeIcon(type) {
  return { ip: '🌐', domain: '🔗', url: '🌍', hash: '🧬' }[type] || '🎯';
}

export const MALICIOUS_FROM = 1;

export function getVerdict(r) {
  if (r.reputation === 'Queued' || r.reputation === 'No API Keys' || r.reputation === 'Not Found') {
    return r.reputation;
  }
  if (!((r.abuse_score ?? -1) >= 0)) return 'Error';
  return r.abuse_score >= MALICIOUS_FROM ? 'Malicious' : 'Clean';
}

export const VERDICT_STYLE = {
  Clean: { bg: 'rgba(16, 185, 129, 0.14)', border: 'rgba(16, 185, 129, 0.35)', color: '#34d399' },
  Malicious: { bg: 'rgba(239, 68, 68, 0.14)', border: 'rgba(239, 68, 68, 0.38)', color: '#f87171' },
  Queued: { bg: 'rgba(96, 165, 250, 0.14)', border: 'rgba(96, 165, 250, 0.35)', color: '#60a5fa' },
  'No API Keys': { bg: 'rgba(245, 158, 11, 0.14)', border: 'rgba(245, 158, 11, 0.35)', color: '#fbbf24' },
  'Not Found': { bg: 'rgba(156, 163, 175, 0.14)', border: 'rgba(156, 163, 175, 0.35)', color: '#d1d5db' },
  Error: { bg: 'rgba(248, 113, 113, 0.12)', border: 'rgba(248, 113, 113, 0.3)', color: '#fca5a5' },
};
