import dns from 'node:dns/promises';
import { isPublicIPv4 } from './iocExtractor.js';

export const COUNTRIES = {
  AF: 'Afghanistan', AL: 'Albania', DZ: 'Algeria', AD: 'Andorra', AO: 'Angola',
  AR: 'Argentina', AM: 'Armenia', AU: 'Australia', AT: 'Austria', AZ: 'Azerbaijan',
  BS: 'Bahamas', BH: 'Bahrain', BD: 'Bangladesh', BB: 'Barbados', BY: 'Belarus',
  BE: 'Belgium', BZ: 'Belize', BJ: 'Benin', BT: 'Bhutan', BO: 'Bolivia',
  BA: 'Bosnia', BW: 'Botswana', BR: 'Brazil', BN: 'Brunei', BG: 'Bulgaria',
  BF: 'Burkina Faso', BI: 'Burundi', KH: 'Cambodia', CM: 'Cameroon', CA: 'Canada',
  CV: 'Cape Verde', CF: 'Central African Republic', TD: 'Chad', CL: 'Chile', CN: 'China',
  CO: 'Colombia', KM: 'Comoros', CG: 'Congo', CR: 'Costa Rica', HR: 'Croatia',
  CU: 'Cuba', CY: 'Cyprus', CZ: 'Czech Republic', DK: 'Denmark', DJ: 'Djibouti',
  DM: 'Dominica', DO: 'Dominican Republic', EC: 'Ecuador', EG: 'Egypt', SV: 'El Salvador',
  GQ: 'Equatorial Guinea', ER: 'Eritrea', EE: 'Estonia', SZ: 'Eswatini', ET: 'Ethiopia',
  FJ: 'Fiji', FI: 'Finland', FR: 'France', GA: 'Gabon', GM: 'Gambia',
  GE: 'Georgia', DE: 'Germany', GH: 'Ghana', GR: 'Greece', GD: 'Grenada',
  GT: 'Guatemala', GN: 'Guinea', GW: 'Guinea-Bissau', GY: 'Guyana', HT: 'Haiti',
  HN: 'Honduras', HU: 'Hungary', IS: 'Iceland', IN: 'India', ID: 'Indonesia',
  IR: 'Iran', IQ: 'Iraq', IE: 'Ireland', IL: 'Israel', IT: 'Italy',
  JM: 'Jamaica', JP: 'Japan', JO: 'Jordan', KZ: 'Kazakhstan', KE: 'Kenya',
  KI: 'Kiribati', KP: 'North Korea', KR: 'South Korea', KW: 'Kuwait', KG: 'Kyrgyzstan',
  LA: 'Laos', LV: 'Latvia', LB: 'Lebanon', LS: 'Lesotho', LR: 'Liberia',
  LY: 'Libya', LI: 'Liechtenstein', LT: 'Lithuania', LU: 'Luxembourg', MG: 'Madagascar',
  MW: 'Malawi', MY: 'Malaysia', MV: 'Maldives', ML: 'Mali', MT: 'Malta',
  MH: 'Marshall Islands', MR: 'Mauritania', MU: 'Mauritius', MX: 'Mexico', FM: 'Micronesia',
  MD: 'Moldova', MC: 'Monaco', MN: 'Mongolia', ME: 'Montenegro', MA: 'Morocco',
  MZ: 'Mozambique', MM: 'Myanmar', NA: 'Namibia', NR: 'Nauru', NP: 'Nepal',
  NL: 'Netherlands', NZ: 'New Zealand', NI: 'Nicaragua', NE: 'Niger', NG: 'Nigeria',
  MK: 'North Macedonia', NO: 'Norway', OM: 'Oman', PK: 'Pakistan', PW: 'Palau',
  PS: 'Palestine', PA: 'Panama', PG: 'Papua New Guinea', PY: 'Paraguay', PE: 'Peru',
  PH: 'Philippines', PL: 'Poland', PT: 'Portugal', QA: 'Qatar', RO: 'Romania',
  RU: 'Russia', RW: 'Rwanda', KN: 'Saint Kitts', LC: 'Saint Lucia',
  VC: 'Saint Vincent', WS: 'Samoa', SM: 'San Marino', ST: 'Sao Tome', SA: 'Saudi Arabia',
  SN: 'Senegal', RS: 'Serbia', SC: 'Seychelles', SL: 'Sierra Leone', SG: 'Singapore',
  SK: 'Slovakia', SI: 'Slovenia', SB: 'Solomon Islands', SO: 'Somalia', ZA: 'South Africa',
  SS: 'South Sudan', ES: 'Spain', LK: 'Sri Lanka', SD: 'Sudan', SR: 'Suriname',
  SE: 'Sweden', CH: 'Switzerland', SY: 'Syria', TW: 'Taiwan', TJ: 'Tajikistan',
  TZ: 'Tanzania', TH: 'Thailand', TL: 'Timor-Leste', TG: 'Togo', TO: 'Tonga',
  TT: 'Trinidad', TN: 'Tunisia', TR: 'Turkey', TM: 'Turkmenistan', TV: 'Tuvalu',
  UG: 'Uganda', UA: 'Ukraine', AE: 'United Arab Emirates', GB: 'United Kingdom',
  US: 'United States', UY: 'Uruguay', UZ: 'Uzbekistan', VU: 'Vanuatu', VA: 'Vatican City',
  VE: 'Venezuela', VN: 'Vietnam', YE: 'Yemen', ZM: 'Zambia', ZW: 'Zimbabwe',
};

export function getFullCountryName(code) {
  if (!code) return 'Unknown';
  return COUNTRIES[String(code).toUpperCase()] || code;
}

export function maskKey(key) {
  if (!key) return '';
  if (key.length <= 6) return '•'.repeat(key.length);
  return `${key.slice(0, 3)}${'•'.repeat(6)}${key.slice(-3)}`;
}

// ============ AUTOMATIC OPEN API KEY DETECTION ============
const VT_KEY_RE = /^[a-fA-F0-9]{64}$/;
const ABUSE_KEY_RE = /^[a-fA-F0-9]{80}$/;

export function detectKeyProvider(key) {
  const k = (key || '').trim();
  if (!k) return null;
  if (VT_KEY_RE.test(k)) return 'virustotal';
  if (ABUSE_KEY_RE.test(k)) return 'abuseipdb';
  return 'unknown';
}

export function keyRoleLabel(key) {
  const p = detectKeyProvider(key);
  if (p === 'virustotal') return 'Multi-Engine';
  if (p === 'abuseipdb') return 'IP Reputation';
  if (p === 'unknown') return 'Open Key';
  return '';
}

export function classifyApiKeys(apiKeys) {
  const abuseKeys = [];
  const vtKeys = [];
  const unknownKeys = [];
  const seen = new Set();
  for (const raw of apiKeys || []) {
    const k = (raw || '').trim();
    if (!k || seen.has(k)) continue;
    seen.add(k);
    const p = detectKeyProvider(k);
    if (p === 'abuseipdb') abuseKeys.push(k);
    else if (p === 'virustotal') vtKeys.push(k);
    else unknownKeys.push(k);
  }
  return {
    abuseKeys: [...abuseKeys, ...unknownKeys],
    vtKeys: [...vtKeys, ...unknownKeys],
  };
}

// ============ TARGET AUTO-DETECTION ============
const HASH_RE = /^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const DOMAIN_RE = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;

export function detectTargetType(raw) {
  const item = (raw || '').trim();
  if (!item) return null;
  if (IPV4_RE.test(item)) return 'ip';
  if (HASH_RE.test(item)) return 'hash';
  if (/^https?:\/\//i.test(item)) return 'url';
  const bare = item.split('/', 1)[0].split('?', 1)[0];
  if ((item.includes('/') || item.includes('?')) && DOMAIN_RE.test(bare)) return 'url';
  if (DOMAIN_RE.test(item)) return 'domain';
  return null;
}

// ============ PER-USER CACHE ============
const CHECK_CACHE = new Map();
const CACHE_TTL_MS = 3600 * 1000;

export function cacheKey(userId, target, targetType) {
  return `${userId || 'anon'}:${targetType}:${String(target).toLowerCase()}`;
}

export function getCached(userId, target, targetType) {
  const entry = CHECK_CACHE.get(cacheKey(userId, target, targetType));
  if (entry && Date.now() - entry.ts < CACHE_TTL_MS) return entry.data;
  return null;
}

export function setCached(userId, target, targetType, data) {
  CHECK_CACHE.set(cacheKey(userId, target, targetType), { data, ts: Date.now() });
}

export function clearUserCache(userId) {
  const prefix = `${userId}:`;
  for (const k of CHECK_CACHE.keys()) {
    if (k.startsWith(prefix)) CHECK_CACHE.delete(k);
  }
}

export function countUserCache(userId) {
  const prefix = `${userId}:`;
  const now = Date.now();
  let count = 0;
  for (const [k, v] of CHECK_CACHE.entries()) {
    if (k.startsWith(prefix) && now - v.ts < CACHE_TTL_MS) count++;
  }
  return count;
}

// ============ PROVIDER CALLS ============
const REQUEST_TIMEOUT_MS = 8000;

async function fetchJson(url, options = {}) {
  const res = await fetch(url, { ...options, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
  let body = null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }
  const retryAfterRaw = res.headers?.get?.('retry-after');
  const retryAfterSec = retryAfterRaw ? Number(retryAfterRaw) : 0;
  return {
    status: res.status,
    rateLimited: res.status === 429,
    notFound: res.status === 404,
    retryAfterMs: Number.isFinite(retryAfterSec) && retryAfterSec > 0 ? Math.min(retryAfterSec * 1000, 15000) : 0,
    body,
  };
}

export async function checkIpAbuseipdb(ip, apiKey) {
  if (!apiKey) return { success: false, error: 'No API key' };
  try {
    const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`;
    const { status, body, rateLimited, retryAfterMs } = await fetchJson(url, {
      headers: { Accept: 'application/json', Key: apiKey },
    });
    if (status === 200 && body?.data) {
      const d = body.data;
      const dom = d.domain || d.hostname || '';
      return {
        success: true,
        source: 'AbuseIPDB',
        ip,
        domain: dom && dom !== 'No domain' ? dom : 'Unknown',
        country_code: d.countryCode || '',
        country_name: getFullCountryName(d.countryCode || ''),
        isp: d.isp || 'Unknown',
        abuse_score: d.abuseConfidenceScore ?? 0,
        total_reports: d.totalReports ?? 0,
      };
    }
    return { success: false, rateLimited, retryAfterMs, error: `HTTP ${status}` };
  } catch (e) {
    return { success: false, error: e.message };
  }
}

export async function checkIpVirustotal(ip, apiKey) {
  if (!apiKey) return { success: false, error: 'No API key' };
  try {
    const url = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`;
    const { status, body, rateLimited, notFound, retryAfterMs } = await fetchJson(url, {
      headers: { 'x-apikey': apiKey },
    });
    if (status === 200 && body?.data) {
      const attrs = body.data.attributes || {};
      const stats = attrs.last_analysis_stats || {};
      const mal = stats.malicious || 0;
      const susp = stats.suspicious || 0;
      const total = Object.values(stats).reduce((a, b) => a + b, 0) || 1;
      const score = Math.floor(((mal + susp) / total) * 100);
      return {
        success: true,
        source: 'VirusTotal',
        ip,
        domain: attrs.as_owner || 'Unknown',
        country_code: attrs.country || '',
        country_name: getFullCountryName(attrs.country || ''),
        isp: attrs.as_owner || 'Unknown',
        abuse_score: score,
        total_reports: mal + susp,
        malicious_count: mal,
        suspicious_count: susp,
      };
    }
    return { success: false, rateLimited, notFound, retryAfterMs, error: `HTTP ${status}` };
  } catch (e) {
    return { success: false, error: e.message };
  }
}

export async function checkDomainVirustotal(domain, apiKey) {
  if (!apiKey) return { success: false, error: 'No API key' };
  try {
    const url = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`;
    const { status, body, rateLimited, notFound, retryAfterMs } = await fetchJson(url, {
      headers: { 'x-apikey': apiKey },
    });
    if (status === 200 && body?.data) {
      const attrs = body.data.attributes || {};
      const stats = attrs.last_analysis_stats || {};
      const mal = stats.malicious || 0;
      const susp = stats.suspicious || 0;
      const total = Object.values(stats).reduce((a, b) => a + b, 0) || 1;
      const score = Math.floor(((mal + susp) / total) * 100);
      const whois = attrs.whois || '';
      const registrar = attrs.registrar || '';
      return {
        success: true,
        source: 'VirusTotal',
        ip: domain,
        domain,
        country_code: '',
        country_name: 'Unknown',
        isp: registrar || (whois ? whois.split(' ')[0] : 'Unknown'),
        abuse_score: score,
        total_reports: mal + susp,
        malicious_count: mal,
        suspicious_count: susp,
      };
    }
    return { success: false, rateLimited, notFound, retryAfterMs, error: `HTTP ${status}` };
  } catch (e) {
    return { success: false, error: e.message };
  }
}

export async function checkUrlVirustotal(targetUrl, apiKey) {
  if (!apiKey) return { success: false, error: 'No API key' };
  const urlId = Buffer.from(targetUrl, 'utf8').toString('base64url').replace(/=+$/, '');
  try {
    const { status, body, rateLimited, notFound, retryAfterMs } = await fetchJson(
      `https://www.virustotal.com/api/v3/urls/${urlId}`,
      { headers: { 'x-apikey': apiKey } }
    );
    if (status === 200 && body?.data) {
      const attrs = body.data.attributes || {};
      const stats = attrs.last_analysis_stats || {};
      const mal = stats.malicious || 0;
      const susp = stats.suspicious || 0;
      const total = Object.values(stats).reduce((a, b) => a + b, 0) || 1;
      const score = Math.floor(((mal + susp) / total) * 100);
      return {
        success: true,
        source: 'VirusTotal',
        ip: targetUrl,
        domain: attrs.title || attrs.last_final_url || 'Unknown',
        country_code: '',
        country_name: 'Unknown',
        isp: attrs.categories?.Webroot || 'N/A',
        abuse_score: score,
        total_reports: mal + susp,
        malicious_count: mal,
        suspicious_count: susp,
      };
    }
    if (status === 404) {
      const submit = await fetch('https://www.virustotal.com/api/v3/urls', {
        method: 'POST',
        headers: { 'x-apikey': apiKey, 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ url: targetUrl }),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (submit.status === 200 || submit.status === 201) {
        return {
          success: true,
          source: 'VirusTotal',
          ip: targetUrl,
          domain: 'Queued for analysis',
          country_code: '',
          country_name: 'Unknown',
          isp: 'N/A',
          abuse_score: -1,
          total_reports: 0,
          queued: true,
        };
      }
      if (submit.status === 429) {
        return { success: false, rateLimited: true, error: 'HTTP 429' };
      }
    }
    return { success: false, rateLimited, notFound, retryAfterMs, error: `HTTP ${status}` };
  } catch (e) {
    return { success: false, error: e.message };
  }
}

export async function checkFileVirustotal(fileHash, apiKey) {
  if (!apiKey) return { success: false, error: 'No API key' };
  try {
    const { status, body, rateLimited, notFound, retryAfterMs } = await fetchJson(
      `https://www.virustotal.com/api/v3/files/${encodeURIComponent(fileHash)}`,
      { headers: { 'x-apikey': apiKey } }
    );
    if (status === 200 && body?.data) {
      const attrs = body.data.attributes || {};
      const stats = attrs.last_analysis_stats || {};
      const mal = stats.malicious || 0;
      const susp = stats.suspicious || 0;
      const total = Object.values(stats).reduce((a, b) => a + b, 0) || 1;
      const score = Math.floor(((mal + susp) / total) * 100);
      const name = attrs.meaningful_name || (attrs.names && attrs.names[0]) || 'Unknown';
      return {
        success: true,
        source: 'VirusTotal',
        ip: fileHash,
        domain: name,
        country_code: '',
        country_name: 'Unknown',
        isp: attrs.type_description || 'Unknown',
        abuse_score: score,
        total_reports: mal + susp,
        malicious_count: mal,
        suspicious_count: susp,
      };
    }
    return { success: false, rateLimited, notFound, retryAfterMs, error: `HTTP ${status}` };
  } catch (e) {
    return { success: false, error: e.message };
  }
}

export async function checkIpIpinfo(ip) {
  if (!isPublicIPv4(ip)) return { success: false, error: 'Private IP' };
  try {
    const { status, body } = await fetchJson(`https://ipinfo.io/${encodeURIComponent(ip)}/json`);
    if (status === 200 && body) {
      if (body.bogon) return { success: false, error: 'Private IP' };
      const org = body.org || '';
      const isp = org.includes(' ') ? org.slice(org.indexOf(' ') + 1) : org;
      return {
        success: true,
        source: 'IPInfo',
        ip,
        domain: body.hostname || 'Unknown',
        country_code: body.country || '',
        country_name: getFullCountryName(body.country || ''),
        isp: isp || 'Unknown',
        // Geolocation/ISP metadata only — never produce a false Clean reputation verdict.
        abuse_score: -1,
        total_reports: 0,
      };
    }
    return { success: false, error: 'IPInfo failed' };
  } catch (e) {
    return { success: false, error: e.message };
  }
}

async function resolveHostGeo(target) {
  try {
    const parsed = new URL(target.includes('://') ? target : `https://${target}`);
    if (!parsed.hostname) return null;
    const { address } = await dns.lookup(parsed.hostname, { family: 4 });
    if (!isPublicIPv4(address)) return null;
    return await checkIpIpinfo(address);
  } catch {
    return null;
  }
}

export function getReputationLevel(score) {
  if (score === 0) return ['Clean', '✅', '#10b981'];
  if (score <= 25) return ['Low Risk', '⚠️', '#f59e0b'];
  if (score <= 50) return ['Medium Risk', '⚠️⚠️', '#f97316'];
  if (score <= 75) return ['High Risk', '🔥', '#ef4444'];
  return ['Malicious', '💀', '#dc2626'];
}

export function computeVerdict(r) {
  if (!r || r.queued || (r.abuse_score ?? -1) < 0) return 'unknown';
  if ((r.malicious_count || 0) > 0 || r.abuse_score >= 50) return 'malicious';
  if ((r.suspicious_count || 0) > 0 || r.abuse_score >= 1) return 'suspicious';
  return 'clean';
}

export async function runCheck(rawTarget, apiKeys, forcedType = null, userId = 'anon') {
  const target = String(rawTarget || '').trim();
  if (!target || target.length > 2048 || /\s/.test(target)) {
    return {
      ip: target.slice(0, 100),
      domain: 'Unknown',
      country_code: '',
      country_name: 'Unknown',
      isp: 'N/A',
      abuse_score: -1,
      total_reports: 0,
      reputation: 'Error',
      verdict: 'unknown',
      source: 'None',
      icon: '❌',
      type: forcedType || 'domain',
    };
  }
  const detected = detectTargetType(target);
  const targetType = forcedType || detected;
  if (!targetType || (targetType !== detected && detected === null && targetType !== 'url')) {
    return {
      ip: target.slice(0, 100),
      domain: 'Unknown',
      country_code: '',
      country_name: 'Unknown',
      isp: 'N/A',
      abuse_score: -1,
      total_reports: 0,
      reputation: 'Error',
      verdict: 'unknown',
      source: 'None',
      icon: '❌',
      type: targetType || 'domain',
    };
  }

  const cached = getCached(userId, target, targetType);
  if (cached) return cached;

  const result = {
    ip: target,
    domain: 'Unknown',
    country_code: '',
    country_name: 'Unknown',
    isp: 'N/A',
    abuse_score: -1,
    total_reports: 0,
    reputation: 'Failed',
    verdict: 'unknown',
    source: 'None',
    icon: '❌',
    type: targetType,
  };

  const { abuseKeys, vtKeys } = classifyApiKeys(apiKeys);
  const hasAnyKey = abuseKeys.length > 0 || vtKeys.length > 0;
  const apiResults = [];
  let sawRateLimit = false;
  let sawNotFound = false;
  let retryAfterMs = 0;

  const trackFailure = (r) => {
    if (!r) return;
    if (r.rateLimited) {
      sawRateLimit = true;
      retryAfterMs = Math.max(retryAfterMs, r.retryAfterMs || 2500);
    }
    if (r.notFound) sawNotFound = true;
  };

  if (targetType === 'domain') {
    const geoPromise = resolveHostGeo(target);
    for (const key of vtKeys) {
      const r = await checkDomainVirustotal(target, key);
      if (r.success) {
        apiResults.push(r);
        break;
      }
      trackFailure(r);
    }
    const geo = await geoPromise;
    if (geo?.success) apiResults.push(geo);
  } else if (targetType === 'url') {
    const geoPromise = resolveHostGeo(target);
    for (const key of vtKeys) {
      const r = await checkUrlVirustotal(target, key);
      if (r.success) {
        apiResults.push(r);
        break;
      }
      trackFailure(r);
    }
    const geo = await geoPromise;
    if (geo?.success) apiResults.push(geo);
  } else if (targetType === 'hash') {
    for (const key of vtKeys) {
      const r = await checkFileVirustotal(target, key);
      if (r.success) {
        apiResults.push(r);
        break;
      }
      trackFailure(r);
    }
  } else {
    const jobs = [
      ...abuseKeys.map((k) => checkIpAbuseipdb(target, k)),
      ...vtKeys.map((k) => checkIpVirustotal(target, k)),
      checkIpIpinfo(target),
    ];
    const settled = await Promise.allSettled(jobs);
    for (const s of settled) {
      if (s.status === 'fulfilled') {
        if (s.value?.success) apiResults.push(s.value);
        else trackFailure(s.value);
      }
    }
  }

  let queued = false;
  if (apiResults.length) {
    const merged = { ...apiResults[0] };
    queued = Boolean(merged.queued);
    const repSources = [];
    const allSources = [];
    for (const item of apiResults) {
      if (item.source && !allSources.includes(item.source)) allSources.push(item.source);
      if (item.source && ((item.abuse_score ?? -1) >= 0 || item.queued) && !repSources.includes(item.source)) {
        repSources.push(item.source);
      }
    }
    for (const item of apiResults.slice(1)) {
      if ((merged.domain === 'Unknown' || merged.domain === 'N/A') && item.domain && item.domain !== 'Unknown' && item.domain !== 'N/A') {
        merged.domain = item.domain;
      }
      if (!merged.country_code && item.country_code) {
        merged.country_code = item.country_code;
        merged.country_name = item.country_name || 'Unknown';
      }
      if ((merged.isp === 'N/A' || merged.isp === 'Unknown') && item.isp && item.isp !== 'N/A' && item.isp !== 'Unknown') {
        merged.isp = item.isp;
      }
      if ((item.abuse_score ?? -1) > (merged.abuse_score ?? -1)) {
        merged.abuse_score = item.abuse_score;
        merged.total_reports = item.total_reports ?? 0;
      }
      merged.malicious_count = Math.max(merged.malicious_count || 0, item.malicious_count || 0);
      merged.suspicious_count = Math.max(merged.suspicious_count || 0, item.suspicious_count || 0);
    }
    delete merged.queued;
    merged.type = targetType;
    merged.source = repSources.length ? repSources.join(', ') : allSources.join(', ') || 'None';
    Object.assign(result, merged);
  }

  if ((targetType === 'domain' || targetType === 'url') && (!result.domain || result.domain === 'Unknown' || result.domain === 'N/A')) {
    try {
      const parsedHost = new URL(target.includes('://') ? target : `https://${target}`).hostname;
      if (parsedHost) result.domain = parsedHost;
    } catch {
      if (targetType === 'domain') result.domain = target;
    }
  }

  if (queued) {
    result.reputation = 'Queued';
    result.icon = '⏳';
  } else if ((result.abuse_score ?? -1) >= 0) {
    const [repText, icon, color] = getReputationLevel(result.abuse_score);
    result.reputation = repText;
    result.icon = icon;
    result.color = color;
  } else if (!hasAnyKey && !apiResults.length) {
    result.reputation = 'No API Keys';
    result.icon = '🔑';
  } else if (sawRateLimit) {
    result.reputation = 'Rate Limited';
    result.rate_limited = true;
    result.retry_after_ms = retryAfterMs;
    result.icon = '⏱️';
  } else if (sawNotFound) {
    result.reputation = 'Not Found';
    result.icon = '❓';
  } else if (!apiResults.length) {
    result.reputation = 'Unknown';
    result.icon = '❓';
  } else {
    // e.g. IPInfo geolocation metadata only (no reputation score)
    result.reputation = hasAnyKey ? 'Unknown' : 'No API Keys';
    result.icon = hasAnyKey ? '❓' : '🔑';
  }

  result.verdict = computeVerdict(result);

  if (!queued && !sawRateLimit) setCached(userId, target, targetType, result);
  return result;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export async function pacedBulkCheck(rawItems, apiKeys, userId = 'anon', onProgress = null) {
  const deduped = [];
  const seen = new Set();
  for (const raw of rawItems || []) {
    const item = String(raw || '').trim();
    if (!item) continue;
    const t = detectTargetType(item);
    const key = `${t || 'unknown'}:${t === 'url' ? item : item.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(item);
    if (deduped.length >= 300) break;
  }

  const total = deduped.length;
  const results = new Array(total);
  if (!total) return results;

  const { vtKeys } = classifyApiKeys(apiKeys);
  const uncachedIndices = [];
  let completed = 0;

  for (let i = 0; i < total; i++) {
    const item = deduped[i];
    const ttype = detectTargetType(item);
    const cached = ttype ? getCached(userId, item, ttype) : null;
    if (cached) {
      results[i] = cached;
      completed++;
      onProgress?.({ completed, total, item, result: cached, index: i });
    } else {
      uncachedIndices.push(i);
    }
  }

  if (!uncachedIndices.length) return results;

  // Pace uncached external requests to respect API rate limits (VirusTotal free tier = 4 req/min)
  const concurrency = vtKeys.length > 0 ? 2 : 4;
  let spacingMs = vtKeys.length > 0 ? 450 : 120;
  let cursor = 0;
  let paceChain = Promise.resolve();

  const waitTurn = () => {
    paceChain = paceChain.then(() => sleep(spacingMs));
    return paceChain;
  };

  async function worker() {
    while (true) {
      const pos = cursor++;
      if (pos >= uncachedIndices.length) break;
      const idx = uncachedIndices[pos];
      const item = deduped[idx];

      if (pos > 0) await waitTurn();

      let res;
      try {
        res = await runCheck(item, apiKeys, null, userId);
        if (res?.rate_limited) {
          // Adaptive backoff on HTTP 429 and retry once
          spacingMs = Math.min(4000, Math.max(spacingMs * 2, 1500));
          await sleep(Math.min(res.retry_after_ms || 2500, 6000));
          res = await runCheck(item, apiKeys, null, userId);
        }
      } catch {
        res = {
          ip: item,
          domain: 'Unknown',
          country_code: '',
          country_name: 'Unknown',
          isp: 'N/A',
          abuse_score: -1,
          total_reports: 0,
          reputation: 'Error',
          verdict: 'unknown',
          source: 'None',
          icon: '❌',
          type: detectTargetType(item) || 'domain',
        };
      }
      results[idx] = res;
      completed++;
      onProgress?.({ completed, total, item, result: res, index: idx });
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, uncachedIndices.length) }, () => worker()));
  return results;
}

export async function batchCheck(items, apiKeys, isDomain = false, userId = 'anon') {
  const results = new Array(items.length);
  let cursor = 0;
  const concurrency = Math.min(30, Math.max(1, items.length));

  async function worker() {
    while (true) {
      const idx = cursor++;
      if (idx >= items.length) break;
      const item = items[idx];
      const forcedType = isDomain && !detectTargetType(item) ? 'domain' : null;
      try {
        results[idx] = await runCheck(item, apiKeys, forcedType, userId);
      } catch {
        results[idx] = {
          ip: item,
          domain: 'Unknown',
          country_code: '',
          country_name: 'Unknown',
          isp: 'N/A',
          abuse_score: -1,
          total_reports: 0,
          reputation: 'Error',
          icon: '❌',
          type: detectTargetType(item) || 'domain',
        };
      }
    }
  }

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  return results;
}
