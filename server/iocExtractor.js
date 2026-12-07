import { createRequire } from 'node:module';
import AdmZip from 'adm-zip';
import * as XLSX from 'xlsx';

const require = createRequire(import.meta.url);
// Import internal file directly to bypass pdf-parse's debug entry-point check
const pdfParse = require('pdf-parse/lib/pdf-parse.js');

export const MAX_ITEMS = 300;
export const ALLOWED_EXTENSIONS = new Set(['txt', 'csv', 'tsv', 'log', 'json', 'xlsx', 'xls', 'docx', 'pdf']);

const EXCLUDED_SUFFIXES = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'csv', 'tsv', 'log', 'json',
  'xml', 'yaml', 'yml', 'md', 'rtf', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'bmp', 'webp',
  'ico', 'exe', 'dll', 'bat', 'cmd', 'sh', 'ps1', 'py', 'js', 'ts', 'jsx', 'tsx', 'css',
  'html', 'htm', 'php', 'asp', 'aspx', 'jsp', 'java', 'class', 'jar', 'rar', 'gz', 'tar',
  'tgz', '7z', 'iso', 'img', 'bin', 'dat', 'tmp', 'bak', 'cfg', 'conf', 'ini', 'sys',
  'lnk', 'msi', 'apk', 'dmg', 'pem', 'crt', 'cer', 'pfx', 'sql', 'db',
]);

const OCT = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IP_RE = new RegExp(`(?<![\\d.])${OCT}(?:\\.${OCT}){3}(?!\\d|\\.\\d)`, 'g');
const HASH_RE = /(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Fa-f0-9])/g;
const URL_RE = /https?:\/\/[^\s<>"'`{}|\\^]+/gi;
const DOMAIN_RE =
  /(?<![A-Za-z0-9_-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9_-])/g;

export function refang(text) {
  return String(text || '')
    .replace(/hxxp/gi, 'http')
    .replace(/\[\s*:\/\/\s*\]/g, '://')
    .replace(/\[\s*:\s*\]/g, ':')
    .replace(/\[\s*@\s*\]/g, '@')
    .replace(/\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[\s*dot\s*\]|\(\s*dot\s*\)/gi, '.');
}

export function isPublicIPv4(ip) {
  const parts = String(ip).split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
  if (a === 169 && b === 254) return false; // link-local
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return false;
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && parts[2] === 100))) return false;
  if (a === 203 && b === 0 && parts[2] === 113) return false;
  if (a >= 224) return false; // multicast / reserved
  return true;
}

export function extractIocs(rawText) {
  const text = refang(rawText);
  const urls = [];
  const ips = [];
  const domains = [];
  const hashes = [];
  const seen = new Set();
  let skippedPrivate = 0;

  const add = (bucket, value) => {
    if (!seen.has(value)) {
      seen.add(value);
      bucket.push(value);
    }
  };

  for (const m of text.matchAll(URL_RE)) {
    const u = m[0].replace(/[.,;:!?)\]}'"]+$/, '');
    if (u.length > 8) add(urls, u);
  }
  const rest = text.replace(URL_RE, ' ');

  for (const m of rest.matchAll(IP_RE)) {
    const ip = m[0];
    if (!isPublicIPv4(ip)) {
      skippedPrivate++;
      continue;
    }
    add(ips, ip);
  }

  for (const m of rest.matchAll(HASH_RE)) {
    add(hashes, m[0].toLowerCase());
  }

  for (const m of rest.matchAll(DOMAIN_RE)) {
    const d = m[0].toLowerCase();
    const tld = d.split('.').pop();
    if (EXCLUDED_SUFFIXES.has(tld)) continue;
    add(domains, d);
  }

  const allItems = [...ips, ...domains, ...urls, ...hashes];
  const items = allItems.slice(0, MAX_ITEMS);
  const kept = new Set(items);
  return {
    items,
    counts: {
      ip: ips.filter((x) => kept.has(x)).length,
      domain: domains.filter((x) => kept.has(x)).length,
      url: urls.filter((x) => kept.has(x)).length,
      hash: hashes.filter((x) => kept.has(x)).length,
    },
    total_found: allItems.length,
    truncated: allItems.length > MAX_ITEMS,
    skipped_private: skippedPrivate,
  };
}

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

  for (const m of text.matchAll(URL_RE)) {
    const u = m[0].replace(/[.,;:!?)\]}'"]+$/, '');
    if (u.length > 8) push(u, 'url');
  }
  const rest = text.replace(URL_RE, ' ');

  for (const m of rest.matchAll(IP_RE)) {
    push(m[0], 'ip');
  }
  for (const m of rest.matchAll(HASH_RE)) {
    push(m[0].toLowerCase(), 'hash');
  }
  for (const m of rest.matchAll(DOMAIN_RE)) {
    const d = m[0].toLowerCase();
    const tld = d.split('.').pop();
    if (EXCLUDED_SUFFIXES.has(tld)) continue;
    push(d, 'domain');
  }
  return out.slice(0, MAX_ITEMS);
}

function decodeBuffer(buf) {
  if (buf.length >= 2) {
    if (buf[0] === 0xff && buf[1] === 0xfe) return buf.slice(2).toString('utf16le');
    if (buf[0] === 0xfe && buf[1] === 0xff) {
      const swapped = Buffer.allocUnsafe(buf.length - 2);
      for (let i = 2; i + 1 < buf.length; i += 2) {
        swapped[i - 2] = buf[i + 1];
        swapped[i - 1] = buf[i];
      }
      return swapped.toString('utf16le');
    }
  }
  return buf.toString('utf8').replace(/^\uFEFF/, '');
}

function readExcel(buf) {
  const wb = XLSX.read(buf, { type: 'buffer' });
  const parts = [];
  for (const sheetName of wb.SheetNames) {
    const sheet = wb.Sheets[sheetName];
    const rows = XLSX.utils.sheet_to_json(sheet, { header: 1, raw: false, defval: '' });
    for (const row of rows) {
      for (const cell of row) {
        if (cell !== '' && cell !== null && cell !== undefined) parts.push(String(cell));
      }
    }
  }
  return parts.join('\n');
}

function unescapeXml(str) {
  return str
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'");
}

function readDocx(buf) {
  let zip;
  try {
    zip = new AdmZip(buf);
  } catch {
    throw new Error('This is not a valid .docx file (old .doc files: open in Word and Save as .docx).');
  }
  const parts = [];
  for (const entry of zip.getEntries()) {
    const name = entry.entryName;
    if (
      name.startsWith('word/') &&
      name.endsWith('.xml') &&
      /(document|header|footer|footnotes|endnotes|comments)/.test(name)
    ) {
      let xml = entry.getData().toString('utf8');
      xml = xml.replace(/<\/w:p>|<\/w:tc>|<w:br\s*\/?>|<w:tab\s*\/?>/g, '\n');
      parts.push(unescapeXml(xml.replace(/<[^>]+>/g, '')));
    } else if (name.startsWith('word/_rels/') && name.endsWith('.rels')) {
      const rels = entry.getData().toString('utf8');
      for (const m of rels.matchAll(/Target="(https?:\/\/[^"]+)"/g)) {
        parts.push(unescapeXml(m[1]));
      }
    }
  }
  return parts.join('\n');
}

async function readPdf(buf) {
  let data;
  try {
    data = await pdfParse(buf, { max: 300 });
  } catch (err) {
    if (/password|encrypted/i.test(err?.message || '')) {
      throw new Error('This PDF is password-protected.');
    }
    throw new Error('Could not open this PDF (damaged or unsupported file).');
  }
  const text = (data?.text || '').trim();
  if (!text) {
    throw new Error('No readable text in this PDF (it looks like a scanned image; OCR is not supported).');
  }
  return text;
}

export async function extractFromUpload(filename, buf) {
  const ext = filename.includes('.') ? filename.split('.').pop().toLowerCase() : '';
  if (!ALLOWED_EXTENSIONS.has(ext)) {
    throw new Error('Unsupported file type. Use CSV, Excel, Word (.docx), PDF or TXT.');
  }
  let text = '';
  if (ext === 'xlsx' || ext === 'xls') text = readExcel(buf);
  else if (ext === 'docx') text = readDocx(buf);
  else if (ext === 'pdf') text = await readPdf(buf);
  else text = decodeBuffer(buf);

  return extractIocs(text);
}
