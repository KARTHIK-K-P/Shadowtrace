import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';

process.env.SHADOWTRACE_NO_LISTEN = '1';
process.env.AUTO_START_HELPER = 'false';

const {
  createGuestSession,
  deleteGuestSession,
  getGuestSession,
  hotkeyToAgentFormat,
  normalizeHotkeyDisplay,
  normalizePreferences,
} = await import('../server/authSecurity.js');

const { extractBoxIndicators, refang } = await import('../server/iocExtractor.js');
const { computeVerdict, pacedBulkCheck, setCached, clearUserCache } = await import('../server/reputation.js');
const { decodeSession } = await import('../server/session.js');
const { SECRET_KEY } = await import('../server/config.js');
const { extractBoxIndicators: clientExtractBoxIndicators, formatBoxVerdict } = await import('../client/src/lib/api.js');
const { app } = await import('../server/index.js');

async function startTestServer() {
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

function parseCookies(setCookieHeaders) {
  const jar = {};
  for (const raw of setCookieHeaders || []) {
    const [pair] = raw.split(';');
    const eq = pair.indexOf('=');
    if (eq > 0) {
      const k = pair.slice(0, eq).trim();
      const v = pair.slice(eq + 1).trim();
      if (v) jar[k] = v;
      else delete jar[k];
    }
  }
  return jar;
}

test('1. Ephemeral guest session isolation and hotkey normalization', () => {
  const g = createGuestSession();
  assert.equal(g.is_guest, true);
  assert.equal(g.username, 'Guest');
  assert.ok(getGuestSession(g.id));
  assert.equal(deleteGuestSession(g.id), true);
  assert.equal(getGuestSession(g.id), null);

  const prefs = normalizePreferences({ check_mode: 'hotkey', hover_hotkey: 'ctrl+alt+k' });
  assert.equal(prefs.check_mode, 'hotkey');
  assert.equal(prefs.hover_hotkey, 'Ctrl+Alt+K');
});

test('2. Guest session & Hover Mode & Box Select API integration', async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    // Get CSRF token
    const csrfRes = await fetch(`${baseUrl}/api/auth/csrf`);
    assert.equal(csrfRes.status, 200);
    const csrfJson = await csrfRes.json();
    assert.equal(typeof csrfJson.google_enabled, 'boolean');
    let cookies = parseCookies(csrfRes.headers.getSetCookie());

    const post = (path, body) =>
      fetch(`${baseUrl}${path}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': cookies.shadowtrace_csrf,
          Cookie: Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join('; '),
        },
        body: JSON.stringify(body),
      });

    const get = (path) =>
      fetch(`${baseUrl}${path}`, {
        headers: {
          Cookie: Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join('; '),
        },
      });

    // Helper download endpoint delivers attachment for Desktop Download button
    const dlRes = await get('/api/download/helper');
    assert.equal(dlRes.status, 200);
    assert.match(dlRes.headers.get('content-disposition') || '', /attachment;\s*filename="shadowtrace_agent\.py"/i);
    const dlBody = await dlRes.text();
    assert.ok(dlBody.includes('ShadowTrace'));

    // Continue as Guest (session cookie must NOT have Max-Age)
    const guestRes = await post('/api/auth/guest', {});
    assert.equal(guestRes.status, 200);
    const setCookies = guestRes.headers.getSetCookie();
    for (const c of setCookies) {
      assert.equal(/max-age=/i.test(c), false, `Guest cookie should be session-only: ${c}`);
    }
    Object.assign(cookies, parseCookies(setCookies));

    // /api/auth/me reflects guest with default auto hover mode
    const meRes = await get('/api/auth/me');
    assert.equal(meRes.status, 200);
    const me = await meRes.json();
    assert.equal(me.is_guest, true);
    assert.equal(me.username, 'Guest');
    assert.equal(me.has_key_1, false);
    assert.equal(me.preferences.hover_mode, 'auto');

    // Guest cannot save a profile or avatar
    const profRes = await post('/api/user/profile', { username: 'TestName' });
    assert.equal(profRes.status, 403);

    // Guest API keys stay in memory only
    const keyRes = await post('/api/keys', { api_key_1: 'a'.repeat(64) });
    assert.equal(keyRes.status, 200);
    const meWithKey = await (await get('/api/auth/me')).json();
    assert.equal(meWithKey.has_key_1, true);
    assert.equal(meWithKey.key_1_type, 'Multi-Engine');

    // Clicking Start with empty body begins immediately in saved mode (default: auto)
    const defaultStart = await post('/api/agent/start', {});
    assert.equal(defaultStart.status, 200);
    const defaultStartJson = await defaultStart.json();
    assert.equal(defaultStartJson.active, true);
    assert.equal(defaultStartJson.preferences.check_mode, 'auto');
    assert.equal(defaultStartJson.preferences.hover_mode, 'auto');

    // Stop, update preference to hotkey, and Start with empty body uses saved mode
    assert.equal((await post('/api/agent/stop', {})).status, 200);
    const prefRes = await fetch(`${baseUrl}/api/preferences`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': cookies.shadowtrace_csrf,
        Cookie: Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join('; '),
      },
      body: JSON.stringify({ check_mode: 'hotkey', hover_hotkey: 'Ctrl+Alt+H' }),
    });
    assert.equal(prefRes.status, 200);

    const savedModeStart = await post('/api/agent/start', {});
    assert.equal(savedModeStart.status, 200);
    const savedModeStartJson = await savedModeStart.json();
    assert.equal(savedModeStartJson.active, true);
    assert.equal(savedModeStartJson.preferences.check_mode, 'hotkey');
    assert.equal(savedModeStartJson.preferences.hover_hotkey, 'Ctrl+Alt+H');

    // Recording a new Manual hotkey takes effect immediately in /api/agent/status & /api/agent/state
    const recRes = await fetch(`${baseUrl}/api/preferences`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': cookies.shadowtrace_csrf,
        Cookie: Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join('; '),
      },
      body: JSON.stringify({ check_mode: 'hotkey', hover_hotkey: 'Ctrl+Shift+M' }),
    });
    assert.equal(recRes.status, 200);
    const recJson = await recRes.json();
    assert.equal(recJson.preferences.hover_hotkey, 'Ctrl+Shift+M');

    const agentTokRes = await post('/api/agent/token', {});
    const { token: agentTok } = await agentTokRes.json();
    await post('/api/agent/web-focus', { focused: true });
    const stateRes = await fetch(`${baseUrl}/api/agent/state`, {
      headers: { Authorization: `Bearer ${agentTok}` },
    });
    const stateJson = await stateRes.json();
    assert.equal(stateJson.active, true);
    assert.equal(stateJson.check_mode, 'hotkey');
    assert.equal(stateJson.hover_hotkey, '<ctrl>+<shift>+m');
    assert.equal(stateJson.web_focused, true);

    // Box mode hotkey + another app in focus (web_focused: false) + OS conflict normalization
    const boxPrefRes = await fetch(`${baseUrl}/api/preferences`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': cookies.shadowtrace_csrf,
        Cookie: Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join('; '),
      },
      body: JSON.stringify({ check_mode: 'box', box_hotkey: 'Ctrl+Alt+T' }),
    });
    assert.equal(boxPrefRes.status, 200);
    await post('/api/agent/web-focus', { focused: false });

    const boxStateRes = await fetch(`${baseUrl}/api/agent/state?conflict_box=${encodeURIComponent('<ctrl>+<alt>+t')}`, {
      headers: { Authorization: `Bearer ${agentTok}` },
    });
    const boxStateJson = await boxStateRes.json();
    assert.equal(boxStateJson.active, true);
    assert.equal(boxStateJson.web_focused, false);
    assert.equal(boxStateJson.check_mode, 'box');
    assert.equal(boxStateJson.box_hotkey, '<ctrl>+<alt>+t');

    const statusWithConflict = await (await get('/api/agent/status')).json();
    assert.equal(statusWithConflict.hotkey_conflicts?.box, 'Ctrl+Alt+T');

    // Agent box-lookup streams NDJSON for extracted indicators while another app is focused
    const guestSessForBox = decodeSession(cookies.shadowtrace_session, SECRET_KEY);
    setCached(guestSessForBox.user_id, '1.1.1.1', 'ip', {
      ip: '1.1.1.1',
      type: 'ip',
      abuse_score: 0,
      verdict: 'clean',
      source: 'VirusTotal',
    });
    const agentBoxRes = await fetch(`${baseUrl}/api/agent/box-lookup`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${agentTok}`,
      },
      body: JSON.stringify({ items: ['1.1.1.1'] }),
    });
    assert.equal(agentBoxRes.status, 200);
    const agentBoxEvents = (await agentBoxRes.text()).trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(agentBoxEvents[0].type, 'start');
    assert.equal(agentBoxEvents[1].result.verdict, 'clean');
    assert.equal(agentBoxEvents[2].type, 'done');

    // Start Hover Mode: reject identical hotkeys
    const conflictStart = await post('/api/agent/start', {
      hover_mode: 'hotkey',
      hover_hotkey: 'Ctrl+Alt+Z',
      box_hotkey: 'Ctrl+Alt+Z',
    });
    assert.equal(conflictStart.status, 400);

    // Start Hover Mode with valid distinct hotkeys
    const okStart = await post('/api/agent/start', {
      hover_mode: 'hotkey',
      hover_hotkey: 'Ctrl+Alt+H',
      box_hotkey: 'Ctrl+Alt+B',
    });
    assert.equal(okStart.status, 200);
    const startJson = await okStart.json();
    assert.equal(startJson.active, true);
    assert.equal(startJson.saved, false); // guest prefs not saved to DB
    assert.equal(startJson.preferences.hover_mode, 'hotkey');
    assert.equal(startJson.preferences.hover_hotkey, 'Ctrl+Alt+H');

    // Status reflects updated mode and hotkeys
    const stJson = await (await get('/api/agent/status')).json();
    assert.equal(stJson.active, true);
    assert.equal(stJson.hover_mode, 'hotkey');
    assert.equal(stJson.hover_hotkey, 'Ctrl+Alt+H');
    assert.equal(stJson.box_hotkey, 'Ctrl+Alt+B');

    // Box Select stream rejects screenshot payloads
    const rejectShot = await post('/api/check/bulk-stream', {
      items: ['8.8.8.8'],
      screenshot: 'data:image/png;base64,abc',
    });
    assert.equal(rejectShot.status, 400);

    // Box Select stream emits NDJSON start, progress, done events with verdict & source
    const guestSession = decodeSession(cookies.shadowtrace_session, SECRET_KEY);
    assert.ok(guestSession?.user_id?.startsWith('guest_'));
    setCached(guestSession.user_id, '8.8.8.8', 'ip', {
      ip: '8.8.8.8',
      type: 'ip',
      abuse_score: 0,
      verdict: 'clean',
      source: 'VirusTotal',
    });
    const streamRes = await post('/api/check/bulk-stream', {
      items: ['8.8.8.8', '8.8.8.8'],
    });
    assert.equal(streamRes.status, 200);
    const streamBody = await streamRes.text();
    const events = streamBody
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line));
    assert.equal(events[0].type, 'start');
    assert.equal(events[0].total, 1);
    assert.equal(events[1].type, 'progress');
    assert.equal(events[1].result.verdict, 'clean');
    assert.equal(events[1].result.source, 'VirusTotal');
    assert.equal(events[2].type, 'done');
    assert.equal(events[2].results.length, 1);

    // Logout clears guest session + memory keys
    const outRes = await post('/api/auth/logout', {});
    assert.equal(outRes.status, 200);
    const afterOut = await get('/api/auth/me');
    assert.equal(afterOut.status, 401);
  } finally {
    server.close();
  }
});

test('3. Defanged IOC extraction, deduplication, verdicts, and paced bulk check', async () => {
  const sample = `
    1[.]2[.]3[.]4 and 1 [.] 2 [.] 3 [.] 4 and 8.8.8.8
    hxxps[:]//evil[.]example[.]com/login?a=1
    hxxp://evil.example.com/login?a=1
    bad-domain[.]org and BAD-DOMAIN.ORG
    44d88612fea8a8f36de82e1278abb02f
    356a192b7913b04c54574d18c28d46e6395428ab
    e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    report.pdf
  `;

  assert.equal(refang('hxxp://1[.]2[.]3[.]4'), 'http://1.2.3.4');

  const serverExtracted = extractBoxIndicators(sample);
  const clientExtracted = clientExtractBoxIndicators(sample);
  assert.deepEqual(clientExtracted, serverExtracted);

  const vals = serverExtracted.map((x) => `${x.type}:${x.indicator}`);
  assert.ok(vals.includes('ip:1.2.3.4'));
  assert.ok(vals.includes('ip:8.8.8.8'));
  assert.ok(vals.includes('url:https://evil.example.com/login?a=1'));
  assert.ok(vals.includes('url:http://evil.example.com/login?a=1'));
  assert.ok(vals.includes('domain:bad-domain.org'));
  assert.ok(vals.includes('hash:44d88612fea8a8f36de82e1278abb02f'));
  assert.ok(vals.includes('hash:356a192b7913b04c54574d18c28d46e6395428ab'));
  assert.ok(vals.includes('hash:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'));
  // Deduplicated and excludes .pdf filename
  assert.equal(vals.filter((v) => v === 'ip:1.2.3.4').length, 1);
  assert.equal(vals.filter((v) => v === 'domain:bad-domain.org').length, 1);
  assert.equal(vals.some((v) => v.includes('report.pdf')), false);

  // Verdict mapping
  assert.equal(computeVerdict({ abuse_score: 0 }), 'clean');
  assert.equal(computeVerdict({ abuse_score: 12, suspicious_count: 1 }), 'suspicious');
  assert.equal(computeVerdict({ abuse_score: 80, malicious_count: 10 }), 'malicious');
  assert.equal(computeVerdict({ abuse_score: -1 }), 'unknown');
  assert.equal(formatBoxVerdict({ verdict: 'suspicious', abuse_score: 10 }), 'suspicious');

  // Hotkey normalization
  assert.equal(normalizeHotkeyDisplay('alt+ctrl+x'), 'Ctrl+Alt+X');
  assert.equal(hotkeyToAgentFormat('Ctrl+Alt+X'), '<ctrl>+<alt>+x');

  // Paced bulk check using cached entries (no external network required)
  const testUid = 'test-bulk-user';
  clearUserCache(testUid);
  setCached(testUid, '1.2.3.4', 'ip', {
    ip: '1.2.3.4',
    type: 'ip',
    domain: 'evil.example.net',
    country_code: 'DE',
    country_name: 'Germany',
    abuse_score: 90,
    malicious_count: 5,
    verdict: 'malicious',
    source: 'AbuseIPDB, VirusTotal',
  });
  setCached(testUid, '8.8.8.8', 'ip', {
    ip: '8.8.8.8',
    type: 'ip',
    domain: 'dns.google',
    country_code: 'US',
    country_name: 'United States',
    abuse_score: 0,
    verdict: 'clean',
    source: 'VirusTotal',
  });

  const progressEvents = [];
  const bulkRes = await pacedBulkCheck(['1.2.3.4', '1.2.3.4', '8.8.8.8'], [], testUid, (ev) => {
    progressEvents.push(ev);
  });
  assert.equal(bulkRes.length, 2);
  assert.equal(progressEvents.length, 2);
  assert.equal(bulkRes[0].verdict, 'malicious');
  assert.equal(bulkRes[0].country_name, 'Germany');
  assert.equal(bulkRes[0].domain, 'evil.example.net');
  assert.equal(bulkRes[0].source, 'AbuseIPDB, VirusTotal');
  assert.equal(bulkRes[1].verdict, 'clean');
  assert.equal(bulkRes[1].country_name, 'United States');
  assert.equal(bulkRes[1].domain, 'dns.google');
  clearUserCache(testUid);
});
