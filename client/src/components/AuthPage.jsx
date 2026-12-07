import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CloudUpload,
  Download,
  ExternalLink,
  FileCode2,
  Globe,
  Link2,
  Moon,
  PlayCircle,
  RotateCw,
  ShieldCheck,
  Sparkles,
  Sun,
  UserRound,
  Zap,
  X,
} from 'lucide-react';
import ParticleCanvas from './ParticleCanvas.jsx';
import { apiFetch } from '../lib/api.js';

const HEADLINES = [
  { pre: 'Investigate every ', accent: 'threat', post: ' before it lands.' },
  { pre: 'Inspect every IP’s ', accent: 'reputation', post: ' in seconds.' },
  { pre: 'Turn raw logs into clear ', accent: 'signal', post: ', effortlessly.' },
  { pre: '', accent: '300', post: ' indicators, one parallel scan.' },
];

const DEMO_STEPS = [
  {
    tag: 'Overview',
    title: 'How ShadowTrace works',
    body: (
      <>
        <p>
          ShadowTrace analyzes the risk level of any <b>IP, domain, URL, or file hash</b> using reputation data
          fetched with your <b>own Open API Keys</b>. Getting started takes under two minutes:
        </p>
        <ol className="demo-steps-list">
          <li><b>Sign in</b> with Google SSO or Continue as Guest.</li>
          <li><b>Bring your Open API Keys</b> from supported public threat-intelligence providers.</li>
          <li><b>Paste your keys</b> into Open API Key 1 / Key 2 — roles are detected automatically.</li>
          <li><b>Scan targets</b> by typing, pasting, dragging, or using Auto Hover / Manual Hotkey / Box Mode.</li>
          <li><b>Filter, copy, or export</b> your verified results in one click.</li>
        </ol>
      </>
    ),
  },
  {
    tag: 'Step 1',
    title: 'Sign in & stay signed in',
    body: (
      <>
        <p>Pick the sign-in method that fits you best:</p>
        <ol className="demo-steps-list">
          <li><b>Continue with Google SSO</b> — instant sign-in with saved profile and API keys.</li>
          <li><b>Continue as Guest</b> — try ShadowTrace immediately with no saved profile or API keys.</li>
        </ol>
        <div className="demo-note ok">
          <span>Your session stays signed in automatically across browser restarts until you click Log out.</span>
        </div>
      </>
    ),
  },
  {
    tag: 'Step 2',
    title: 'Add your Open API Keys',
    body: (
      <>
        <p>Once signed in, open <code>Open API Keys</code> in the top-right header:</p>
        <ol className="demo-steps-list">
          <li>Paste your public threat-intel keys into <b>Open API Key 1</b> and <b>Open API Key 2</b>.</li>
          <li>Slot order does not matter — ShadowTrace identifies each key’s role automatically.</li>
          <li>Your keys and scan cache remain strictly private to your own account.</li>
        </ol>
      </>
    ),
  },
  {
    tag: 'Step 3',
    title: 'Search, upload & hover lookup',
    body: (
      <>
        <p>One intelligent bar automatically classifies IPv4 addresses, ranges, domains, URLs, and hashes:</p>
        <ol className="demo-steps-list">
          <li>Paste multiple entries separated by new lines, commas, or spaces (up to 300 per scan).</li>
          <li>Drag &amp; drop or upload <code>.csv</code>, <code>.xlsx</code>, <code>.docx</code>, <code>.pdf</code>, or <code>.txt</code> files.</li>
          <li>Start <b>Hover Lookup</b> and press <code>Ctrl+Alt+X</code> over any indicator on screen.</li>
        </ol>
      </>
    ),
  },
  {
    tag: 'Step 4',
    title: 'Select, copy & export',
    body: (
      <>
        <p>Review findings in a spreadsheet-grade table on desktop/tablet or clean cards on mobile:</p>
        <ol className="demo-steps-list">
          <li><b>Drag-select</b> cells and press <code>Ctrl+C</code>, or right-click for defanged copy (<code>hxxp</code>, <code>[.]</code>).</li>
          <li><b>Filter &amp; sort</b> by search text, country, Clean/Malicious status, or risk score range.</li>
          <li><b>Export</b> filtered results cleanly to <code>CSV</code>, <code>Excel</code>, or <code>JSON</code>.</li>
        </ol>
      </>
    ),
  },
];

export default function AuthPage({
  googleEnabled,
  initialError,
  theme = 'dark',
  onToggleTheme,
  onOpenDownload,
  onAuthenticated,
}) {
  const globeRef = useRef(null);
  const [clock, setClock] = useState({ time: '--:--:--', date: '', zone: '' });
  const [hlIdx, setHlIdx] = useState(0);
  const [hlGlitch, setHlGlitch] = useState(false);
  const [feed, setFeed] = useState([]);

  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState(initialError || '');
  const [demoOpen, setDemoOpen] = useState(false);
  const [demoStep, setDemoStep] = useState(0);

  // Live clock
  useEffect(() => {
    const pad = (n) => String(n).padStart(2, '0');
    let zone = '';
    try {
      const part = new Intl.DateTimeFormat([], { timeZoneName: 'short' })
        .formatToParts(new Date())
        .find((p) => p.type === 'timeZoneName');
      zone = part ? part.value : '';
    } catch {}
    const tick = () => {
      const n = new Date();
      setClock({
        time: `${pad(n.getHours())}:${pad(n.getMinutes())}:${pad(n.getSeconds())}`,
        date: n.toLocaleDateString(undefined, { weekday: 'short', day: '2-digit', month: 'short', year: 'numeric' }),
        zone,
      });
    };
    tick();
    const id = setInterval(tick, 500);
    return () => clearInterval(id);
  }, []);

  // Crossfading headlines with brief chromatic glitch flicker (matching original login animation)
  useEffect(() => {
    let timer;
    const id = setInterval(() => {
      setHlIdx((i) => (i + 1) % HEADLINES.length);
      setHlGlitch(true);
      clearTimeout(timer);
      timer = setTimeout(() => setHlGlitch(false), 380);
    }, 4500);
    return () => {
      clearInterval(id);
      clearTimeout(timer);
    };
  }, []);

  // Simulated threat feed
  useEffect(() => {
    const rnd = (n) => Math.floor(Math.random() * n);
    const pick = (a) => a[rnd(a.length)];
    const pad = (n) => String(n).padStart(2, '0');
    const hex = (n) => Array.from({ length: n }, () => '0123456789abcdef'[rnd(16)]).join('');
    const words = ['login-secure', 'mail-update', 'cdn-assets', 'pay-verify', 'files-share', 'app-portal'];
    const tlds = ['com', 'net', 'org', 'io', 'xyz'];
    const verdicts = [
      { t: 'Clean', bg: 'rgba(16,185,129,0.16)', c: '#34d399' },
      { t: 'Clean', bg: 'rgba(16,185,129,0.16)', c: '#34d399' },
      { t: 'Low Risk', bg: 'rgba(245,158,11,0.16)', c: '#fbbf24' },
      { t: 'High Risk', bg: 'rgba(239,68,68,0.16)', c: '#f87171' },
      { t: 'Malicious', bg: 'rgba(220,38,38,0.2)', c: '#fca5a5' },
    ];
    const makeRow = (animate = false) => {
      const kind = rnd(4);
      const target =
        kind === 0
          ? { kind: 'ip', text: `${1 + rnd(222)}.${rnd(256)}.${rnd(256)}.${1 + rnd(254)}` }
          : kind === 1
          ? { kind: 'domain', text: `${pick(words)}.${pick(tlds)}` }
          : kind === 2
          ? { kind: 'url', text: `https://${pick(words)}.${pick(tlds)}/${hex(4)}` }
          : { kind: 'hash', text: hex(32) };
      const v = pick(verdicts);
      const n = new Date();
      return {
        id: `${Date.now()}-${Math.random()}`,
        animate,
        ...target,
        verdict: v,
        time: `${pad(n.getHours())}:${pad(n.getMinutes())}:${pad(n.getSeconds())}`,
      };
    };
    setFeed(Array.from({ length: 4 }, () => makeRow(false)));
    const id = setInterval(() => {
      setFeed((prev) => [makeRow(true), ...prev].slice(0, 4));
    }, 2000);
    return () => clearInterval(id);
  }, []);

  // 3D Globe canvas
  useEffect(() => {
    const canvas = globeRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let rafId = 0;
    let W = 520;
    let H = 520;
    let radius = 200;

    const resize = () => {
      const rect = canvas.parentElement?.getBoundingClientRect();
      W = canvas.width = rect?.width || 520;
      H = canvas.height = rect?.height || 520;
      radius = Math.min(W, H) * 0.4;
    };
    resize();
    window.addEventListener('resize', resize);

    const dots = Array.from({ length: 300 }, () => ({
      theta: Math.random() * Math.PI * 2,
      phi: Math.acos(2 * Math.random() - 1),
      r: 0.8 + Math.random() * 1.8,
      alpha: 0.3 + Math.random() * 0.6,
      tw: Math.random() * Math.PI * 2,
    }));
    const lines = Array.from({ length: 180 }, () => ({
      i1: Math.floor(Math.random() * dots.length),
      i2: Math.floor(Math.random() * dots.length),
    }));

    const start = performance.now();
    const project = (theta, phi, rotX, rotY) => {
      const x = radius * Math.sin(phi) * Math.cos(theta);
      const y = radius * Math.cos(phi);
      const z = radius * Math.sin(phi) * Math.sin(theta);
      const cosY = Math.cos(rotY);
      const sinY = Math.sin(rotY);
      const x1 = x * cosY + z * sinY;
      const z1 = -x * sinY + z * cosY;
      const cosX = Math.cos(rotX);
      const sinX = Math.sin(rotX);
      const y1 = y * cosX - z1 * sinX;
      const z2 = y * sinX + z1 * cosX;
      const scale = 700 / (700 + z2);
      return { x: W / 2 + x1 * scale, y: H / 2 + y1 * scale, z: z2 };
    };

    const draw = (now) => {
      const isLight = document.documentElement.getAttribute('data-theme') === 'light';
      const t = now - start;
      ctx.clearRect(0, 0, W, H);
      const rotY = t * 0.00018;
      const rotX = Math.sin(t * 0.00007) * 0.12;
      const proj = dots.map((d) => ({ ...project(d.theta, d.phi, rotX, rotY), d }));

      ctx.lineWidth = 0.7;
      for (const l of lines) {
        const p1 = proj[l.i1];
        const p2 = proj[l.i2];
        if (!p1 || !p2 || p1.z > 0 || p2.z > 0) continue;
        const dist = Math.hypot(p1.x - p2.x, p1.y - p2.y);
        if (dist > radius * 1.5) continue;
        ctx.strokeStyle = isLight
          ? `rgba(234, 88, 12, ${0.14 * (1 - dist / (radius * 1.5))})`
          : `rgba(255, 160, 80, ${0.11 * (1 - dist / (radius * 1.5))})`;
        ctx.beginPath();
        ctx.moveTo(p1.x, p1.y);
        ctx.lineTo(p2.x, p2.y);
        ctx.stroke();
      }
      for (const p of proj) {
        if (p.z > 0) continue;
        const tw = 0.6 + 0.4 * Math.sin(t * 0.002 + p.d.tw);
        const alpha = p.d.alpha * tw * (0.6 + 0.4 * (1 + p.z / radius));
        ctx.beginPath();
        ctx.fillStyle = isLight ? `rgba(194, 65, 12, ${alpha * 0.75})` : `rgba(255, 180, 120, ${alpha})`;
        ctx.arc(p.x, p.y, p.d.r, 0, Math.PI * 2);
        ctx.fill();
      }
      rafId = requestAnimationFrame(draw);
    };
    rafId = requestAnimationFrame(draw);
    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resize);
    };
  }, []);

  const continueAsGuest = async () => {
    setErrorMsg('');
    setLoading(true);
    try {
      const res = await apiFetch('/api/auth/guest', { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        onAuthenticated();
      } else {
        setErrorMsg(data.error || 'Could not start guest session.');
      }
    } catch {
      setErrorMsg('Network error. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const currentDemo = DEMO_STEPS[demoStep];

  return (
    <div className="auth-shell">
      <section className="showcase">
        <ParticleCanvas className="showcase-canvas" countDivisor={20000} />
        <div className="scanlines" aria-hidden="true" />
        <div className="vignette" aria-hidden="true" />
        <div className="globe-wrap" aria-hidden="true">
          <canvas ref={globeRef} />
        </div>

        <div className="showcase-top">
          <div className="brand-row" onClick={() => window.location.reload()}>
            <img src="/static/shadowtrace-logo.svg" alt="ShadowTrace" />
            <div>
              <div className="brand-name">ShadowTrace</div>
              <div className="brand-tag">Threat Intelligence Platform</div>
            </div>
          </div>

          <div className="timecode">
            <span className="live-dot" />
            <RotateCw size={12} className="rw-icon" />
            <span className="tc-time">{clock.time}</span>
            {clock.zone && <span className="tc-meta">{clock.zone}</span>}
            {clock.date && <span className="tc-meta tc-date">{clock.date}</span>}
            <span className="tc-rec">LIVE FEED</span>
          </div>

          <div className="headline-stage" aria-live="polite">
            {HEADLINES.map((h, idx) => (
              <h2
                key={idx}
                className={`headline-slide ${idx === hlIdx ? 'on' : ''} ${idx === hlIdx && hlGlitch ? 'glitch' : ''}`}
              >
                {h.pre}
                <span className="accent">{h.accent}</span>
                {h.post}
              </h2>
            ))}
          </div>

          <div className="live-feed" aria-label="Simulated live threat feed">
            <div className="lf-head">
              <span className="dot" /> Live threat feed <span className="lf-sim">· simulated</span>
            </div>
            <div className="lf-list">
              {feed.map((row) => (
                <div className={`lf-row ${row.animate ? 'enter' : ''}`} key={row.id}>
                  <span className="lf-type">
                    {row.kind === 'ip' ? (
                      <Globe size={13} />
                    ) : row.kind === 'domain' ? (
                      <Link2 size={13} />
                    ) : row.kind === 'url' ? (
                      <ExternalLink size={13} />
                    ) : (
                      <FileCode2 size={13} />
                    )}
                  </span>
                  <span className="lf-target">{row.text}</span>
                  <span className="lf-pill" style={{ background: row.verdict.bg, color: row.verdict.c }}>
                    {row.verdict.t}
                  </span>
                  <span className="lf-time">{row.time}</span>
                </div>
              ))}
            </div>
          </div>

          <p className="showcase-sub">
            Real-time IP, domain, URL, and file hash reputation intelligence — scan, analyze, and export in one smooth workspace.
          </p>

          <div className="feature-list">
            <div className="feature-row">
              <span className="f-icon"><Zap size={15} /></span>
              High-speed parallel scanning for up to 300 indicators at once
            </div>
            <div className="feature-row">
              <span className="f-icon"><CloudUpload size={15} /></span>
              Extract and scan targets directly from CSV, Excel, Word (.docx), PDF, or TXT files
            </div>
            <div className="feature-row">
              <span className="f-icon"><Sparkles size={15} /></span>
              Automatic IOC detection plus cross-OS desktop hover lookup
            </div>
          </div>
        </div>

        <div className="showcase-bottom">
          <div className="showcase-quote">
            Aggregated reputation intelligence distilled into clear, actionable risk verdicts.
          </div>
          <div className="showcase-badge">
            <span className="dot" /> SYSTEM ONLINE
          </div>
        </div>
      </section>

      <main className="auth-panel">
        <div className="auth-card animate-in">
          <div className="auth-header auth-header-row">
            <div>
              <h1>Welcome to ShadowTrace</h1>
              <p>Sign in once and stay connected until you choose to log out.</p>
            </div>
            <div className="auth-header-btns">
              {onOpenDownload && (
                <button
                  type="button"
                  className="icon-btn"
                  onClick={onOpenDownload}
                  title="Download ShadowTrace App (Mobile & Desktop)"
                  aria-label="Download App"
                >
                  <Download size={15} />
                </button>
              )}
              {onToggleTheme && (
                <button
                  type="button"
                  className="icon-btn"
                  onClick={onToggleTheme}
                  title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
                  aria-label="Toggle theme"
                >
                  {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
                </button>
              )}
            </div>
          </div>

          {errorMsg && <div className="alert-box error">{errorMsg}</div>}

          <div>
            {googleEnabled && (
              <>
                <button
                  type="button"
                  className="auth-btn auth-btn-google"
                  disabled={loading}
                  onClick={() => {
                    window.location.href = '/api/auth/google';
                  }}
                >
                  <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
                    <path fill="#EA4335" d="M12 10.2v3.9h5.4c-.2 1.3-1.5 3.9-5.4 3.9-3.3 0-6-2.7-6-6s2.7-6 6-6c1.9 0 3.1.8 3.8 1.5l2.6-2.5C16.7 3.4 14.6 2.5 12 2.5 6.8 2.5 2.5 6.8 2.5 12s4.3 9.5 9.5 9.5c5.5 0 9.1-3.9 9.1-9.3 0-.6-.1-1.1-.2-1.6H12z" />
                    <path fill="#34A853" d="M3.6 7.5l3.2 2.3C7.7 7.6 9.7 6 12 6c1.9 0 3.1.8 3.8 1.5l2.6-2.5C16.7 3.4 14.6 2.5 12 2.5 8.2 2.5 5 4.6 3.6 7.5z" />
                    <path fill="#FBBC05" d="M12 21.5c2.5 0 4.6-.8 6.2-2.2l-2.9-2.4c-.8.5-1.9.9-3.3.9-3.8 0-5.1-2.5-5.4-3.8l-3.2 2.5c1.5 2.9 4.5 5 8.6 5z" />
                    <path fill="#4285F4" d="M21.1 12.2c0-.6-.1-1.1-.2-1.6H12v3.9h5.4c-.3 1.2-1 2.1-2.1 2.8l2.9 2.4c1.7-1.6 2.9-4.1 2.9-7.5z" />
                  </svg>
                  <span>Continue with Google</span>
                </button>
                <div className="divider">or</div>
              </>
            )}

            <button
              type="button"
              className="auth-btn auth-btn-guest"
              disabled={loading}
              onClick={continueAsGuest}
            >
              <UserRound size={16} />
              <span>{loading ? 'Starting Guest Session…' : 'Continue as Guest'}</span>
            </button>

            <p className="guest-note">
              Guest sessions do not save your profile or API keys.
            </p>

            <button
              type="button"
              className="demo-trigger-btn"
              onClick={() => {
                setDemoStep(0);
                setDemoOpen(true);
              }}
            >
              <span className="pulse" />
              <PlayCircle size={16} /> Watch interactive tour · How it works
            </button>
          </div>

          <div className="auth-footer">
            © {new Date().getFullYear()} ShadowTrace. All rights reserved.
          </div>
        </div>
      </main>

      {demoOpen && (
        <div className="modal-overlay" onClick={() => setDemoOpen(false)} role="dialog" aria-modal="true">
          <div className="modal-shell wide" onClick={(e) => e.stopPropagation()}>
            <div className="modal-head">
              <div className="modal-badge"><ShieldCheck size={18} /></div>
              <div>
                <h3>ShadowTrace Tour</h3>
                <p>Sign in → Open API Keys → Scan → Copy &amp; Export</p>
              </div>
              <button type="button" className="icon-close" onClick={() => setDemoOpen(false)} aria-label="Close">
                <X size={16} />
              </button>
            </div>
            <div className="demo-progress">
              {DEMO_STEPS.map((_, idx) => (
                <span key={idx} className={idx < demoStep ? 'done' : idx === demoStep ? 'cur' : ''} />
              ))}
            </div>
            <div className="modal-body">
              <div className="step-tag">
                {currentDemo.tag} · {demoStep + 1} / {DEMO_STEPS.length}
              </div>
              <h4 className="demo-title">{currentDemo.title}</h4>
              <div className="demo-content">{currentDemo.body}</div>
            </div>
            <div className="modal-foot">
              <button
                type="button"
                className="btn btn-secondary"
                disabled={demoStep === 0}
                onClick={() => setDemoStep((s) => Math.max(0, s - 1))}
              >
                <ArrowLeft size={14} /> Back
              </button>
              <div className="demo-dots">
                {DEMO_STEPS.map((_, idx) => (
                  <button
                    key={idx}
                    type="button"
                    className={idx === demoStep ? 'cur' : ''}
                    onClick={() => setDemoStep(idx)}
                    aria-label={`Step ${idx + 1}`}
                  />
                ))}
              </div>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() =>
                  demoStep === DEMO_STEPS.length - 1 ? setDemoOpen(false) : setDemoStep((s) => s + 1)
                }
              >
                {demoStep === DEMO_STEPS.length - 1 ? (
                  <>
                    <Check size={14} /> Finish
                  </>
                ) : (
                  <>
                    Next <ArrowRight size={14} />
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
