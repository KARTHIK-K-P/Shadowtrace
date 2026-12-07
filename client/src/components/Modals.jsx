import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Calendar,
  Check,
  CheckCircle2,
  CloudUpload,
  Download,
  ExternalLink,
  FileCode2,
  FileOutput,
  FileSpreadsheet,
  Flame,
  Globe,
  Key,
  Link2,
  Mail,
  Monitor,
  Network,
  Shield,
  ShieldAlert,
  Skull,
  Smartphone,
  Sparkles,
  Trash2,
  User,
  UserCircle,
  X,
  Zap,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';

export function AboutModal({ open, onClose }) {
  if (!open) return null;
  return (
    <div className="modal-overlay" onClick={onClose} role="dialog" aria-modal="true">
      <div className="modal-shell wide about-modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <div className="modal-badge"><Shield size={18} /></div>
          <div>
            <h3>About ShadowTrace</h3>
            <p>Real-time IP, domain, URL, and file hash threat intelligence</p>
          </div>
          <button type="button" className="icon-close" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div className="modal-body">
          <p className="about-lead">
            <b>ShadowTrace</b> is a streamlined threat-lookup workspace for security analysts and IT teams. Paste IPs,
            domains, URLs, or file hashes — ShadowTrace detects each indicator type automatically, scans up to 300
            targets in parallel using your own Open API Keys, and delivers clear verdicts ready to filter, copy, and export.
          </p>

          <div className="about-grid">
            <div className="about-card">
              <Sparkles size={16} />
              <h4>Auto detection</h4>
              <p>One search bar for IPv4 addresses, IP ranges, domains, URLs, and MD5 / SHA-1 / SHA-256 hashes.</p>
            </div>
            <div className="about-card">
              <Zap size={16} />
              <h4>Parallel scanning</h4>
              <p>Up to 300 entries checked concurrently with a private 1-hour per-user cache for instant repeats.</p>
            </div>
            <div className="about-card">
              <Key size={16} />
              <h4>Private Open API Keys</h4>
              <p>Paste your public threat-intel keys in Open API Key 1 / Key 2 — roles auto-detect per account.</p>
            </div>
            <div className="about-card">
              <FileOutput size={16} />
              <h4>Copy &amp; export</h4>
              <p>Drag-select cells like a spreadsheet, copy defanged IOCs, or export filtered tables as CSV, Excel, or JSON.</p>
            </div>
          </div>

          <div className="about-section-title">What you can search</div>
          <div className="about-chips">
            <span className="about-chip"><Globe size={13} /> IP address</span>
            <span className="about-chip"><Link2 size={13} /> Domain</span>
            <span className="about-chip"><ExternalLink size={13} /> URL</span>
            <span className="about-chip"><FileCode2 size={13} /> File hash</span>
            <span className="about-chip"><Network size={13} /> IP ranges</span>
            <span className="about-chip"><FileSpreadsheet size={13} /> CSV / XLSX / DOCX / PDF / TXT</span>
          </div>

          <div className="about-section-title">Risk levels</div>
          <div className="about-chips">
            <span className="about-chip risk-clean"><CheckCircle2 size={13} /> Clean · 0</span>
            <span className="about-chip risk-low"><AlertTriangle size={13} /> Low · 1–25</span>
            <span className="about-chip risk-med"><Flame size={13} /> Medium · 26–50</span>
            <span className="about-chip risk-high"><ShieldAlert size={13} /> High · 51–75</span>
            <span className="about-chip risk-mal"><Skull size={13} /> Malicious · 76–100</span>
          </div>

          <div className="about-section-title">Good to know</div>
          <ul className="about-list">
            <li><Check size={14} /> Open API Keys, recent searches, and cached scan results stay isolated to your own user account.</li>
            <li><Check size={14} /> Desktop Hover Lookup works across Windows, macOS, and Linux X11 with Ctrl+Alt+X (Ctrl+Shift+X on Mac).</li>
            <li>
              <Check size={14} /> IP geolocation and ISP enrichment powered by{' '}
              <a href="https://ipinfo.io/" target="_blank" rel="noopener noreferrer">
                IPinfo
              </a>.
            </li>
          </ul>
        </div>

        <div className="modal-foot">
          <span className="about-meta">© {new Date().getFullYear()} ShadowTrace. All rights reserved.</span>
          <button type="button" className="btn btn-primary" onClick={onClose}>
            Got it
          </button>
        </div>
      </div>
    </div>
  );
}

export function ProfileModal({ open, user, onClose, onUpdated, showToast }) {
  const [username, setUsername] = useState('');
  const [preview, setPreview] = useState(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [dragOver, setDragOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const inputRef = useRef(null);

  useEffect(() => {
    if (open) {
      setUsername(user?.username || '');
      setPreview(null);
      setSelectedFile(null);
      setErr('');
    }
  }, [open, user]);

  if (!open) return null;

  const imgSrc = preview || user?.avatar_url;
  const cleanName = username.trim().replace(/\s+/g, ' ');
  const nameChanged = cleanName && cleanName !== (user?.username || '');
  const hasChanges = Boolean(nameChanged || selectedFile);

  const pickImageFile = (file) => {
    if (!file) return;
    if (!file.type?.startsWith('image/')) {
      setErr('Please choose a valid PNG, JPG, or WebP image.');
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setErr('Image is too large (maximum size is 5 MB).');
      return;
    }
    setErr('');
    setSelectedFile(file);
    const reader = new FileReader();
    reader.onload = (ev) => setPreview(ev.target?.result || null);
    reader.readAsDataURL(file);
  };

  const saveProfile = async (e) => {
    e?.preventDefault();
    setErr('');

    if (nameChanged) {
      if (cleanName.length < 2 || cleanName.length > 32) {
        setErr('Display name must be between 2 and 32 characters.');
        return;
      }
      if (!/^[a-zA-Z0-9_.\- ]+$/.test(cleanName)) {
        setErr('Display name can only include letters, numbers, spaces, dots, underscores, or hyphens.');
        return;
      }
    }

    if (!hasChanges) {
      onClose();
      return;
    }

    setBusy(true);
    try {
      if (nameChanged) {
        const res = await apiFetch('/api/user/profile', {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: cleanName }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          setErr(data.error || 'Could not update display name.');
          setBusy(false);
          return;
        }
      }

      if (selectedFile) {
        const fd = new FormData();
        fd.append('avatar', selectedFile);
        const res = await apiFetch('/api/user/avatar', { method: 'POST', body: fd });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          setErr(data.error || 'Could not upload avatar image.');
          setBusy(false);
          return;
        }
      }

      await onUpdated();
      showToast(
        nameChanged && selectedFile
          ? 'Profile name and avatar updated!'
          : nameChanged
          ? 'Display name updated!'
          : 'Profile picture updated!'
      );
      onClose();
    } catch {
      setErr('Network error while saving profile.');
    } finally {
      setBusy(false);
    }
  };

  const removeAvatar = async () => {
    if (!user?.avatar_url && !preview) return;
    if (preview && !user?.avatar_url) {
      setPreview(null);
      setSelectedFile(null);
      return;
    }
    if (!window.confirm('Remove your profile picture?')) return;
    setBusy(true);
    setErr('');
    try {
      const res = await apiFetch('/api/user/avatar', { method: 'DELETE' });
      if (res.ok) {
        setPreview(null);
        setSelectedFile(null);
        await onUpdated();
        showToast('Profile picture removed');
      } else {
        setErr('Could not remove profile picture.');
      }
    } catch {
      setErr('Network error removing profile picture.');
    } finally {
      setBusy(false);
    }
  };

  const joinedLabel = user?.member_since
    ? new Date(user.member_since).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' })
    : null;

  return (
    <div className="modal-overlay" onClick={onClose} role="dialog" aria-modal="true">
      <div className="modal-shell narrow" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <div className="modal-badge"><UserCircle size={18} /></div>
          <div>
            <h3>Profile Settings</h3>
            <p>Update your display name and profile photo</p>
          </div>
          <button type="button" className="icon-close" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <form onSubmit={saveProfile}>
          <div className="modal-body">
            {err && <div className="alert-box error">{err}</div>}

            <div className="profile-avatar-row">
              <div className="avatar-preview-lg" onClick={() => inputRef.current?.click()} title="Click to change photo">
                {imgSrc ? (
                  <img src={imgSrc} alt={cleanName || 'Avatar'} />
                ) : (
                  <span>{(cleanName || user?.username || '?').slice(0, 1).toUpperCase()}</span>
                )}
              </div>

              <div
                className={`avatar-dropzone compact ${dragOver ? 'drag-over' : ''}`}
                onClick={() => inputRef.current?.click()}
                onDragEnter={(e) => {
                  e.preventDefault();
                  setDragOver(true);
                }}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragOver(true);
                }}
                onDragLeave={(e) => {
                  e.preventDefault();
                  setDragOver(false);
                }}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragOver(false);
                  pickImageFile(e.dataTransfer?.files?.[0]);
                }}
              >
                <CloudUpload size={20} />
                <p>{selectedFile ? selectedFile.name : 'Click or drop a new photo'}</p>
                <small>PNG, JPG, or WebP · Max 5 MB</small>
                <input
                  ref={inputRef}
                  type="file"
                  hidden
                  accept="image/*"
                  onChange={(e) => {
                    pickImageFile(e.target.files?.[0]);
                    e.target.value = '';
                  }}
                />
              </div>
            </div>

            <div className="field" style={{ marginTop: '1rem' }}>
              <div className="field-top-row">
                <label htmlFor="profileUsername">
                  <User size={13} /> Display Name
                </label>
                <span className="char-count">{cleanName.length}/32</span>
              </div>
              <input
                id="profileUsername"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                maxLength={32}
                placeholder="Enter your display name"
                autoComplete="name"
              />
            </div>

            <div className="profile-meta-grid">
              {user?.email && (
                <div className="profile-meta-pill">
                  <Mail size={13} />
                  <span>{user.email}</span>
                </div>
              )}
              {joinedLabel && (
                <div className="profile-meta-pill">
                  <Calendar size={13} />
                  <span>Member since {joinedLabel}</span>
                </div>
              )}
            </div>
          </div>

          <div className="modal-foot">
            {(user?.avatar_url || preview) && (
              <button type="button" className="btn btn-danger" disabled={busy} onClick={removeAvatar}>
                <Trash2 size={14} /> Remove Photo
              </button>
            )}
            <button type="submit" className="btn btn-primary flex-1" disabled={busy}>
              <Check size={14} /> {busy ? 'Saving…' : hasChanges ? 'Save Changes' : 'Done'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function DownloadAppModal({
  open,
  onClose,
  canInstall,
  isInstalled,
  onInstallApp,
}) {
  if (!open) return null;

  const ua = typeof navigator !== 'undefined' ? navigator.userAgent || '' : '';
  const isIos = /iPad|iPhone|iPod/i.test(ua) && !window.MSStream;
  const isAndroid = /Android/i.test(ua);
  const isMobile = isIos || isAndroid || (typeof window !== 'undefined' && window.innerWidth <= 760);

  let platformLabel = 'Desktop';
  if (isIos) platformLabel = 'iPhone / iPad (Mobile)';
  else if (isAndroid) platformLabel = 'Android (Mobile)';
  else if (isMobile) platformLabel = 'Mobile';
  else if (/Windows/i.test(ua)) platformLabel = 'Windows Desktop';
  else if (/Macintosh|Mac OS/i.test(ua)) platformLabel = 'macOS Desktop';
  else if (/Linux/i.test(ua)) platformLabel = 'Linux Desktop';

  return (
    <div className="modal-overlay" onClick={onClose} role="dialog" aria-modal="true">
      <div className="modal-shell download-modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <div className="modal-badge">
            {isMobile ? <Smartphone size={18} /> : <Monitor size={18} />}
          </div>
          <div>
            <h3>Download ShadowTrace App</h3>
            <p>Detected: {platformLabel}</p>
          </div>
          <button type="button" className="icon-close" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div className="modal-body">
          <div className="download-card recommended">
            <div className="download-card-head">
              <span className="download-icon">
                {isMobile ? <Smartphone size={18} /> : <Monitor size={18} />}
              </span>
              <div>
                <div className="download-title">
                  ShadowTrace for {isMobile ? 'Mobile' : 'Desktop'}
                  <span className="mode-default-pill">{platformLabel}</span>
                </div>
                <div className="download-sub">
                  {isMobile
                    ? 'Full-screen standalone mobile app'
                    : 'Standalone desktop window & quick launch app'}
                </div>
              </div>
            </div>

            <p className="download-desc">
              {isMobile
                ? 'Install ShadowTrace directly to your home screen for fast IP, URL, domain, and hash checks.'
                : 'Install ShadowTrace as a standalone desktop application with zero browser clutter.'}
            </p>

            {isInstalled ? (
              <div className="demo-note ok">
                <CheckCircle2 size={15} />
                <span>ShadowTrace App is already installed on this {isMobile ? 'mobile device' : 'desktop'}.</span>
              </div>
            ) : canInstall ? (
              <button type="button" className="btn btn-primary download-cta" onClick={onInstallApp}>
                <Download size={15} /> Download &amp; Install App
              </button>
            ) : isIos ? (
              <ol className="install-steps">
                <li>Tap the <strong>Share</strong> icon in Safari’s toolbar.</li>
                <li>Tap <strong>Add to Home Screen</strong>, then tap <strong>Add</strong>.</li>
              </ol>
            ) : (
              <ol className="install-steps">
                <li>
                  Click the <strong>Install</strong> icon in your browser’s address bar (or open menu{' '}
                  <strong>⋮</strong> → <strong>Install ShadowTrace</strong>).
                </li>
                <li>Confirm <strong>Install</strong> to add ShadowTrace to your {isMobile ? 'home screen' : 'apps'}.</li>
              </ol>
            )}
          </div>
        </div>

        <div className="modal-foot">
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
