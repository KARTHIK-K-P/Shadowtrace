import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowRight, ClipboardPaste, FileText, History, Paperclip, Sparkles, X, XCircle } from 'lucide-react';
import { apiFetch, detectTarget, parseSearchInput, smartCleanPaste } from '../lib/api.js';

const TYPES = [
  ['ip', '🌐', 'IP'],
  ['domain', '🔗', 'Domain'],
  ['url', '🌍', 'URL'],
  ['hash', '🧬', 'Hash'],
  ['invalid', '⚠️', 'Unrecognised'],
];

export default function SearchBar({
  recentIps,
  hasAnyKey,
  scanning,
  onScan,
  onAuthError,
  showToast,
}) {
  const [text, setText] = useState('');
  const [uploadedItems, setUploadedItems] = useState(null);
  const [uploadedName, setUploadedName] = useState('');
  const [dragOver, setDragOver] = useState(false);
  const fileInputRef = useRef(null);
  const textareaRef = useRef(null);

  const counts = useMemo(() => {
    const c = {};
    for (const item of parseSearchInput(text)) {
      const t = detectTarget(item);
      c[t] = (c[t] || 0) + 1;
    }
    return c;
  }, [text]);

  const handleUploadFile = async (file) => {
    const ext = (file.name.split('.').pop() || '').toLowerCase();
    const allowed = ['csv', 'tsv', 'xlsx', 'xls', 'docx', 'pdf', 'txt', 'log', 'json'];
    if (!allowed.includes(ext)) {
      showToast('Unsupported file. Use CSV, Excel, Word (.docx), PDF, or TXT.', 'error');
      return;
    }
    if (file.size > 16 * 1024 * 1024) {
      showToast('File too large (max 16 MB)', 'error');
      return;
    }
    showToast('Reading document…', 'warning');
    const fd = new FormData();
    fd.append('file', file);
    try {
      const res = await apiFetch('/api/upload', { method: 'POST', body: fd });
      if (res.status === 401) {
        onAuthError();
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showToast(data.error || 'Upload failed', 'error');
        return;
      }
      const items = data.items || data.ips || [];
      if (!items.length) {
        showToast(data.message || 'No IPs, domains, URLs, or hashes found', 'warning');
        return;
      }
      setUploadedItems(items);
      setUploadedName(file.name);
      setText('');
      const c = data.counts || {};
      let msg = `Found ${items.length}: ${c.ip || 0} IP, ${c.domain || 0} domain, ${c.url || 0} URL, ${c.hash || 0} hash`;
      if (data.truncated) msg += ` (first ${items.length} of ${data.total_found})`;
      showToast(msg);
      await onScan(items, () => {
        setUploadedItems(null);
        setUploadedName('');
      });
    } catch {
      showToast('Error processing file', 'error');
    }
  };

  // Global Ctrl+V paste helper (outside other inputs)
  useEffect(() => {
    const onPaste = (e) => {
      const targetEl = e.target;
      if (
        targetEl !== textareaRef.current &&
        (targetEl?.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(targetEl?.tagName || ''))
      ) {
        return;
      }
      const cd = e.clipboardData;
      if (!cd) return;
      const pastedText = cd.getData('text');
      const pastedFile = cd.files?.[0];
      e.preventDefault();
      if (!pastedText && pastedFile) {
        handleUploadFile(pastedFile);
        return;
      }
      const cleaned = smartCleanPaste(pastedText);
      if (!cleaned) return;
      setText((prev) => (prev.trim() ? `${prev.replace(/\s*$/, '')}\n${cleaned}` : cleaned));
      textareaRef.current?.focus();
    };
    document.addEventListener('paste', onPaste);
    return () => document.removeEventListener('paste', onPaste);
  });

  const triggerScan = () => {
    if (!text.trim() && !uploadedItems) {
      showToast('Enter an IP, domain, URL, or file hash — or upload a file', 'warning');
      return;
    }
    if (!hasAnyKey) {
      showToast('Add an Open API Key first in the top-right menu.', 'error');
      return;
    }
    const items = uploadedItems || parseSearchInput(text);
    if (!items.length) {
      showToast('No valid entries found', 'error');
      return;
    }
    onScan(items, () => {
      setUploadedItems(null);
      setUploadedName('');
    });
  };

  const pasteFromClipboard = async () => {
    try {
      const clip = await navigator.clipboard.readText();
      const cleaned = smartCleanPaste(clip);
      if (cleaned) {
        setText((prev) => (prev.trim() ? `${prev.replace(/\s*$/, '')}\n${cleaned}` : cleaned));
      }
      textareaRef.current?.focus();
    } catch {
      textareaRef.current?.focus();
      showToast('Browser blocked clipboard access — press Ctrl+V instead', 'warning');
    }
  };

  return (
    <>
      {recentIps.length > 0 && (
        <div className="recent-bar">
          <span className="recent-label">
            <History size={13} /> Recent:
          </span>
          {recentIps.slice(0, 8).map((ip) => (
            <button
              key={ip}
              type="button"
              className="recent-chip"
              onClick={() => {
                setText(ip);
                if (hasAnyKey) onScan([ip]);
                else showToast('Add an Open API Key first in the top-right menu.', 'error');
              }}
            >
              {ip}
            </button>
          ))}
        </div>
      )}

      <div
        className={`search-card ${dragOver ? 'drag-over' : ''}`}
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
          const file = e.dataTransfer?.files?.[0];
          if (file) handleUploadFile(file);
        }}
      >
        <div className="detect-strip">
          <span className="detect-lead">
            <Sparkles size={13} /> Detected:
          </span>
          {TYPES.map(([key, icon, label]) => {
            const count = counts[key] || 0;
            const isWarn = key === 'invalid';
            if (isWarn && count === 0) return null;
            return (
              <span
                key={key}
                className={`hint-chip ${count > 0 ? 'on' : ''} ${isWarn ? 'warn' : ''}`}
              >
                {icon} {label} <b>{count}</b>
              </span>
            );
          })}
        </div>

        <div className="search-row">
          <textarea
            ref={textareaRef}
            rows={Math.min(4, Math.max(1, text.split('\n').length))}
            value={text}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                triggerScan();
              }
            }}
            placeholder="Enter an IP, domain, URL, or file hash — or drop a CSV, Excel, Word, or PDF document…"
          />

          <div className="search-actions">
            {uploadedName && (
              <div className="upload-chip">
                <FileText size={13} />
                <span>{uploadedName}</span>
                <button
                  type="button"
                  onClick={() => {
                    setUploadedItems(null);
                    setUploadedName('');
                  }}
                  aria-label="Remove uploaded file"
                >
                  <X size={13} />
                </button>
              </div>
            )}

            <button
              type="button"
              className="action-btn"
              onClick={pasteFromClipboard}
              title="Paste from clipboard (Ctrl+V)"
              aria-label="Paste from clipboard"
            >
              <ClipboardPaste size={16} />
            </button>

            <button
              type="button"
              className="action-btn"
              onClick={() => fileInputRef.current?.click()}
              title="Upload CSV, Excel, Word, PDF, or TXT"
              aria-label="Upload document"
            >
              <Paperclip size={16} />
              <input
                ref={fileInputRef}
                type="file"
                hidden
                accept=".csv,.tsv,.xlsx,.xls,.docx,.pdf,.txt,.log,.json"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) handleUploadFile(file);
                  e.target.value = '';
                }}
              />
            </button>

            <button
              type="button"
              className="action-btn"
              onClick={() => {
                setText('');
                setUploadedItems(null);
                setUploadedName('');
              }}
              title="Clear input"
              aria-label="Clear input"
            >
              <XCircle size={16} />
            </button>

            <button
              type="button"
              className="action-btn primary"
              disabled={scanning}
              onClick={triggerScan}
              title="Scan targets"
              aria-label="Scan targets"
            >
              <ArrowRight size={18} />
            </button>
          </div>
        </div>

        <div className="search-footer-hint">
          Press <kbd>Enter</kbd> to scan · <kbd>Shift</kbd>+<kbd>Enter</kbd> for a new line · Drag &amp; drop CSV, Excel, Word (.docx), PDF, or TXT
        </div>
      </div>
    </>
  );
}
