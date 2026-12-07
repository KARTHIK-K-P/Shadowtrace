import React, { useEffect, useState } from 'react';
import { Check, Copy, Download, Scan, X } from 'lucide-react';
import { apiFetch, formatBoxVerdict, getFlagEmoji, getTypeIcon } from '../lib/api.js';

const VERDICT_META = {
  malicious: { label: 'Malicious', color: '#f87171', bg: 'rgba(239, 68, 68, 0.16)', border: 'rgba(239, 68, 68, 0.38)' },
  suspicious: { label: 'Suspicious', color: '#fbbf24', bg: 'rgba(245, 158, 11, 0.16)', border: 'rgba(245, 158, 11, 0.38)' },
  clean: { label: 'Clean', color: '#34d399', bg: 'rgba(16, 185, 129, 0.16)', border: 'rgba(16, 185, 129, 0.36)' },
  unknown: { label: 'Unknown', color: '#d1d5db', bg: 'rgba(156, 163, 175, 0.14)', border: 'rgba(156, 163, 175, 0.34)' },
};

function safeCsvCell(val) {
  const s = val === null || val === undefined ? '' : String(val);
  const safe = s && ['=', '+', '-', '@', '\t', '\r'].includes(s[0]) ? `'${s}` : s;
  return `"${safe.replace(/"/g, '""')}"`;
}

export default function BoxSelectResultsModal({
  open,
  extractedItems, // [{ indicator, type }]
  onClose,
  onSelectAgain,
  onAuthError,
  showToast,
}) {
  const [rows, setRows] = useState([]);
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState({ completed: 0, total: 0 });
  const [copied, setCopied] = useState(false);
  const [errMsg, setErrMsg] = useState('');

  useEffect(() => {
    if (!open || !extractedItems?.length) return;
    const controller = new AbortController();
    let cancelled = false;

    const initial = extractedItems.map((it) => ({
      indicator: it.indicator,
      type: it.type,
      verdict: 'pending',
      country_code: '',
      country_name: 'Unknown',
      domain: '—',
      source: '—',
      abuse_score: -1,
      reputation: 'Checking…',
    }));
    setRows(initial);
    setProgress({ completed: 0, total: extractedItems.length });
    setLoading(true);
    setCopied(false);
    setErrMsg('');

    (async () => {
      try {
        // Send ONLY extracted indicator strings (never any screenshot)
        const res = await apiFetch('/api/check/bulk-stream', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ items: extractedItems.map((x) => x.indicator) }),
          signal: controller.signal,
        });
        if (res.status === 401) {
          onAuthError?.();
          return;
        }
        if (!res.ok) {
          const d = await res.json().catch(() => ({}));
          setErrMsg(d.error || 'Bulk reputation check failed.');
          setLoading(false);
          return;
        }

        const reader = res.body?.getReader();
        if (!reader) {
          setErrMsg('Streaming not supported by browser.');
          setLoading(false);
          return;
        }
        const decoder = new TextDecoder();
        let buffer = '';

        while (true) {
          const { value, done } = await reader.read();
          if (done || cancelled) break;
          buffer += decoder.decode(value, { stream: true });
          let nl;
          while ((nl = buffer.indexOf('\n')) !== -1) {
            const line = buffer.slice(0, nl).trim();
            buffer = buffer.slice(nl + 1);
            if (!line) continue;
            let msg;
            try {
              msg = JSON.parse(line);
            } catch {
              continue;
            }
            if (msg.type === 'start') {
              setProgress({ completed: 0, total: msg.total || extractedItems.length });
            } else if (msg.type === 'progress' && msg.result) {
              const r = msg.result;
              setProgress({ completed: msg.completed, total: msg.total });
              setRows((prev) => {
                const next = [...prev];
                if (typeof msg.index === 'number' && next[msg.index]) {
                  next[msg.index] = {
                    indicator: r.ip || next[msg.index].indicator,
                    type: r.type || next[msg.index].type,
                    verdict: formatBoxVerdict(r),
                    country_code: r.country_code || '',
                    country_name: r.country_name || 'Unknown',
                    domain: r.domain || 'Unknown',
                    source: r.source || 'None',
                    abuse_score: r.abuse_score ?? -1,
                    reputation: r.reputation || 'Unknown',
                  };
                }
                return next;
              });
            } else if (msg.type === 'done' && Array.isArray(msg.results)) {
              setRows(
                msg.results.map((r) => ({
                  indicator: r.ip || '',
                  type: r.type || 'domain',
                  verdict: formatBoxVerdict(r),
                  country_code: r.country_code || '',
                  country_name: r.country_name || 'Unknown',
                  domain: r.domain || 'Unknown',
                  source: r.source || 'None',
                  abuse_score: r.abuse_score ?? -1,
                  reputation: r.reputation || 'Unknown',
                }))
              );
              setProgress({ completed: msg.results.length, total: msg.results.length });
            }
          }
        }
      } catch (e) {
        if (e.name !== 'AbortError' && !cancelled) {
          setErrMsg(e.message || 'Bulk reputation lookup failed.');
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [open, extractedItems, onAuthError]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const pct = progress.total ? Math.round((progress.completed / progress.total) * 100) : 0;

  const copyResults = async () => {
    const header = ['Indicator', 'Type', 'Verdict', 'Country', 'Domain', 'Source', 'Score'].join('\t');
    const lines = rows.map((r) =>
      [
        r.indicator,
        r.type.toUpperCase(),
        r.verdict,
        r.country_name && r.country_name !== 'Unknown' ? r.country_name : 'Unknown',
        r.domain && r.domain !== 'Unknown' && r.domain !== 'N/A' ? r.domain : 'Unknown',
        r.source,
        r.abuse_score >= 0 ? r.abuse_score : 'N/A',
      ].join('\t')
    );
    try {
      await navigator.clipboard.writeText([header, ...lines].join('\n'));
      setCopied(true);
      showToast(`Copied ${rows.length} indicators`);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      showToast('Copy failed', 'error');
    }
  };

  const exportCsv = () => {
    const header = ['indicator', 'type', 'verdict', 'country', 'domain', 'source', 'score'].join(',');
    const lines = rows.map((r) =>
      [
        safeCsvCell(r.indicator),
        safeCsvCell(r.type),
        safeCsvCell(r.verdict),
        safeCsvCell(r.country_name && r.country_name !== 'Unknown' ? r.country_name : 'Unknown'),
        safeCsvCell(r.domain && r.domain !== 'Unknown' && r.domain !== 'N/A' ? r.domain : 'Unknown'),
        safeCsvCell(r.source),
        safeCsvCell(r.abuse_score >= 0 ? r.abuse_score : ''),
      ].join(',')
    );
    const blob = new Blob([[header, ...lines].join('\r\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `shadowtrace_box_${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Exported Box Select CSV');
  };

  return (
    <div className="modal-overlay" onClick={onClose} role="dialog" aria-modal="true">
      <div className="modal-shell wide box-results-modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <div className="modal-badge">
            <Scan size={18} />
          </div>
          <div>
            <h3>Box Select Results</h3>
            <p>
              {rows.length} unique indicator{rows.length === 1 ? '' : 's'} extracted · Only indicators sent to reputation APIs
            </p>
          </div>
          <button type="button" className="icon-close" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div className="modal-body">
          {errMsg && <div className="alert-box error">{errMsg}</div>}

          <div className="box-progress-wrap">
            <div className="box-progress-top">
              <span>
                {loading
                  ? `Checking ${progress.completed} / ${progress.total} indicators (rate-limit paced)…`
                  : `Completed ${progress.completed} / ${progress.total} indicators`}
              </span>
              <span>{pct}%</span>
            </div>
            <div className="box-progress-track">
              <div className="box-progress-fill" style={{ width: `${pct}%` }} />
            </div>
          </div>

          <div className="box-table-wrap">
            <table className="box-table">
              <thead>
                <tr>
                  <th>Indicator</th>
                  <th>Type</th>
                  <th>Verdict</th>
                  <th>Country</th>
                  <th>Domain</th>
                  <th>Source</th>
                  <th>Score</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r, idx) => {
                  const meta = VERDICT_META[r.verdict] || VERDICT_META.unknown;
                  const countryText =
                    r.country_name && r.country_name !== 'Unknown'
                      ? `${getFlagEmoji(r.country_code)} ${r.country_name}`
                      : '—';
                  const domainText = r.domain && r.domain !== 'Unknown' && r.domain !== 'N/A' ? r.domain : '—';
                  return (
                    <tr key={`${r.type}-${r.indicator}-${idx}`}>
                      <td className="mono-cell box-indicator-cell">{r.indicator}</td>
                      <td>
                        <span className="box-type-pill">
                          {getTypeIcon(r.type)} {String(r.type || '').toUpperCase()}
                        </span>
                      </td>
                      <td>
                        {r.verdict === 'pending' ? (
                          <span className="box-pending-pill">Checking…</span>
                        ) : (
                          <span
                            className="status-badge"
                            title={r.reputation || meta.label}
                            style={{ background: meta.bg, borderColor: meta.border, color: meta.color }}
                          >
                            {meta.label}
                          </span>
                        )}
                      </td>
                      <td className="box-country-cell">{countryText}</td>
                      <td className="mono-cell box-domain-cell" title={domainText !== '—' ? domainText : ''}>
                        {domainText}
                      </td>
                      <td>{r.source}</td>
                      <td className="mono-cell">{r.abuse_score >= 0 ? `${r.abuse_score}/100` : '—'}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="modal-foot">
          <button type="button" className="btn btn-secondary" onClick={onSelectAgain}>
            <Scan size={14} /> Select Again
          </button>
          <div className="spacer" />
          <button type="button" className="btn btn-secondary" onClick={copyResults} disabled={!rows.length}>
            {copied ? <Check size={14} /> : <Copy size={14} />} {copied ? 'Copied' : 'Copy'}
          </button>
          <button type="button" className="btn btn-primary" onClick={exportCsv} disabled={!rows.length}>
            <Download size={14} /> Export CSV
          </button>
        </div>
      </div>
    </div>
  );
}
