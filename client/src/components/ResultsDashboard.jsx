import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  Code,
  Copy,
  Database,
  FileSpreadsheet,
  FileText,
  List,
  MousePointerClick,
  SlidersHorizontal,
  Trash2,
  TrendingUp,
} from 'lucide-react';
import { apiFetch, getFlagEmoji, getTypeIcon, getVerdict, VERDICT_STYLE } from '../lib/api.js';

const cleanVal = (v) => (v && v !== 'Unknown' && v !== 'N/A' ? v : '');

const COLUMNS = [
  { h: 'Target', v: (r) => r.ip || r.domain || '' },
  { h: 'Detail', v: (r) => cleanVal(r.domain) },
  { h: 'Country', v: (r) => cleanVal(r.country_name) },
  { h: 'ISP / Type', v: (r) => cleanVal(r.isp) },
  { h: 'Reputation', v: (r) => getVerdict(r) },
  { h: 'Score', v: (r) => ((r.abuse_score ?? -1) >= 0 ? r.abuse_score : ''), k: (r) => r.abuse_score ?? -1 },
  { h: 'Reports', v: (r) => r.total_reports || 0, k: (r) => r.total_reports || 0 },
];

const keyOf = (r, c) => `${r}_${c}`;
const defangStr = (s) => String(s || '').replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
const escHtml = (s) =>
  String(s).replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[ch]));

export default function ResultsDashboard({
  results,
  scanning,
  scanCount,
  onClearResults,
  onAuthError,
  showToast,
}) {
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [filters, setFilters] = useState({ search: '', country: '', reputation: '', minScore: '', maxScore: '' });
  const [sortCol, setSortCol] = useState(-1);
  const [sortDir, setSortDir] = useState(1);

  const [selected, setSelected] = useState(() => new Set());
  const [anchor, setAnchor] = useState(null);
  const [active, setActive] = useState(null);
  const draggingRef = useRef(false);
  const baseSelRef = useRef(new Set());
  const boxRef = useRef(null);
  const toolbarRef = useRef(null);
  const copyBarRef = useRef(null);
  const mobileBarRef = useRef(null);
  const ctxRef = useRef(null);
  const [ctxMenu, setCtxMenu] = useState(null); // { x, y }

  const countries = useMemo(
    () => [...new Set(results.map((r) => r.country_name).filter((c) => c && c !== 'Unknown'))].sort(),
    [results]
  );

  const filtered = useMemo(() => {
    let list = results;
    if (filters.search) {
      const s = filters.search.toLowerCase();
      list = list.filter(
        (r) =>
          (r.ip || '').toLowerCase().includes(s) ||
          (r.domain || '').toLowerCase().includes(s) ||
          (r.isp || '').toLowerCase().includes(s) ||
          (r.country_name || '').toLowerCase().includes(s)
      );
    }
    if (filters.country) list = list.filter((r) => r.country_name === filters.country);
    if (filters.reputation) list = list.filter((r) => getVerdict(r) === filters.reputation);
    if (filters.minScore !== '') list = list.filter((r) => (r.abuse_score ?? -1) >= Number(filters.minScore));
    if (filters.maxScore !== '') list = list.filter((r) => (r.abuse_score ?? -1) <= Number(filters.maxScore));
    return list;
  }, [results, filters]);

  const rowsView = useMemo(() => {
    const rows = [...filtered];
    if (sortCol < 0) return rows;
    const col = COLUMNS[sortCol];
    const val = (r) => (col.k ? col.k(r) : String(col.v(r)).toLowerCase());
    return rows.sort((a, b) => {
      const x = val(a);
      const y = val(b);
      return (typeof x === 'number' ? x - y : x.localeCompare(y)) * sortDir;
    });
  }, [filtered, sortCol, sortDir]);

  // Reset selection when rowsView changes
  useEffect(() => {
    setSelected(new Set());
    setAnchor(null);
    setActive(null);
  }, [results, filters, sortCol, sortDir]);

  const stats = useMemo(() => {
    let clean = 0;
    let mal = 0;
    let err = 0;
    let sum = 0;
    let n = 0;
    for (const r of filtered) {
      const v = getVerdict(r);
      if (v === 'Clean') clean++;
      else if (v === 'Malicious') mal++;
      else if (v === 'Error') err++;
      if ((r.abuse_score ?? -1) >= 0) {
        sum += r.abuse_score;
        n++;
      }
    }
    return { clean, mal, err, avg: n ? (sum / n).toFixed(1) : '0' };
  }, [filtered]);

  const selectedRowsCount = useMemo(
    () => new Set([...selected].map((k) => k.split('_')[0])).size,
    [selected]
  );

  // Global mouseup & click-outside clear
  useEffect(() => {
    const onMouseUp = () => {
      draggingRef.current = false;
    };
    const onMouseDown = (e) => {
      if (ctxRef.current?.contains(e.target)) return;
      setCtxMenu(null);
      if (draggingRef.current) return;
      if (
        e.target.closest('td[data-r]') ||
        toolbarRef.current?.contains(e.target) ||
        copyBarRef.current?.contains(e.target) ||
        mobileBarRef.current?.contains(e.target)
      ) {
        return;
      }
      if (boxRef.current?.contains(e.target)) {
        const b = boxRef.current.getBoundingClientRect();
        if (e.clientX > b.left + boxRef.current.clientWidth || e.clientY > b.top + boxRef.current.clientHeight) {
          return;
        }
      }
      setSelected((prev) => (prev.size ? new Set() : prev));
      setAnchor(null);
      setActive(null);
    };
    const onScroll = () => setCtxMenu(null);
    document.addEventListener('mouseup', onMouseUp);
    document.addEventListener('mousedown', onMouseDown);
    window.addEventListener('scroll', onScroll, true);
    return () => {
      document.removeEventListener('mouseup', onMouseUp);
      document.removeEventListener('mousedown', onMouseDown);
      window.removeEventListener('scroll', onScroll, true);
    };
  }, []);

  const selectRect = (a, b, base = new Set()) => {
    const next = new Set(base);
    const [r1, r2] = [a.r, b.r].sort((x, y) => x - y);
    const [c1, c2] = [a.c, b.c].sort((x, y) => x - y);
    for (let r = r1; r <= r2; r++) {
      for (let c = c1; c <= c2; c++) next.add(keyOf(r, c));
    }
    return next;
  };

  const selectAllRows = () => {
    if (!rowsView.length) return;
    const next = new Set();
    rowsView.forEach((_, r) => COLUMNS.forEach((__, c) => next.add(keyOf(r, c))));
    setSelected(next);
    setAnchor({ r: 0, c: 0 });
    setActive({ r: rowsView.length - 1, c: COLUMNS.length - 1 });
  };

  const selectColumn = (col) => {
    if (!rowsView.length) return;
    const next = new Set();
    rowsView.forEach((_, r) => next.add(keyOf(r, col)));
    setSelected(next);
    setAnchor({ r: 0, c: col });
    setActive({ r: rowsView.length - 1, c: col });
  };

  const selectRow = (r) => {
    const next = new Set();
    COLUMNS.forEach((_, c) => next.add(keyOf(r, c)));
    setSelected(next);
    setAnchor({ r, c: 0 });
    setActive({ r, c: COLUMNS.length - 1 });
  };

  const clearSelection = () => {
    setSelected(new Set());
    setAnchor(null);
    setActive(null);
  };

  const buildMatrix = ({ headers = false, defang = false } = {}) => {
    const rows = [...new Set([...selected].map((k) => Number(k.split('_')[0])))].sort((a, b) => a - b);
    const cols = [...new Set([...selected].map((k) => Number(k.split('_')[1])))].sort((a, b) => a - b);
    const m = rows.map((r) =>
      cols.map((c) => {
        if (!selected.has(keyOf(r, c))) return '';
        const t = String(COLUMNS[c].v(rowsView[r]));
        return defang && c < 2 ? defangStr(t) : t;
      })
    );
    if (headers && m.length) m.unshift(cols.map((c) => COLUMNS[c].h));
    return m;
  };

  const writeClipboard = async (matrix, okMsg) => {
    if (!matrix.length || !matrix[0].length) {
      showToast('Nothing to copy', 'warning');
      return;
    }
    const tsv = matrix.map((r) => r.map((x) => String(x).replace(/[\t\r\n]+/g, ' ')).join('\t')).join('\n');
    const html = `<table>${matrix
      .map((r) => `<tr>${r.map((x) => `<td>${escHtml(x)}</td>`).join('')}</tr>`)
      .join('')}</table>`;
    try {
      if (navigator.clipboard && window.isSecureContext && window.ClipboardItem) {
        await navigator.clipboard.write([
          new ClipboardItem({
            'text/plain': new Blob([tsv], { type: 'text/plain' }),
            'text/html': new Blob([html], { type: 'text/html' }),
          }),
        ]);
      } else {
        await navigator.clipboard.writeText(tsv);
      }
      showToast(okMsg || 'Copied to clipboard');
    } catch {
      showToast('Copy was blocked by the browser', 'error');
    }
  };

  const copySelected = (opts = {}) => {
    if (!selected.size) {
      showToast('Select cells first (click or drag), or use Copy all', 'warning');
      return;
    }
    writeClipboard(
      buildMatrix(opts),
      `Copied ${selectedRowsCount} row${selectedRowsCount > 1 ? 's' : ''}`
    );
  };

  const copyTargets = () => {
    if (!rowsView.length) return;
    writeClipboard(
      rowsView.map((r) => [String(COLUMNS[0].v(r))]),
      `Copied ${rowsView.length} target${rowsView.length > 1 ? 's' : ''}`
    );
  };

  const copyAll = () => {
    if (!rowsView.length) return;
    writeClipboard(
      [COLUMNS.map((c) => c.h), ...rowsView.map((r) => COLUMNS.map((_, c) => String(COLUMNS[c].v(r))))],
      `Copied ${rowsView.length} row${rowsView.length > 1 ? 's' : ''}`
    );
  };

  const exportData = async (fmt) => {
    if (!filtered.length) {
      showToast('No data to export', 'error');
      return;
    }
    try {
      const res = await apiFetch(`/api/export/${fmt}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ data: filtered.map((r) => ({ ...r, reputation: getVerdict(r) })) }),
      });
      if (res.status === 401) {
        onAuthError();
        return;
      }
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        showToast(err.error || 'Export failed', 'error');
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `shadowtrace_${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.${
        fmt === 'excel' ? 'xlsx' : fmt
      }`;
      a.click();
      URL.revokeObjectURL(url);
      showToast(`Exported as ${fmt.toUpperCase()}`);
    } catch {
      showToast('Export failed', 'error');
    }
  };

  const handleSort = (colIdx) => {
    if (sortCol !== colIdx) {
      setSortCol(colIdx);
      setSortDir(1);
    } else if (sortDir === 1) {
      setSortDir(-1);
    } else {
      setSortCol(-1);
      setSortDir(1);
    }
  };

  const handleTableKeyDown = (e) => {
    const mod = e.ctrlKey || e.metaKey;
    const k = e.key.toLowerCase();
    if (mod && k === 'a') {
      e.preventDefault();
      selectAllRows();
    } else if (mod && k === 'c' && selected.size) {
      e.preventDefault();
      copySelected();
    } else if (e.key === 'Escape') {
      clearSelection();
      setCtxMenu(null);
    } else if (e.key.startsWith('Arrow') && rowsView.length) {
      e.preventDefault();
      const d = { ArrowUp: [-1, 0], ArrowDown: [1, 0], ArrowLeft: [0, -1], ArrowRight: [0, 1] }[e.key];
      const from = active || { r: 0, c: 0 };
      const to = {
        r: Math.min(Math.max(from.r + d[0], 0), rowsView.length - 1),
        c: Math.min(Math.max(from.c + d[1], 0), COLUMNS.length - 1),
      };
      if (e.shiftKey && anchor) {
        setSelected(selectRect(anchor, to));
      } else {
        setSelected(new Set([keyOf(to.r, to.c)]));
        setAnchor(to);
      }
      setActive(to);
    }
  };

  if (!scanning && !results.length) return null;

  return (
    <section className="results-shell">
      <div className="results-card">
        <div className="results-head">
          <div className="rh-title">
            <TrendingUp size={18} />
            <h2>Threat Analysis Dashboard</h2>
          </div>
          <div className="rh-right">
            {!scanning && <span className="count-badge">{results.length} entries analyzed</span>}
            <button
              type="button"
              className={`pill-btn ${filtersOpen ? 'accent' : ''}`}
              onClick={() => setFiltersOpen((o) => !o)}
            >
              <SlidersHorizontal size={13} /> Filters{' '}
              {filtersOpen ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
            </button>
          </div>
        </div>

        {filtersOpen && (
          <div className="filter-panel">
            <div className="quick-filters">
              <span className="qf-label">Quick:</span>
              {['Clean', 'Malicious'].map((v) => (
                <button
                  key={v}
                  type="button"
                  className={`qf-btn ${filters.reputation === v ? 'active' : ''}`}
                  onClick={() => setFilters((f) => ({ ...f, reputation: f.reputation === v ? '' : v }))}
                >
                  {v}
                </button>
              ))}
              <button
                type="button"
                className="qf-btn"
                onClick={() => {
                  setFilters({ search: '', country: '', reputation: '', minScore: '', maxScore: '' });
                  showToast('Filters reset');
                }}
              >
                Reset
              </button>
            </div>

            <div className="filter-grid">
              <div className="filter-field">
                <label>Search</label>
                <input
                  type="text"
                  value={filters.search}
                  onChange={(e) => setFilters((f) => ({ ...f, search: e.target.value }))}
                  placeholder="IP, domain, ISP…"
                />
              </div>
              <div className="filter-field">
                <label>Country</label>
                <select
                  value={filters.country}
                  onChange={(e) => setFilters((f) => ({ ...f, country: e.target.value }))}
                >
                  <option value="">All</option>
                  {countries.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
              </div>
              <div className="filter-field">
                <label>Reputation</label>
                <select
                  value={filters.reputation}
                  onChange={(e) => setFilters((f) => ({ ...f, reputation: e.target.value }))}
                >
                  <option value="">All</option>
                  <option value="Clean">Clean</option>
                  <option value="Malicious">Malicious</option>
                </select>
              </div>
              <div className="filter-field">
                <label>Score Range</label>
                <div className="score-range-inputs">
                  <input
                    type="number"
                    placeholder="Min"
                    value={filters.minScore}
                    onChange={(e) => setFilters((f) => ({ ...f, minScore: e.target.value }))}
                  />
                  <input
                    type="number"
                    placeholder="Max"
                    value={filters.maxScore}
                    onChange={(e) => setFilters((f) => ({ ...f, maxScore: e.target.value }))}
                  />
                </div>
              </div>
            </div>
            <div className="filter-stats">
              {filtered.length} of {results.length} entries shown
            </div>
          </div>
        )}

        <div className="selection-toolbar" ref={toolbarRef}>
          <button type="button" className="btn btn-secondary btn-sm" onClick={selectAllRows}>
            All
          </button>
          <button type="button" className="btn btn-secondary btn-sm" onClick={clearSelection}>
            Clear
          </button>
          <button type="button" className="btn btn-secondary btn-sm hide-sm" onClick={() => selectColumn(0)}>
            Target column
          </button>
          <select
            className="mobile-select-mode"
            value=""
            aria-label="Quick select"
            onChange={(e) => {
              if (e.target.value === 'all') selectAllRows();
              else if (e.target.value === 'target') selectColumn(0);
              else if (e.target.value === 'clear') clearSelection();
            }}
          >
            <option value="">Quick select…</option>
            <option value="all">Select all rows</option>
            <option value="target">Select target column</option>
            <option value="clear">Clear selection</option>
          </select>
          <span className="sel-info">
            {selected.size
              ? `${selected.size} cell${selected.size > 1 ? 's' : ''} · ${selectedRowsCount} row${
                  selectedRowsCount > 1 ? 's' : ''
                } selected`
              : '0 selected'}
          </span>
          <span className="sel-tip">
            <MousePointerClick size={12} /> Drag to select · Ctrl+C to copy
          </span>
        </div>

        <div className="results-table-wrap" ref={boxRef} tabIndex={0} onKeyDown={handleTableKeyDown}>
          {scanning ? (
            <div className="loading-state">
              <div className="spinner" />
              <p>Scanning {scanCount} entries in parallel…</p>
            </div>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  {COLUMNS.map((col, idx) => (
                    <th
                      key={col.h}
                      onClick={() => handleSort(idx)}
                      className={
                        sortCol === idx ? (sortDir === 1 ? 'sorted-asc' : 'sorted-desc') : ''
                      }
                    >
                      {col.h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {!rowsView.length ? (
                  <tr>
                    <td colSpan={7} className="empty-cell">
                      No matching results
                    </td>
                  </tr>
                ) : (
                  rowsView.map((r, ri) => {
                    const v = getVerdict(r);
                    const vs = VERDICT_STYLE[v] || VERDICT_STYLE.Error;
                    const sc = (r.abuse_score ?? -1) >= 0 ? r.abuse_score : -1;
                    const rowSelected = COLUMNS.some((_, ci) => selected.has(keyOf(ri, ci)));
                    const cellProps = (ci) => ({
                      'data-r': ri,
                      'data-c': ci,
                      'data-label': COLUMNS[ci].h,
                      className: `${selected.has(keyOf(ri, ci)) ? 'selected-cell' : ''} ${
                        active?.r === ri && active?.c === ci ? 'active-cell' : ''
                      }`,
                      onMouseDown: (e) => {
                        if (e.button !== 0) return;
                        e.preventDefault();
                        boxRef.current?.focus({ preventScroll: true });
                        setCtxMenu(null);
                        const p = { r: ri, c: ci };
                        const add = e.ctrlKey || e.metaKey;
                        let next;
                        if (e.shiftKey && anchor) {
                          next = selectRect(anchor, p, add ? selected : new Set());
                        } else if (add) {
                          next = new Set(selected);
                          const k = keyOf(ri, ci);
                          if (next.has(k)) next.delete(k);
                          else next.add(k);
                          setAnchor(p);
                        } else {
                          next = new Set([keyOf(ri, ci)]);
                          setAnchor(p);
                        }
                        setSelected(next);
                        setActive(p);
                        draggingRef.current = true;
                        baseSelRef.current = add ? next : new Set();
                      },
                      onMouseEnter: () => {
                        if (!draggingRef.current || !anchor) return;
                        const p = { r: ri, c: ci };
                        setSelected(selectRect(anchor, p, baseSelRef.current));
                        setActive(p);
                      },
                      onDoubleClick: () => selectRow(ri),
                      onContextMenu: (e) => {
                        e.preventDefault();
                        const p = { r: ri, c: ci };
                        if (!selected.has(keyOf(ri, ci))) {
                          setSelected(new Set([keyOf(ri, ci)]));
                          setAnchor(p);
                          setActive(p);
                        }
                        setCtxMenu({
                          x: Math.min(e.clientX, window.innerWidth - 220),
                          y: Math.min(e.clientY, window.innerHeight - 220),
                        });
                      },
                    });

                    return (
                      <tr key={`${r.ip}-${ri}`} className={rowSelected ? 'row-selected' : ''}>
                        <td {...cellProps(0)} className={`mono-cell ${cellProps(0).className}`}>
                          {getTypeIcon(r.type)} {r.ip || r.domain || 'N/A'}
                        </td>
                        <td {...cellProps(1)} style={cleanVal(r.domain) ? { color: '#ff9e68', fontWeight: 500 } : undefined}>
                          {cleanVal(r.domain) || '—'}
                        </td>
                        <td {...cellProps(2)}>
                          {getFlagEmoji(r.country_code)} {r.country_name || 'Unknown'}
                        </td>
                        <td {...cellProps(3)}>{r.isp || 'N/A'}</td>
                        <td {...cellProps(4)}>
                          <span
                            className="status-badge"
                            style={{
                              background: vs.bg,
                              borderColor: vs.border,
                              color: vs.color,
                            }}
                          >
                            {v}
                          </span>
                        </td>
                        <td {...cellProps(5)}>
                          <div className="score-cell">
                            <span>{sc < 0 ? 'N/A' : sc}</span>
                            <div className="score-track">
                              <div
                                className="score-fill"
                                style={{ width: `${Math.max(sc, 0)}%`, background: vs.color }}
                              />
                            </div>
                          </div>
                        </td>
                        <td {...cellProps(6)} className={`mono-cell ${cellProps(6).className}`}>
                          {r.total_reports || 0}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          )}
        </div>

        <div className="summary-strip">
          <div className="stat-box">
            <div className="stat-val" style={{ color: '#34d399' }}>{stats.clean}</div>
            <div className="stat-lbl">Clean</div>
          </div>
          <div className="stat-box">
            <div className="stat-val" style={{ color: '#f87171' }}>{stats.mal}</div>
            <div className="stat-lbl">Malicious</div>
          </div>
          <div className="stat-box">
            <div className="stat-val">{stats.avg}</div>
            <div className="stat-lbl">Avg score</div>
          </div>
          <div className="stat-box">
            <div className="stat-val" style={{ color: '#fca5a5' }}>{stats.err}</div>
            <div className="stat-lbl">Errors</div>
          </div>
        </div>

        <div className="copy-actions" ref={copyBarRef}>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => copySelected()}>
            <Copy size={13} /> Copy selected
          </button>
          <button type="button" className="btn btn-secondary btn-sm" onClick={copyTargets}>
            <List size={13} /> Targets
          </button>
          <button type="button" className="btn btn-secondary btn-sm" onClick={copyAll}>
            <Database size={13} /> Copy all
          </button>
          <div className="spacer" />
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => exportData('csv')}>
            <FileText size={13} /> CSV
          </button>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => exportData('excel')}>
            <FileSpreadsheet size={13} /> Excel
          </button>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => exportData('json')}>
            <Code size={13} /> JSON
          </button>
          <button type="button" className="btn btn-danger btn-sm" onClick={onClearResults}>
            <Trash2 size={13} /> Clear
          </button>
        </div>
      </div>

      {ctxMenu && (
        <div className="ctx-menu" ref={ctxRef} style={{ left: ctxMenu.x, top: ctxMenu.y }}>
          <button type="button" className="ctx-item" onClick={() => { copySelected(); setCtxMenu(null); }}>
            <span>Copy</span><kbd>Ctrl+C</kbd>
          </button>
          <button type="button" className="ctx-item" onClick={() => { copySelected({ headers: true }); setCtxMenu(null); }}>
            <span>Copy with headers</span><kbd />
          </button>
          <button type="button" className="ctx-item" onClick={() => { copySelected({ defang: true }); setCtxMenu(null); }}>
            <span>Copy defanged (hxxp, [.])</span><kbd />
          </button>
          <div className="ctx-sep" />
          <button type="button" className="ctx-item" onClick={() => { if (active) selectRow(active.r); setCtxMenu(null); }}>
            <span>Select row</span><kbd>Double-click</kbd>
          </button>
          <button type="button" className="ctx-item" onClick={() => { if (active) selectColumn(active.c); setCtxMenu(null); }}>
            <span>Select column</span><kbd />
          </button>
          <button type="button" className="ctx-item" onClick={() => { selectAllRows(); setCtxMenu(null); }}>
            <span>Select all</span><kbd>Ctrl+A</kbd>
          </button>
        </div>
      )}

      {selected.size > 0 && (
        <div className="mobile-bar" ref={mobileBarRef}>
          <span className="mb-count">
            {selectedRowsCount} row{selectedRowsCount > 1 ? 's' : ''} selected
          </span>
          <button type="button" className="btn btn-secondary btn-sm" onClick={clearSelection}>
            Clear
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={() => copySelected()}>
            <Copy size={13} /> Copy
          </button>
        </div>
      )}
    </section>
  );
}
