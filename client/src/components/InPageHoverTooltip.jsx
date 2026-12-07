import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { Check, Copy, X } from 'lucide-react';
import { apiFetch, detectTarget, formatBoxVerdict, getFlagEmoji, getTypeIcon, refang } from '../lib/api.js';
import { formatShortcutFromEvent } from './HotkeyRecorder.jsx';

const HOVER_DELAY_MS = 300;
const CLOSE_GRACE_MS = 180;
const CACHE_TTL_MS = 10 * 60 * 1000;

export function extractTokenFromTextAtOffset(text, offset) {
  if (!text) return null;
  let start = Math.max(0, Math.min(offset, text.length));
  let end = start;
  while (start > 0 && !/[\s,;'"<>()\\]/.test(text[start - 1])) start--;
  while (end < text.length && !/[\s,;'"<>()\\]/.test(text[end])) end++;
  const rawToken = text.slice(start, end).trim();
  if (!rawToken || rawToken.length > 512) return null;
  const cleaned = refang(rawToken).replace(/^["'<(\[]+|["'>)\]]+$/g, '').replace(/[.,:;!?]+$/, '');
  const ttype = detectTarget(cleaned);
  if (ttype === 'invalid') return null;
  return { target: cleaned, type: ttype, start, end };
}

function getIndicatorAtPoint(x, y) {
  const el = document.elementFromPoint(x, y);
  if (!el) return null;
  if (el.closest('input, textarea, select, .hover-tooltip, .modal-overlay, .box-select-overlay')) {
    return null;
  }

  // Explicit data-ioc element (e.g. sample chips in Test it area)
  const iocChip = el.closest('[data-ioc]');
  if (iocChip) {
    const raw = iocChip.getAttribute('data-ioc') || iocChip.textContent || '';
    const cleaned = refang(raw.trim()).replace(/^["'<(\[]+|["'>)\]]+$/g, '').replace(/[.,:;!?]+$/, '');
    const ttype = detectTarget(cleaned);
    if (ttype !== 'invalid') {
      return { target: cleaned, type: ttype, rect: iocChip.getBoundingClientRect() };
    }
  }

  let range = null;
  if (document.caretRangeFromPoint) {
    range = document.caretRangeFromPoint(x, y);
  } else if (document.caretPositionFromPoint) {
    const pos = document.caretPositionFromPoint(x, y);
    if (pos) {
      range = document.createRange();
      range.setStart(pos.offsetNode, pos.offset);
      range.setEnd(pos.offsetNode, pos.offset);
    }
  }
  if (!range || range.startContainer.nodeType !== Node.TEXT_NODE) return null;

  const textNode = range.startContainer;
  const hit = extractTokenFromTextAtOffset(textNode.textContent || '', range.startOffset);
  if (!hit) return null;

  const tokenRange = document.createRange();
  tokenRange.setStart(textNode, hit.start);
  tokenRange.setEnd(textNode, hit.end);
  const rect = tokenRange.getBoundingClientRect();
  if (
    rect.width > 0 &&
    rect.height > 0 &&
    (x < rect.left - 8 || x > rect.right + 8 || y < rect.top - 6 || y > rect.bottom + 6)
  ) {
    return null;
  }
  return { target: hit.target, type: hit.type, rect };
}

const VERDICT_META = {
  malicious: { label: 'Malicious', color: '#ef4444', bg: 'rgba(239, 68, 68, 0.16)', border: 'rgba(239, 68, 68, 0.42)' },
  suspicious: { label: 'Suspicious', color: '#f59e0b', bg: 'rgba(245, 158, 11, 0.16)', border: 'rgba(245, 158, 11, 0.42)' },
  clean: { label: 'Clean', color: '#10b981', bg: 'rgba(16, 185, 129, 0.16)', border: 'rgba(16, 185, 129, 0.40)' },
  unknown: { label: 'Unknown', color: '#9ca3af', bg: 'rgba(156, 163, 175, 0.16)', border: 'rgba(156, 163, 175, 0.36)' },
};

function pointInRect(x, y, rect, pad = 0) {
  if (!rect) return false;
  return x >= rect.left - pad && x <= rect.right + pad && y >= rect.top - pad && y <= rect.bottom + pad;
}

export default function InPageHoverTooltip({ active, checkMode, hoverHotkey }) {
  const [tip, setTip] = useState(null); // { anchorX, anchorY, target, type, indicatorRect, loading, data, error }
  const [pos, setPos] = useState({ left: 12, top: 12 });
  const [copied, setCopied] = useState(false);

  const tipRef = useRef(null);
  const tipStateRef = useRef(null);
  const mouseRef = useRef({ x: 0, y: 0 });
  const insidePopupRef = useRef(false);
  const dwellTimerRef = useRef(null);
  const closeTimerRef = useRef(null);
  const abortRef = useRef(null);
  const reqIdRef = useRef(0);
  const cacheRef = useRef(new Map());

  tipStateRef.current = tip;

  const cancelPendingLookup = useCallback(() => {
    clearTimeout(dwellTimerRef.current);
    dwellTimerRef.current = null;
    if (abortRef.current) {
      abortRef.current.abort();
      abortRef.current = null;
    }
  }, []);

  const closeTip = useCallback(() => {
    clearTimeout(closeTimerRef.current);
    closeTimerRef.current = null;
    cancelPendingLookup();
    reqIdRef.current += 1;
    insidePopupRef.current = false;
    setTip(null);
  }, [cancelPendingLookup]);

  const scheduleClose = useCallback(() => {
    if (closeTimerRef.current) return;
    closeTimerRef.current = setTimeout(() => {
      closeTimerRef.current = null;
      if (insidePopupRef.current) return;
      const cur = tipStateRef.current;
      if (!cur) return;
      const { x, y } = mouseRef.current;
      const popupRect = tipRef.current?.getBoundingClientRect();
      if (pointInRect(x, y, popupRect, 6) || pointInRect(x, y, cur.indicatorRect, 6)) {
        return;
      }
      closeTip();
    }, CLOSE_GRACE_MS);
  }, [closeTip]);

  const runLookup = useCallback(
    async (x, y, hit) => {
      clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
      if (abortRef.current) {
        abortRef.current.abort();
        abortRef.current = null;
      }

      const cacheKey = `${hit.type}:${hit.target.toLowerCase()}`;
      const cached = cacheRef.current.get(cacheKey);
      if (cached && Date.now() - cached.ts < CACHE_TTL_MS) {
        reqIdRef.current += 1;
        setCopied(false);
        setTip({
          anchorX: x,
          anchorY: y,
          target: hit.target,
          type: hit.type,
          indicatorRect: hit.rect,
          loading: false,
          data: cached.data,
          error: null,
        });
        return;
      }

      const reqId = ++reqIdRef.current;
      const controller = new AbortController();
      abortRef.current = controller;
      setCopied(false);
      setTip({
        anchorX: x,
        anchorY: y,
        target: hit.target,
        type: hit.type,
        indicatorRect: hit.rect,
        loading: true,
        data: null,
        error: null,
      });

      try {
        const res = await apiFetch('/api/check', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ target: hit.target }),
          signal: controller.signal,
        });
        const data = await res.json().catch(() => null);
        if (controller.signal.aborted || reqId !== reqIdRef.current) return;
        if (!res.ok || !data) {
          setTip((prev) =>
            prev && prev.target === hit.target ? { ...prev, loading: false, error: data?.error || 'Lookup failed' } : prev
          );
          return;
        }
        cacheRef.current.set(cacheKey, { data, ts: Date.now() });
        setTip((prev) => (prev && prev.target === hit.target ? { ...prev, loading: false, data } : prev));
      } catch (err) {
        if (err?.name === 'AbortError' || controller.signal.aborted || reqId !== reqIdRef.current) return;
        setTip((prev) =>
          prev && prev.target === hit.target ? { ...prev, loading: false, error: 'Network error' } : prev
        );
      }
    },
    []
  );

  // Clamp & flip popup so it never goes off screen
  useLayoutEffect(() => {
    if (!tip || !tipRef.current) return;
    const rect = tipRef.current.getBoundingClientRect();
    const pad = 10;
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    let left = tip.anchorX + 14;
    let top = tip.anchorY + 14;

    if (left + rect.width > vw - pad) {
      left = tip.anchorX - rect.width - 14;
    }
    if (top + rect.height > vh - pad) {
      top = tip.anchorY - rect.height - 14;
    }

    left = Math.max(pad, Math.min(left, vw - rect.width - pad));
    top = Math.max(pad, Math.min(top, vh - rect.height - pad));
    setPos({ left, top });
  }, [tip]);

  useEffect(() => {
    if (!active || checkMode === 'box') {
      closeTip();
      return;
    }

    const onMouseMove = (e) => {
      const x = e.clientX;
      const y = e.clientY;
      mouseRef.current = { x, y };

      const popupRect = tipRef.current?.getBoundingClientRect();
      if (insidePopupRef.current || pointInRect(x, y, popupRect, 4)) {
        clearTimeout(closeTimerRef.current);
        closeTimerRef.current = null;
        clearTimeout(dwellTimerRef.current);
        dwellTimerRef.current = null;
        return;
      }

      const hit = getIndicatorAtPoint(x, y);
      const current = tipStateRef.current;

      if (!hit) {
        clearTimeout(dwellTimerRef.current);
        dwellTimerRef.current = null;
        if (current) scheduleClose();
        return;
      }

      // Cursor is over the exact same indicator currently displayed
      if (current && current.target === hit.target) {
        clearTimeout(closeTimerRef.current);
        closeTimerRef.current = null;
        return;
      }

      // Cursor moved onto a NEW indicator: cancel any old dwell/close/in-flight request
      clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
      if (checkMode !== 'auto') {
        if (current) scheduleClose();
        return;
      }

      clearTimeout(dwellTimerRef.current);
      if (abortRef.current) {
        abortRef.current.abort();
        abortRef.current = null;
      }

      dwellTimerRef.current = setTimeout(() => {
        dwellTimerRef.current = null;
        const cur = mouseRef.current;
        if (insidePopupRef.current) return;
        const confirmHit = getIndicatorAtPoint(cur.x, cur.y);
        if (!confirmHit || confirmHit.target !== hit.target) return;
        runLookup(cur.x, cur.y, confirmHit);
      }, HOVER_DELAY_MS);
    };

    const onPointerMove = (e) => {
      mouseRef.current = { x: e.clientX, y: e.clientY };
    };

    const onKeyDown = (e) => {
      if (e.key === 'Escape') {
        closeTip();
        return;
      }
      if (checkMode !== 'hotkey') return;
      if (document.querySelector('.hk-capture-btn.recording')) return;
      const combo = formatShortcutFromEvent(e);
      if (!combo || combo.toLowerCase() !== String(hoverHotkey || '').toLowerCase()) return;
      const cur = mouseRef.current;
      const hit = getIndicatorAtPoint(cur.x, cur.y);
      if (!hit) return;
      e.preventDefault();
      e.stopPropagation();
      runLookup(cur.x, cur.y, hit);
    };

    window.addEventListener('mousemove', onMouseMove, true);
    window.addEventListener('pointermove', onPointerMove, true);
    window.addEventListener('keydown', onKeyDown, true);
    return () => {
      window.removeEventListener('mousemove', onMouseMove, true);
      window.removeEventListener('pointermove', onPointerMove, true);
      window.removeEventListener('keydown', onKeyDown, true);
      clearTimeout(dwellTimerRef.current);
      clearTimeout(closeTimerRef.current);
    };
  }, [active, checkMode, hoverHotkey, closeTip, runLookup, scheduleClose]);

  if (!tip) return null;

  const verdictKey = tip.data ? formatBoxVerdict(tip.data) : 'unknown';
  const badge = VERDICT_META[verdictKey] || VERDICT_META.unknown;

  const copyTarget = async () => {
    try {
      await navigator.clipboard.writeText(tip.target);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {}
  };

  return (
    <div
      ref={tipRef}
      className="hover-tooltip"
      style={{ left: pos.left, top: pos.top }}
      role="status"
      onMouseEnter={() => {
        insidePopupRef.current = true;
        clearTimeout(closeTimerRef.current);
        closeTimerRef.current = null;
      }}
      onMouseLeave={() => {
        insidePopupRef.current = false;
        scheduleClose();
      }}
    >
      <div className="ht-head">
        <span className="ht-brand">SHADOWTRACE · {(tip.type || 'IOC').toUpperCase()}</span>
        <button type="button" className="ht-close" onClick={closeTip} aria-label="Close">
          <X size={13} />
        </button>
      </div>
      <div className="ht-target-row">
        <div className="ht-target">
          {getTypeIcon(tip.type)} {tip.target}
        </div>
        <button type="button" className="ht-copy-btn" onClick={copyTarget} title="Copy indicator">
          {copied ? <Check size={12} /> : <Copy size={12} />}
          <span>{copied ? 'Copied' : 'Copy'}</span>
        </button>
      </div>
      {tip.loading ? (
        <div className="ht-loading">
          <span className="ht-spinner" /> Checking reputation…
        </div>
      ) : tip.error ? (
        <div className="ht-err">{tip.error}</div>
      ) : tip.data ? (
        <div className="ht-body">
          <div className="ht-verdict-row">
            <span
              className="ht-verdict"
              style={{ color: badge.color, background: badge.bg, borderColor: badge.border }}
            >
              {badge.label}
            </span>
            <span className="ht-score">
              {(tip.data.abuse_score ?? -1) >= 0 ? `Score: ${tip.data.abuse_score}/100` : 'Score: N/A'}
            </span>
          </div>
          <div className="ht-meta">
            <div><span>Source:</span> {tip.data.source || 'None'}</div>
            {tip.data.domain && tip.data.domain !== 'Unknown' && (
              <div><span>Detail:</span> {tip.data.domain}</div>
            )}
            {tip.data.country_name && tip.data.country_name !== 'Unknown' && (
              <div><span>Country:</span> {getFlagEmoji(tip.data.country_code)} {tip.data.country_name}</div>
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
