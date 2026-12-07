import React, { useEffect, useRef, useState } from 'react';
import { Scan, X } from 'lucide-react';
import { extractBoxIndicators } from '../lib/api.js';

function rectsIntersect(a, b) {
  return !(a.right < b.left || a.left > b.right || a.bottom < b.top || a.top > b.bottom);
}

function readDomTextInRect(boxRect) {
  const chunks = [];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode(node) {
      if (!node.nodeValue || !node.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
      const el = node.parentElement;
      if (!el || el.closest('.box-select-overlay')) return NodeFilter.FILTER_REJECT;
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
        return NodeFilter.FILTER_REJECT;
      }
      return NodeFilter.FILTER_ACCEPT;
    },
  });

  const range = document.createRange();
  let node;
  while ((node = walker.nextNode())) {
    range.selectNodeContents(node);
    const nodeRect = range.getBoundingClientRect();
    if (!nodeRect.width && !nodeRect.height) continue;
    if (!rectsIntersect(nodeRect, boxRect)) continue;

    const text = node.nodeValue;
    const tokenRe = /\S+/g;
    let m;
    while ((m = tokenRe.exec(text)) !== null) {
      range.setStart(node, m.index);
      range.setEnd(node, m.index + m[0].length);
      const clientRects = range.getClientRects();
      let hit = false;
      for (const cr of clientRects) {
        if (rectsIntersect(cr, boxRect)) {
          hit = true;
          break;
        }
      }
      if (hit) chunks.push(m[0]);
    }
  }

  for (const field of document.querySelectorAll('input, textarea')) {
    if (field.closest('.box-select-overlay')) continue;
    const r = field.getBoundingClientRect();
    if (r.width > 0 && r.height > 0 && rectsIntersect(r, boxRect) && field.value) {
      chunks.push(field.value);
    }
  }

  let hasVisualOnlyMedia = false;
  if (!chunks.length) {
    for (const media of document.querySelectorAll('img, canvas, svg')) {
      if (media.closest('.box-select-overlay')) continue;
      const r = media.getBoundingClientRect();
      if (r.width > 0 && r.height > 0 && rectsIntersect(r, boxRect)) {
        hasVisualOnlyMedia = true;
        const alt = media.getAttribute('alt') || media.getAttribute('aria-label') || media.getAttribute('title');
        if (alt) chunks.push(alt);
      }
    }
  }

  return { text: chunks.join(' '), hasVisualOnlyMedia };
}

export default function BoxSelectOverlay({ open, boxHotkey, onCancel, onExtracted, showToast }) {
  const [drag, setDrag] = useState(null); // { startX, startY, curX, curY }
  const dragRef = useRef(null);

  useEffect(() => {
    if (!open) {
      setDrag(null);
      dragRef.current = null;
      return;
    }
    const onKeyDown = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        onCancel();
      }
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [open, onCancel]);

  if (!open) return null;

  const rect = drag
    ? {
        left: Math.min(drag.startX, drag.curX),
        top: Math.min(drag.startY, drag.curY),
        right: Math.max(drag.startX, drag.curX),
        bottom: Math.max(drag.startY, drag.curY),
        width: Math.abs(drag.curX - drag.startX),
        height: Math.abs(drag.curY - drag.startY),
      }
    : null;

  const finishSelection = (box) => {
    setDrag(null);
    dragRef.current = null;
    if (!box || box.width < 8 || box.height < 8) return;

    const { text, hasVisualOnlyMedia } = readDomTextInRect(box);
    const extracted = extractBoxIndicators(text);
    if (!extracted.length) {
      showToast(
        hasVisualOnlyMedia
          ? `No page text found in box. Use desktop Box Select (${boxHotkey || 'Ctrl+Alt+B'}) with the local helper for OCR over images.`
          : 'No IPs, URLs, domains, or hashes detected inside the selected box.',
        'warning'
      );
      onCancel();
      return;
    }
    onExtracted(extracted);
  };

  return (
    <div
      className="box-select-overlay"
      onMouseDown={(e) => {
        if (e.button === 2) {
          e.preventDefault();
          onCancel();
          return;
        }
        if (e.button !== 0) return;
        const next = { startX: e.clientX, startY: e.clientY, curX: e.clientX, curY: e.clientY };
        dragRef.current = next;
        setDrag(next);
      }}
      onMouseMove={(e) => {
        if (!dragRef.current) return;
        const next = { ...dragRef.current, curX: e.clientX, curY: e.clientY };
        dragRef.current = next;
        setDrag(next);
      }}
      onMouseUp={(e) => {
        if (!dragRef.current) return;
        const d = dragRef.current;
        const box = {
          left: Math.min(d.startX, e.clientX),
          top: Math.min(d.startY, e.clientY),
          right: Math.max(d.startX, e.clientX),
          bottom: Math.max(d.startY, e.clientY),
          width: Math.abs(e.clientX - d.startX),
          height: Math.abs(e.clientY - d.startY),
        };
        finishSelection(box);
      }}
      onContextMenu={(e) => {
        e.preventDefault();
        onCancel();
      }}
    >
      <div className="box-select-banner" onMouseDown={(e) => e.stopPropagation()}>
        <Scan size={15} />
        <span>Drag a box over any indicators on screen · Press <kbd>Esc</kbd> to cancel</span>
        <button type="button" className="box-cancel-btn" onClick={onCancel} aria-label="Cancel Box Select">
          <X size={13} /> Cancel
        </button>
      </div>

      {rect && rect.width > 2 && rect.height > 2 && (
        <div
          className="box-select-rect"
          style={{
            left: rect.left,
            top: rect.top,
            width: rect.width,
            height: rect.height,
          }}
        >
          <span className="box-select-dims">
            {Math.round(rect.width)} × {Math.round(rect.height)}
          </span>
        </div>
      )}
    </div>
  );
}
