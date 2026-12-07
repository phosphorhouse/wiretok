/* Shared UI building blocks: segmented controls, switches, badges, gauges, tooltips. */
import { el } from './dom.js';
import { icon } from '../icons.js';
import { slideIndicator } from './motion.js';
import { t } from './store.js';

/* ------------------------------------------------------- segmented control */
const segRegistry = new Set();
let segObserver = null;

export function segmented({ id, options, value, onChange, label, iconOnly = false, testId }) {
  const ind = el('span', { class: 'seg-ind', 'aria-hidden': 'true' });
  const root = el('div', { class: 'seg', id, role: 'group', 'aria-label': label, 'data-testid': testId || id }, ind);
  const buttons = options.map((opt) => {
    const btn = el(
      'button',
      {
        type: 'button',
        class: 'seg-btn' + (iconOnly ? ' icon-only' : ''),
        'aria-pressed': 'false',
        'aria-label': opt.aria || (iconOnly ? opt.label : undefined),
        title: opt.title || (iconOnly ? opt.label : undefined),
        dataset: { value: opt.value },
        onclick: () => {
          if (root.value === opt.value) return;
          root.set(opt.value);
          if (onChange) onChange(opt.value, btn);
        },
      },
      opt.icon ? icon(opt.icon, { size: 14 }) : null,
      iconOnly ? null : opt.label
    );
    root.appendChild(btn);
    return btn;
  });
  root.set = (next) => {
    root.value = next;
    let active = null;
    for (const b of buttons) {
      const on = b.dataset.value === String(next);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
      if (on) active = b;
    }
    if (active) requestAnimationFrame(() => slideIndicator(ind, active));
    else ind.style.opacity = '0';
  };
  root.relayout = () => {
    const active = buttons.find((b) => b.getAttribute('aria-pressed') === 'true');
    if (active) slideIndicator(ind, active);
  };
  root.setLabels = (labels) => {
    buttons.forEach((b, i) => {
      if (iconOnly) {
        b.setAttribute('aria-label', labels[i]);
        b.title = labels[i];
      } else {
        const textNode = Array.from(b.childNodes).find((n) => n.nodeType === Node.TEXT_NODE);
        if (textNode) textNode.textContent = labels[i];
      }
    });
    root.relayout();
  };
  root.set(value);
  segRegistry.add(root);
  if (!segObserver && typeof ResizeObserver !== 'undefined') {
    segObserver = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const s = entry.target;
        if (s.isConnected && typeof s.relayout === 'function') s.relayout();
        else if (s.dataset.mounted) {
          segRegistry.delete(s);
          segObserver.unobserve(s);
        }
        if (s.isConnected) s.dataset.mounted = '1';
      }
    });
  }
  if (segObserver) segObserver.observe(root);
  return root;
}

export function relayoutSegments() {
  for (const s of segRegistry) if (s.isConnected) s.relayout();
}

/* ----------------------------------------------------------------- switch */
export function toggleSwitch({ checked = false, onChange, label, lg = false, id, disabled = false }) {
  const sw = el('button', {
    type: 'button',
    role: 'switch',
    id,
    class: 'switch' + (lg ? ' lg' : ''),
    'aria-checked': checked ? 'true' : 'false',
    'aria-label': label,
    disabled,
    onclick: () => {
      const next = sw.getAttribute('aria-checked') !== 'true';
      sw.setAttribute('aria-checked', next ? 'true' : 'false');
      if (onChange) onChange(next, sw);
    },
  });
  sw.set = (v) => sw.setAttribute('aria-checked', v ? 'true' : 'false');
  return sw;
}

export function toggleRow(labelText, opts) {
  const sw = toggleSwitch({ ...opts, label: labelText });
  const row = el('label', { class: 'toggle-row' }, sw, el('span', null, labelText));
  row.addEventListener('click', (e) => {
    if (e.target !== sw) {
      e.preventDefault();
      sw.click();
    }
  });
  row.sw = sw;
  return row;
}

/* ------------------------------------------------------------- primitives */
export function badge(text, tone = '', { iconName, title, cls = '' } = {}) {
  return el(
    'span',
    { class: `badge ${tone} ${cls}`.trim(), title },
    iconName ? icon(iconName, { size: 12 }) : null,
    el('span', null, text)
  );
}

export function button(label, { iconName, variant = '', onClick, title, size = '', id, disabled, testId } = {}) {
  return el(
    'button',
    {
      type: 'button',
      class: `btn ${variant ? 'btn-' + variant : ''} ${size ? 'btn-' + size : ''}`.trim(),
      onclick: onClick,
      title,
      id,
      disabled,
      'data-testid': testId,
    },
    iconName ? icon(iconName, { size: 14 }) : null,
    label ? el('span', null, label) : null
  );
}

export function iconButton(iconName, label, { onClick, pressed, id, size = 16, cls = '', testId } = {}) {
  return el(
    'button',
    {
      type: 'button',
      class: `icon-btn ${cls}`.trim(),
      'aria-label': label,
      title: label,
      'aria-pressed': pressed === undefined ? undefined : pressed ? 'true' : 'false',
      id,
      'data-testid': testId,
      onclick: onClick,
    },
    icon(iconName, { size })
  );
}

export function bar(pct, tone = '') {
  const fill = el('i');
  const node = el('div', { class: `bar ${tone}`.trim(), role: 'presentation' }, fill);
  setBar(node, pct, tone);
  return node;
}

export function setBar(node, pct, tone) {
  const p = Math.max(0, Math.min(1, (Number(pct) || 0) / 100));
  node.style.setProperty('--p', p.toFixed(4));
  if (tone !== undefined) node.className = `bar ${tone}`.trim();
}

export function card({ title, sub, actions, cls = '', id, body = [], headExtra, testId }) {
  return el(
    'section',
    { class: `card ${cls}`.trim(), id, 'data-testid': testId },
    title || actions
      ? el(
          'header',
          { class: 'card-head' },
          title ? el('h2', { class: 'card-title' }, title) : null,
          sub ? el('span', { class: 'card-sub' }, sub) : null,
          headExtra || null,
          actions ? el('div', { class: 'card-actions' }, actions) : null
        )
      : null,
    body
  );
}

export function emptyState(text, { withArt = false, action } = {}) {
  return el(
    'div',
    { class: 'empty' },
    withArt ? el('img', { src: '/assets/empty-telemetry.webp', alt: '', width: '112', height: '112', loading: 'lazy', decoding: 'async' }) : null,
    el('p', null, text),
    action || null
  );
}

export function skeletonLines(n = 3) {
  return el(
    'div',
    { class: 'stack', 'aria-busy': 'true' },
    Array.from({ length: n }, (_, i) => el('div', { class: 'skeleton', style: { height: '14px', width: `${90 - i * 15}%` } }))
  );
}

/* -------------------------------------------------------------- tooltip */
let tipNode = null;
export function showTip(x, y, ...content) {
  if (!tipNode) {
    tipNode = el('div', { class: 'tip', role: 'tooltip' });
    document.body.appendChild(tipNode);
  }
  tipNode.replaceChildren(...content.flat().map((c) => (c instanceof Node ? c : document.createTextNode(String(c)))));
  const rect = tipNode.getBoundingClientRect();
  const left = Math.min(window.innerWidth - rect.width - 8, Math.max(8, x + 12));
  const top = y - rect.height - 12 < 8 ? y + 16 : y - rect.height - 12;
  tipNode.style.setProperty('--tx', `${Math.round(left)}px`);
  tipNode.style.setProperty('--ty', `${Math.round(top)}px`);
  tipNode.classList.add('show');
}
export function hideTip() {
  if (tipNode) tipNode.classList.remove('show');
}
export function attachTip(node, build) {
  node.addEventListener('pointerenter', (e) => showTip(e.clientX, e.clientY, build()));
  node.addEventListener('pointermove', (e) => showTip(e.clientX, e.clientY, build()));
  node.addEventListener('pointerleave', hideTip);
  node.addEventListener('focus', () => {
    const r = node.getBoundingClientRect();
    showTip(r.left, r.top, build());
  });
  node.addEventListener('blur', hideTip);
}

/* -------------------------------------------------- tier confidence badge */
export function confidenceBadge(confidence, source) {
  const c = String(confidence || '').toLowerCase();
  const kind = !c || c === 'unknown' ? null : c === 'manual' || c === 'user' ? 'manual' : c === 'high' || c === 'detected' ? 'detected' : 'inferred';
  if (!kind) return null;
  const tone = kind === 'detected' ? 'accent' : kind === 'manual' ? 'cyan' : 'amber';
  const node = badge(t('tier.' + kind), tone, { iconName: kind === 'manual' ? 'pencil' : kind === 'detected' ? 'shield-check' : 'scan-line' });
  node.tabIndex = 0;
  attachTip(node, () => [
    el('div', null, t('tier.' + kind + '.tip')),
    source ? el('div', { class: 't-3 mt-8' }, t('tier.signal'), ': ', el('b', null, String(source))) : null,
  ]);
  return node;
}

export function kvList(entries) {
  return el(
    'dl',
    { class: 'kv' },
    entries.filter(Boolean).flatMap(([k, v, cls]) => [el('dt', null, k), el('dd', { class: cls }, v === undefined || v === null || v === '' ? '--' : v)])
  );
}
