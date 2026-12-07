/* Toasts, confirmation dialogs, generic modal and slide-over drawer. */
import { el } from './dom.js';
import { icon } from '../icons.js';
import { openLayer, closeLayer } from './motion.js';
import { t } from './store.js';

let stack = null;
const TONE_ICON = { ok: 'circle-check', warn: 'triangle-alert', err: 'circle-x', info: 'info' };

export function toast(message, tone = 'info', { timeout = 4200 } = {}) {
  if (!stack) {
    stack = el('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' });
    document.body.appendChild(stack);
  }
  const close = el('button', { type: 'button', class: 'icon-btn sm', 'aria-label': t('action.dismiss') }, icon('x', { size: 14 }));
  const node = el('div', { class: `toast ${tone}` }, icon(TONE_ICON[tone] || 'info', { size: 16 }), el('div', null, message), close);
  stack.appendChild(node);
  requestAnimationFrame(() => node.classList.add('show'));
  const remove = () => {
    node.classList.remove('show');
    setTimeout(() => node.remove(), 220);
  };
  close.addEventListener('click', remove);
  if (timeout) setTimeout(remove, timeout);
  while (stack.children.length > 4) stack.firstChild.remove();
  return remove;
}

/* ------------------------------------------------------------ layer stack */
const openLayers = [];
function trapKeys(event) {
  const top = openLayers[openLayers.length - 1];
  if (!top) return;
  if (event.key === 'Escape') {
    event.preventDefault();
    top.close();
  } else if (event.key === 'Tab') {
    const focusables = Array.from(top.node.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])')).filter((n) => !n.disabled && n.offsetParent !== null);
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }
}
document.addEventListener('keydown', trapKeys, true);

export function hasOpenLayer() {
  return openLayers.length > 0;
}

/** Mount an overlay + panel pair. Returns { node, close }. */
export function mountLayer(panel, { onClose, focus } = {}) {
  const overlay = el('div', { class: 'overlay', hidden: true });
  const returnFocus = document.activeElement;
  document.body.append(overlay, panel);
  panel.hidden = true;
  const entry = {
    node: panel,
    close: () => {
      const idx = openLayers.indexOf(entry);
      if (idx >= 0) openLayers.splice(idx, 1);
      closeLayer(overlay, () => overlay.remove());
      closeLayer(panel, () => panel.remove());
      if (returnFocus && returnFocus.focus) returnFocus.focus();
      if (onClose) onClose();
    },
  };
  overlay.addEventListener('click', entry.close);
  openLayers.push(entry);
  openLayer(overlay);
  openLayer(panel);
  requestAnimationFrame(() => {
    const target = focus || panel.querySelector('[autofocus], input, button');
    if (target) target.focus();
  });
  return entry;
}

export function modal({ title, body, actions = [], narrow = true, onClose }) {
  const closeBtn = el('button', { type: 'button', class: 'icon-btn sm', 'aria-label': t('action.close') }, icon('x', { size: 14 }));
  const panel = el(
    'div',
    { class: `pop center ${narrow ? 'narrow' : ''}`.trim(), role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
    el('div', { class: 'pop-head' }, el('h3', null, title), closeBtn),
    el('div', { class: 'pop-body' }, body),
    actions.length ? el('div', { class: 'pop-foot' }, actions) : null
  );
  const layer = mountLayer(panel, { onClose });
  closeBtn.addEventListener('click', layer.close);
  return layer;
}

/** Promise<boolean> confirmation with explicit verb buttons. */
export function confirmDialog({ title, message, confirmLabel, danger = false, note }) {
  return new Promise((resolve) => {
    let decided = false;
    const finish = (value) => {
      if (decided) return;
      decided = true;
      resolve(value);
    };
    const cancel = el('button', { type: 'button', class: 'btn' }, t('action.cancel'));
    const ok = el('button', { type: 'button', class: `btn ${danger ? 'btn-danger' : 'btn-primary'}`, autofocus: true }, confirmLabel || t('action.confirm'));
    const layer = modal({
      title,
      body: [el('p', null, message), note ? el('div', { class: 'notice info' }, icon('shield-check', { size: 16 }), el('div', null, note)) : null],
      actions: [cancel, ok],
      onClose: () => finish(false),
    });
    cancel.addEventListener('click', () => layer.close());
    ok.addEventListener('click', () => {
      finish(true);
      layer.close();
    });
  });
}

export function drawer({ title, body, actions, onClose }) {
  const closeBtn = el('button', { type: 'button', class: 'icon-btn', 'aria-label': t('action.close') }, icon('x', { size: 16 }));
  const bodyNode = el('div', { class: 'drawer-body' }, body);
  const panel = el(
    'aside',
    { class: 'drawer', role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
    el('div', { class: 'drawer-head' }, el('h3', null, title), actions || null, closeBtn),
    bodyNode
  );
  const layer = mountLayer(panel, { onClose, focus: closeBtn });
  closeBtn.addEventListener('click', layer.close);
  layer.body = bodyNode;
  return layer;
}
