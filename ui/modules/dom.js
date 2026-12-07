/* Tiny DOM builder. Everything goes through createElement / textContent, never HTML strings. */
const SVG_NS = 'http://www.w3.org/2000/svg';

const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function applyProps(node, props) {
  if (!props) return;
  for (const [key, value] of Object.entries(props)) {
    if (UNSAFE_KEYS.has(key)) continue;
    if (value === undefined || value === null || value === false) continue;
    if (key === 'class' || key === 'className') node.setAttribute('class', String(value));
    else if (key === 'text') node.textContent = String(value);
    else if (key === 'style' && typeof value === 'object') {
      for (const [prop, v] of Object.entries(value)) {
        if (UNSAFE_KEYS.has(prop) || prop === '__proto__' || prop === 'constructor' || prop === 'prototype') continue;
        if (v === undefined || v === null) continue;
        if (prop.startsWith('--')) node.style.setProperty(prop, String(v));
        else node.style.setProperty(prop.replace(/[A-Z]/g, (m) => '-' + m.toLowerCase()), String(v));
      }
    } else if (key === 'dataset' && typeof value === 'object') {
      for (const [d, v] of Object.entries(value)) {
        if (UNSAFE_KEYS.has(d) || d === '__proto__' || d === 'constructor' || d === 'prototype') continue;
        if (v !== undefined && v !== null) node.setAttribute('data-' + d.replace(/[A-Z]/g, (m) => '-' + m.toLowerCase()), String(v));
      }
    } else if (key.startsWith('on') && typeof value === 'function') {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key === 'value' && 'value' in node) node.value = value;
    else if (key === 'checked' && 'checked' in node) node.checked = Boolean(value);
    else if (value === true) node.setAttribute(key, '');
    else node.setAttribute(key, String(value));
  }
}

function append(node, children) {
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false || child === '') continue;
    node.appendChild(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

/** el('div', { class: 'card' }, child, 'text') */
export function el(tag, props, ...children) {
  const node = document.createElement(tag);
  if (props instanceof Node || typeof props !== 'object' || Array.isArray(props)) {
    return append(node, [props, ...children]);
  }
  applyProps(node, props);
  return append(node, children);
}

export function svg(tag, attrs, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const [key, value] of Object.entries(attrs)) {
      if (value === undefined || value === null || value === false) continue;
      if (key.startsWith('on') && typeof value === 'function') node.addEventListener(key.slice(2).toLowerCase(), value);
      else if (key === 'text') node.textContent = String(value);
      else node.setAttribute(key, String(value));
    }
  }
  return append(node, children);
}

export function clear(node) {
  while (node && node.firstChild) node.removeChild(node.firstChild);
  return node;
}

export function replace(node, ...children) {
  clear(node);
  return append(node, children);
}

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

export function on(target, type, handler, opts) {
  target.addEventListener(type, handler, opts);
  return () => target.removeEventListener(type, handler, opts);
}

/** Set text only when it changed, so live updates do not thrash the DOM. */
export function setText(node, value) {
  const next = String(value ?? '');
  if (node && node.textContent !== next) node.textContent = next;
}

export function safeJson(text, fallback = null) {
  if (typeof text !== 'string' || !text) return fallback;
  try {
    return JSON.parse(text);
  } catch {
    return fallback;
  }
}

export function debounce(fn, ms = 200) {
  let timer = 0;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}

export function isTyping(event) {
  const t = event.target;
  if (!t || !(t instanceof Element)) return false;
  return t.matches('input, textarea, select, [contenteditable="true"]');
}
