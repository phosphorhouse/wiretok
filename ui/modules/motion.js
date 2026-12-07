/* Zero-dependency motion runtime for the console.
 * Compositor-only: every helper writes transform / opacity (or text for counters).
 * All loops respect reducedMotion() and pause while the tab is hidden. */

export function reducedMotion() {
  return Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
}
export const prefersReducedMotion = reducedMotion;

export const easeOutExpo = (p) => (p >= 1 ? 1 : 1 - Math.pow(2, -10 * Math.max(0, p)));
export const easeOutQuint = (p) => 1 - Math.pow(1 - Math.max(0, Math.min(1, p)), 5);

export class SpringValue {
  constructor(initial = 0, { stiffness = 260, damping = 30, mass = 1 } = {}) {
    this.value = initial;
    this.target = initial;
    this.velocity = 0;
    this.stiffness = stiffness;
    this.damping = damping;
    this.mass = mass;
  }
  setTarget(next) { this.target = next; }
  snap(next) { this.value = next; this.target = next; this.velocity = 0; }
  get settled() { return this.value === this.target && this.velocity === 0; }
  step(dt) {
    const safeDt = Math.min(0.05, Math.max(0, dt));
    const accel = (-this.stiffness * (this.value - this.target) - this.damping * this.velocity) / this.mass;
    this.velocity += accel * safeDt;
    this.value += this.velocity * safeDt;
    const eps = Math.max(0.001, Math.abs(this.target) * 5e-4);
    if (Math.abs(this.target - this.value) < eps && Math.abs(this.velocity) < eps * 8) {
      this.value = this.target;
      this.velocity = 0;
    }
    return this.value;
  }
}

/** y + k1*y' + k2*y'' = x + k3*x' (procedural follow motion, used by the HUD drag). */
export class SecondOrderDynamics {
  constructor(f = 2.6, zeta = 0.65, r = 0, x0 = 0) {
    this.xp = x0; this.y = x0; this.yd = 0;
    const piF = Math.PI * Math.max(0.001, f);
    this.k1 = zeta / piF;
    this.k2 = 1 / (4 * piF * piF);
    this.k3 = (r * zeta) / (2 * piF);
  }
  reset(x0 = 0) { this.xp = x0; this.y = x0; this.yd = 0; }
  update(dt, x) {
    if (!Number.isFinite(dt) || dt <= 0) return this.y;
    const xd = (x - this.xp) / dt;
    this.xp = x;
    const k2 = Math.max(this.k2, (dt * dt) / 2 + (dt * this.k1) / 2, dt * this.k1);
    this.y += dt * this.yd;
    this.yd += (dt * (x + this.k3 * xd - this.y - this.k1 * this.yd)) / k2;
    return this.y;
  }
}

/* Shared rAF ticker so many springs cost one frame callback. */
const tickers = new Set();
let rafId = 0;
let lastTs = 0;
function frame(ts) {
  const dt = lastTs ? Math.min(0.05, (ts - lastTs) / 1000) : 1 / 60;
  lastTs = ts;
  for (const fn of Array.from(tickers)) {
    if (fn(dt) === false) tickers.delete(fn);
  }
  rafId = tickers.size && !document.hidden ? requestAnimationFrame(frame) : 0;
  if (!rafId) lastTs = 0;
}
export function addTicker(fn) {
  tickers.add(fn);
  if (!rafId && !document.hidden) rafId = requestAnimationFrame(frame);
  return () => tickers.delete(fn);
}
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && tickers.size && !rafId) {
    lastTs = 0;
    rafId = requestAnimationFrame(frame);
  }
});

/* Spring-rolled number. Re-calling with a new value retargets the same spring. */
const counterSprings = new WeakMap();
export function springNumber(node, value, format = (v) => String(Math.round(v))) {
  if (!node) return;
  const target = Number(value);
  if (!Number.isFinite(target)) {
    counterSprings.delete(node);
    node.textContent = format(value);
    return;
  }
  let entry = counterSprings.get(node);
  if (!entry || reducedMotion() || document.hidden) {
    const start = entry ? entry.spring.value : 0;
    entry = { spring: new SpringValue(start, { stiffness: 520, damping: 44 }), format, running: false };
    counterSprings.set(node, entry);
    if (reducedMotion() || document.hidden) {
      entry.spring.snap(target);
      node.textContent = format(target);
      return;
    }
  }
  entry.format = format;
  entry.spring.setTarget(target);
  if (entry.running) return;
  entry.running = true;
  addTicker((dt) => {
    const v = entry.spring.step(dt);
    const text = entry.format(v);
    if (node.textContent !== text) node.textContent = text;
    if (entry.spring.settled || !node.isConnected) {
      entry.running = false;
      node.textContent = entry.format(entry.spring.target);
      return false;
    }
    return true;
  });
}

/** Draw an SVG stroke from 0 to full length. */
export function drawPath(pathEl, durationMs = 600) {
  if (!pathEl || reducedMotion() || typeof pathEl.getTotalLength !== 'function') return;
  const len = pathEl.getTotalLength();
  if (!len) return;
  pathEl.style.strokeDasharray = String(len);
  pathEl.animate(
    [{ strokeDashoffset: len }, { strokeDashoffset: 0 }],
    { duration: durationMs, easing: 'cubic-bezier(0.22, 1, 0.36, 1)', fill: 'none' }
  ).finished.then(() => { pathEl.style.strokeDasharray = ''; }).catch(() => {
    pathEl.style.strokeDasharray = ''; // intentional: cancelled animation resets dasharray
  });
}

/** Fast staggered reveal for view switches (<200ms total feel). */
export function staggerReveal(elements, { staggerMs = 22, durationMs = 180, yOffset = 6, max = 12 } = {}) {
  if (reducedMotion()) return;
  Array.from(elements).slice(0, max).forEach((node, idx) => {
    node.animate(
      [
        { opacity: 0, transform: `translate3d(0, ${yOffset}px, 0)` },
        { opacity: 1, transform: 'translate3d(0, 0, 0)' },
      ],
      { duration: durationMs, delay: idx * staggerMs, easing: 'cubic-bezier(0.23, 1, 0.32, 1)', fill: 'backwards' }
    );
  });
}

/** Move a sliding indicator under the active item (segments, tabs, sidebar). */
export function slideIndicator(indicator, target, axis = 'x') {
  if (!indicator || !target) return;
  const parent = indicator.parentElement;
  if (!parent) return;
  const pr = parent.getBoundingClientRect();
  const tr = target.getBoundingClientRect();
  if (!tr.width) {
    indicator.style.opacity = '0';
    return;
  }
  const first = !indicator.dataset.placed;
  if (first) indicator.style.transition = 'none';
  if (axis === 'y') {
    indicator.style.setProperty('--y', `${tr.top - pr.top - parent.clientTop}px`);
  } else {
    indicator.style.setProperty('--x', `${tr.left - pr.left - parent.clientLeft}px`);
    indicator.style.setProperty('--w', `${tr.width}px`);
  }
  indicator.style.opacity = '1';
  if (first) {
    indicator.dataset.placed = '1';
    indicator.getBoundingClientRect();
    indicator.style.transition = '';
  }
}

/** Scale+fade enter for popovers, drawers and dialogs (180ms ease-out). */
export function openLayer(node) {
  node.hidden = false;
  requestAnimationFrame(() => node.classList.add('open'));
}
export function closeLayer(node, done) {
  node.classList.remove('open');
  const finish = () => {
    node.hidden = true;
    if (done) done();
  };
  if (reducedMotion()) finish();
  else setTimeout(finish, 200);
}

/** Theme swap with a radial View Transition from the clicked control. */
export function themeTransition(originEl, apply) {
  if (!document.startViewTransition || reducedMotion()) {
    apply();
    return;
  }
  const root = document.documentElement;
  if (originEl) {
    const r = originEl.getBoundingClientRect();
    const x = r.left + r.width / 2;
    const y = r.top + r.height / 2;
    const radius = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
    root.style.setProperty('--vt-x', `${x}px`);
    root.style.setProperty('--vt-y', `${y}px`);
    root.style.setProperty('--vt-r', `${radius}px`);
  }
  document.startViewTransition(apply);
}

/** Brief attention flash on a changed value (opacity only). */
export function flash(node) {
  if (!node || reducedMotion()) return;
  node.animate([{ opacity: 0.45 }, { opacity: 1 }], { duration: 260, easing: 'ease-out' });
}
