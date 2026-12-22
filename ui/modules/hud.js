/* Floating HUD: Micro Pill (default) -> Compact Strip -> Expanded Card.
 * Runs standalone in /hud.html (browser popup or Tauri always-on-top window)
 * and as a docked pill inside the main console. */
import { el, setText, clear, debounce } from './dom.js';
import { icon } from '../icons.js';
import { getFirst, post, openStream } from './api.js';
import { state, setPrefs, t, subscribe, broadcast, onBroadcast, resolvedTheme } from './store.js';
import { reducedMotion } from './motion.js';
import { normalizeSession, contextCard, copyCompactCommand } from './context.js';
import { fmtCtxTokens, fmtWindow, fmtSpeed, fmtPct, fmtCountdown, shortModel, harnessName, levelFor } from './format.js';
import { bar, setBar } from './ui.js';

const MODES = ['micro', 'strip', 'card'];
const tauri = () => window.__TAURI__ && window.__TAURI__.core && typeof window.__TAURI__.core.invoke === 'function' ? window.__TAURI__.core : null;

async function tauriInvoke(cmd, args) {
  const core = tauri();
  if (!core) return false;
  try {
    await core.invoke(cmd, args);
    return true;
  } catch (err) {
    console.warn('[wiretok] desktop command failed', cmd, err);
    return false;
  }
}

function pickSession(live) {
  const active = (live?.activeSessions || []).map(normalizeSession).filter(Boolean);
  const recent = (live?.recentSessions || []).map(normalizeSession).filter(Boolean);
  const all = [...active, ...recent];
  const pinned = state.prefs.pinnedSession;
  return { session: (pinned && all.find((s) => s.id === pinned)) || active[0] || recent[0] || null, all, activeIds: new Set(active.map((s) => s.id)) };
}

function quotaRows(accounts, session) {
  const list = (accounts || []).filter((a) => a.quota_5h_remaining_pct !== null && a.quota_5h_remaining_pct !== undefined);
  list.sort((a, b) => (a.account_id === session?.accountId ? -1 : b.account_id === session?.accountId ? 1 : Number(b.rolling_5h_tokens || 0) - Number(a.rolling_5h_tokens || 0)));
  return list.slice(0, 2);
}

export function mountHud(root, { embedded = false, onOpenDashboard } = {}) {
  clear(root);
  let live = null;
  let accounts = [];
  let current = null;

  /* ---------- micro pill */
  const grip = el('span', { class: 'hud-grip', 'data-tauri-drag-region': '', 'aria-hidden': 'true' }, icon('grip-vertical', { size: 14 }));
  const dot = el('span', { class: 'dot', 'data-testid': 'hud-dot' });
  const pctText = el('span', { class: 'hud-pct' });
  const tokText = el('span', { class: 'hud-tok' });
  const sInstr = el('i', { class: 's-instr' });
  const sConv = el('i', { class: 's-conv' });
  const miniBar = el('div', { class: 'ctx-bar slim hud-bar', 'aria-hidden': 'true' }, sInstr, sConv);
  const speed = el('span', { class: 'hud-speed' });
  const modelBadge = el('span', { class: 'hud-model' });
  const titleText = el('span', { class: 'hud-title pii' });
  const quotaBar = bar(0, 'cyan');
  const quotaText = el('span', { class: 'hud-q' });
  const quotaMini = el('span', { class: 'hud-quota', title: t('hud.quota5h') }, quotaText, quotaBar);
  const pauseBtn = el('button', { type: 'button', class: 'icon-btn sm hud-pause', 'aria-label': t('action.pause') }, icon('pause', { size: 13 }));
  const expandBtn = el('button', { type: 'button', class: 'icon-btn sm', 'aria-label': t('hud.expand'), 'data-testid': 'hud-expand' }, icon('chevron-up', { size: 14 }));
  const readout = el('div', { class: 'hud-readout', 'data-tauri-drag-region': '' }, pctText, el('span', { class: 'hud-sep' }, '·'), tokText);
  const pill = el('div', { class: 'hud-pill', 'data-tauri-drag-region': '' }, grip, dot, readout, miniBar, speed, modelBadge, titleText, quotaMini, pauseBtn, expandBtn);

  /* ---------- expanded card */
  const sessionSelect = el('select', { class: 'select hud-select', 'aria-label': t('hud.session') });
  const card = contextCard({ compact: true });
  const quotaList = el('div', { class: 'hud-quotas' });
  const btn = (iconName, label, onClick, testId) =>
    el('button', { type: 'button', class: 'icon-btn', 'aria-label': label, title: label, onclick: onClick, 'data-testid': testId }, icon(iconName, { size: 15 }));
  const pinBtn = btn('pin', t('hud.pin'), () => {
    setPrefs({ pinnedSession: state.prefs.pinnedSession ? null : current?.id || null });
  });
  const themeCardBtn = btn(resolvedTheme() === 'dark' ? 'sun' : 'moon', t('header.theme'), () => setPrefs({ theme: resolvedTheme() === 'dark' ? 'light' : 'dark' }));
  const pauseCardBtn = btn('pause', t('action.pause'), () => togglePause());
  const copyBtn = btn('copy', t('ctx.copyCompact'), copyCompactCommand, 'btn-copy-compact');
  const actions = el(
    'div',
    { class: 'hud-actions' },
    el('button', { type: 'button', class: 'btn btn-sm', onclick: () => openDashboard() }, icon('external-link', { size: 13 }), el('span', null, t('hud.openDashboard'))),
    el('span', { class: 'grow' }),
    copyBtn,
    themeCardBtn,
    pauseCardBtn,
    pinBtn,
    btn('minimize-2', t('hud.collapse'), () => setMode('micro'), 'hud-collapse')
  );
  const cardHead = el(
    'div',
    { class: 'hud-card-head', 'data-tauri-drag-region': '' },
    el('span', { class: 'hud-grip', 'data-tauri-drag-region': '', 'aria-hidden': 'true' }, icon('grip-vertical', { size: 14 })),
    sessionSelect,
    embedded ? btn('x', t('action.close'), () => setPrefs({ hudDock: false })) : btn('x', t('hud.hide'), () => hideHud())
  );
  const cardNode = el('div', { class: 'hud-card' }, cardHead, card, quotaList, actions);

  const hud = el('div', { class: 'hud', id: embedded ? 'hud-dock-root' : 'hud-root', 'data-testid': 'hud', role: 'region', 'aria-label': t('hud.label') }, pill, cardNode);
  root.appendChild(hud);

  function setMode(mode, { persist = true } = {}) {
    const m = MODES.includes(mode) ? mode : 'micro';
    hud.dataset.mode = m;
    expandBtn.setAttribute('aria-label', m === 'micro' ? t('hud.expand') : t('hud.expandMore'));
    if (persist && state.prefs.hudMode !== m) setPrefs({ hudMode: m });
    tauriInvoke('resize_hud', { mode: m === 'micro' ? 'pill' : m });
    if (!reducedMotion()) {
      const target = m === 'card' ? cardNode : pill;
      target.animate([{ opacity: 0, transform: 'scale(0.96)' }, { opacity: 1, transform: 'scale(1)' }], { duration: 180, easing: 'cubic-bezier(0.23, 1, 0.32, 1)' });
    }
  }
  expandBtn.addEventListener('click', () => setMode(hud.dataset.mode === 'micro' ? 'strip' : 'card'));
  pill.addEventListener('dblclick', (e) => {
    if (e.target.closest('button')) return;
    setMode(hud.dataset.mode === 'card' ? 'micro' : 'card');
  });
  pauseBtn.addEventListener('click', () => togglePause());

  sessionSelect.addEventListener('change', () => {
    const v = sessionSelect.value;
    setPrefs({ pinnedSession: v === '__live' ? null : v });
  });

  async function togglePause() {
    const paused = state.paused;
    try {
      await post(paused ? '/api/sync/resume' : '/api/sync/pause');
      state.paused = !paused;
      broadcast({ type: 'status', paused: state.paused });
      render();
    } catch (err) {
      // intentional: keep previous paused state and expose offline dot on failure
      console.warn('[wiretok] pause toggle failed', err.message);
      return false;
    }
  }

  async function openDashboard() {
    if (onOpenDashboard) return onOpenDashboard();
    if (await tauriInvoke('open_main_window')) return;
    const w = window.open('/', 'wiretok-main');
    if (w) w.focus();
  }

  async function hideHud() {
    if (await tauriInvoke('hide_hud')) return;
    window.close();
  }

  function render() {
    const { session, all, activeIds } = pickSession(live);
    current = session;
    const lvl = session ? levelFor(session.pct, session.warn, session.crit) : 'idle';
    const running = Boolean(session && (session.running || activeIds.has(session.id)));
    dot.className = `dot ${state.paused ? 'idle' : lvl === 'crit' ? 'crit' : lvl === 'warn' ? 'warn' : 'ok'}${running && !state.paused ? ' live' : ''}`;
    miniBar.hidden = !session?.window;
    if (session) {
      const digits = session.pct > 0 && session.pct < 10 ? 1 : 0;
      setText(pctText, session.window ? fmtPct(session.pct, digits) : '--');
      setText(tokText, `${fmtCtxTokens(session.used, session.window)}/${fmtWindow(session.window)}`);
      const w = session.window || 1;
      const a = Math.min(1, Math.max(0, session.instr / w));
      const b = Math.min(1 - a, Math.max(0, session.conv / w));
      miniBar.style.setProperty('--a', a.toFixed(4));
      miniBar.style.setProperty('--b', b.toFixed(4));
      const sp = fmtSpeed(session.speed, session.speedConf);
      speed.hidden = sp === '--';
      setText(speed, sp);
      setText(modelBadge, shortModel(session.model));
      setText(titleText, session.title);
      titleText.title = session.title;
    } else {
      setText(pctText, '--');
      setText(tokText, t('hud.noSession'));
      speed.hidden = true;
      setText(modelBadge, '');
      setText(titleText, '');
    }
    card.update(session);

    const quotas = quotaRows(accounts, session);
    const q0 = quotas[0];
    quotaMini.hidden = !q0;
    if (q0) {
      const used = 100 - Number(q0.quota_5h_remaining_pct);
      setBar(quotaBar, used, used >= 85 ? 'crit' : used >= 65 ? 'warn' : 'cyan');
      setText(quotaText, `5h ${fmtPct(used)}`);
    }
    clear(quotaList);
    for (const q of quotas) {
      const rows = [
        ['5h', q.quota_5h_remaining_pct, q.quota_5h_reset_at],
        ['7d', q.quota_7d_remaining_pct, q.quota_7d_reset_at],
      ].filter(([, v]) => v !== null && v !== undefined);
      for (const [label, remaining, reset] of rows) {
        const used = 100 - Number(remaining);
        quotaList.appendChild(
          el(
            'div',
            { class: 'hud-qrow' },
            el('div', { class: 'gauge-top' }, el('span', { class: 'truncate pii' }, `${q.display_name || q.account_id} · ${label}`), el('b', null, fmtPct(used))),
            bar(used, used >= 85 ? 'crit' : used >= 65 ? 'warn' : 'cyan'),
            reset ? el('span', { class: 'hud-reset' }, t('quota.resetsIn', { t: fmtCountdown(reset) })) : null
          )
        );
      }
    }

    clear(sessionSelect);
    sessionSelect.appendChild(el('option', { value: '__live' }, t('hud.followLive')));
    for (const s of all.slice(0, 12)) {
      sessionSelect.appendChild(el('option', { value: s.id }, `${activeIds.has(s.id) ? '● ' : ''}${s.title.slice(0, 48)} · ${harnessName(s.source)}`));
    }
    sessionSelect.value = state.prefs.pinnedSession && all.some((s) => s.id === state.prefs.pinnedSession) ? state.prefs.pinnedSession : '__live';
    pinBtn.setAttribute('aria-pressed', state.prefs.pinnedSession ? 'true' : 'false');
    themeCardBtn.replaceChildren(icon(resolvedTheme() === 'dark' ? 'sun' : 'moon', { size: 15 }));
    const pauseLabel = state.paused ? t('action.resume') : t('action.pause');
    for (const b of [pauseBtn, pauseCardBtn]) {
      b.setAttribute('aria-label', pauseLabel);
      b.title = pauseLabel;
      b.replaceChildren(icon(state.paused ? 'play' : 'pause', { size: b === pauseBtn ? 13 : 15 }));
    }
    root.style.setProperty('--hud-opacity', String(state.prefs.hudOpacity || 0.94));
  }

  async function loadLive() {
    try {
      live = await getFirst(['/api/live-context', '/api/context-live'], { recentLimit: 12, privacyMask: state.prefs.privacy ? 1 : 0 });
      if (typeof live.collectionPaused === 'boolean') state.paused = live.collectionPaused;
      render();
    } catch (err) {
      dot.className = 'dot crit';
    }
  }
  async function loadAccounts() {
    try {
      const res = await getFirst(['/api/accounts/compare', '/api/accounts'], { privacyMask: state.prefs.privacy ? 1 : 0 });
      accounts = res.accounts || [];
      render();
    } catch {
      accounts = [];
    }
  }

  setMode(state.prefs.hudMode, { persist: false });
  render();

  const cleanups = [];
  if (embedded) {
    let dx = 0;
    let dy = 0;
    let drag = null;
    const handles = [grip, cardHead.firstChild];
    for (const h of handles) {
      const onDown = (e) => {
        if (e.button !== 0) return;
        drag = { sx: e.clientX, sy: e.clientY, ox: dx, oy: dy, id: e.pointerId };
        h.setPointerCapture(e.pointerId);
      };
      const onMove = (e) => {
        if (!drag || e.pointerId !== drag.id) return;
        const rect = root.getBoundingClientRect();
        const maxLeft = -(window.innerWidth - rect.width - 24);
        const maxUp = -(window.innerHeight - rect.height - 24);
        dx = Math.min(8, Math.max(Math.min(0, maxLeft), drag.ox + (e.clientX - drag.sx)));
        dy = Math.min(8, Math.max(Math.min(0, maxUp), drag.oy + (e.clientY - drag.sy)));
        root.style.setProperty('--dx', `${Math.round(dx)}px`);
        root.style.setProperty('--dy', `${Math.round(dy)}px`);
      };
      const onUp = (e) => {
        if (drag && e.pointerId === drag.id) drag = null;
      };
      h.addEventListener('pointerdown', onDown);
      h.addEventListener('pointermove', onMove);
      h.addEventListener('pointerup', onUp);
      h.addEventListener('pointercancel', onUp);
      cleanups.push(() => {
        h.removeEventListener('pointerdown', onDown);
        h.removeEventListener('pointermove', onMove);
        h.removeEventListener('pointerup', onUp);
        h.removeEventListener('pointercancel', onUp);
      });
    }
  }
  if (!embedded) {
    loadLive();
    loadAccounts();
    const load = () => {
      if (document.hidden) return;
      loadLive();
      loadAccounts();
    };
    const liveSoon = debounce(() => !document.hidden && loadLive(), 300);
    let connected = false;
    const liveTimer = setInterval(() => !connected && liveSoon(), 5000);
    const timer = setInterval(load, 60000);
    document.addEventListener('visibilitychange', load);
    const stop = openStream({
      onState: (live) => {
        connected = live;
      },
      onEvent: (type, payload) => {
        if (type === 'sync' || type === 'ingest') liveSoon();
        if (type === 'status' && typeof payload.collectionPaused === 'boolean') {
          state.paused = payload.collectionPaused;
          render();
        }
      },
    });
    cleanups.push(() => clearInterval(liveTimer), () => clearInterval(timer), () => document.removeEventListener('visibilitychange', load), stop);
  }
  cleanups.push(
    subscribe((keys) => {
      if (keys.includes('prefs.hudMode') && hud.dataset.mode !== state.prefs.hudMode) setMode(state.prefs.hudMode, { persist: false });
      if (keys.includes('prefs.privacy')) {
        if (!embedded) {
          loadLive();
          loadAccounts();
        }
      }
      if (keys.some((k) => k === 'prefs.pinnedSession' || k === 'prefs.hudOpacity' || k === 'status.paused' || k === 'prefs.lang' || k === 'prefs.theme')) render();
    }),
    onBroadcast((msg) => {
      if (msg.type === 'status' && typeof msg.paused === 'boolean') {
        state.paused = msg.paused;
        render();
      }
    })
  );

  return {
    feed({ live: nextLive, accounts: nextAccounts }) {
      if (nextLive) live = nextLive;
      if (nextAccounts) accounts = nextAccounts;
      render();
    },
    destroy() {
      for (const fn of cleanups) fn();
      clear(root);
    },
  };
}
