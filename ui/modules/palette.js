/* Command palette (Ctrl+K) and keyboard shortcut sheet (?). Instant open, no animation on filter. */
import { el, clear } from './dom.js';
import { icon } from '../icons.js';
import { mountLayer, modal } from './toasts.js';
import { t } from './store.js';

let open = null;

/** commands: [{ id, group, label, hint, icon, keywords, run }] */
export function openPalette(getCommands) {
  if (open) {
    open.close();
    return;
  }
  const commands = getCommands();
  const input = el('input', {
    class: 'palette-input',
    type: 'text',
    placeholder: t('palette.placeholder'),
    'aria-label': t('palette.placeholder'),
    autocomplete: 'off',
    spellcheck: 'false',
    role: 'combobox',
    'aria-expanded': 'true',
    'aria-controls': 'palette-list',
  });
  const list = el('div', { class: 'palette-list', id: 'palette-list', role: 'listbox' });
  const panel = el(
    'div',
    { class: 'pop', role: 'dialog', 'aria-modal': 'true', 'aria-label': t('palette.title'), 'data-testid': 'palette' },
    el('div', { class: 'pop-head' }, icon('search', { size: 16, cls: 't-3' }), input, el('kbd', null, 'Esc')),
    list
  );
  let items = [];
  let index = 0;

  const score = (cmd, q) => {
    if (!q) return 1;
    const hay = `${cmd.label} ${cmd.group} ${cmd.keywords || ''}`.toLowerCase();
    if (hay.startsWith(q)) return 3;
    if (cmd.label.toLowerCase().includes(q)) return 2;
    return q.split(/\s+/).every((part) => hay.includes(part)) ? 1 : 0;
  };

  const render = () => {
    const q = input.value.trim().toLowerCase();
    const filtered = commands.map((c) => [c, score(c, q)]).filter(([, s]) => s > 0).sort((a, b) => b[1] - a[1]).map(([c]) => c);
    items = filtered.slice(0, 40);
    index = Math.min(index, Math.max(0, items.length - 1));
    clear(list);
    if (!items.length) {
      list.appendChild(el('div', { class: 'empty' }, t('palette.empty')));
      return;
    }
    let lastGroup = '';
    items.forEach((cmd, i) => {
      if (!q && cmd.group !== lastGroup) {
        lastGroup = cmd.group;
        list.appendChild(el('div', { class: 'palette-group' }, cmd.group));
      }
      list.appendChild(
        el(
          'button',
          {
            type: 'button',
            class: 'palette-item',
            role: 'option',
            id: `pal-${i}`,
            'aria-selected': i === index ? 'true' : 'false',
            onclick: () => runAt(i),
            onpointermove: () => select(i),
          },
          icon(cmd.icon || 'command', { size: 15 }),
          el('span', null, cmd.label),
          cmd.hint ? el('kbd', null, cmd.hint) : null
        )
      );
    });
    input.setAttribute('aria-activedescendant', `pal-${index}`);
  };
  const select = (i) => {
    if (i === index) return;
    const prev = list.querySelector(`#pal-${index}`);
    const next = list.querySelector(`#pal-${i}`);
    if (prev) prev.setAttribute('aria-selected', 'false');
    if (next) {
      next.setAttribute('aria-selected', 'true');
      next.scrollIntoView({ block: 'nearest' });
    }
    index = i;
    input.setAttribute('aria-activedescendant', `pal-${index}`);
  };
  const runAt = (i) => {
    const cmd = items[i];
    if (!cmd) return;
    layer.close();
    setTimeout(() => cmd.run(), 0);
  };

  input.addEventListener('input', () => {
    index = 0;
    render();
  });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      select(Math.min(items.length - 1, index + 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      select(Math.max(0, index - 1));
    } else if (e.key === 'Enter') {
      e.preventDefault();
      runAt(index);
    }
  });

  render();
  const layer = mountLayer(panel, { focus: input, onClose: () => { open = null; } });
  open = layer;
}

export function closePalette() {
  if (open) open.close();
}

export function openShortcuts() {
  const rows = [
    [t('shortcut.palette'), ['Ctrl', 'K']],
    [t('shortcut.nav'), ['1', '–', '6']],
    [t('shortcut.theme'), ['T']],
    [t('shortcut.privacy'), ['P']],
    [t('shortcut.sync'), ['S']],
    [t('shortcut.hud'), ['H']],
    [t('shortcut.sidebar'), ['[']],
    [t('shortcut.help'), ['?']],
    [t('shortcut.close'), ['Esc']],
  ];
  modal({
    title: t('shortcut.title'),
    body: el(
      'div',
      { class: 'shortcut-grid' },
      rows.flatMap(([label, keys]) => [el('span', null, label), el('span', null, keys.map((k) => (k === '–' ? el('span', { class: 't-3' }, k) : el('kbd', null, k))))])
    ),
  });
}
