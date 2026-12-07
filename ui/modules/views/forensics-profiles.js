import { el } from '../dom.js';
import { api, get, post } from '../api.js';
import { button, iconButton, badge } from '../ui.js';
import { modal, confirmDialog, toast } from '../toasts.js';
import { t } from '../store.js';
import { icon } from '../../icons.js';

// Each endpoint owns its key input. Profiles deliberately have no key field.
export function endpointProfiles() {
  let profiles = [];
  let failed = false;
  let revision = 0;
  let closed = false;
  let dialog;
  const subscribers = new Set();
  const redraw = () => subscribers.forEach(fn => fn());

  async function refresh() {
    const current = ++revision;
    try {
      const data = await get('/api/forensics/profiles');
      if (closed || current !== revision) return;
      profiles = data.profiles || [];
      failed = false;
    } catch {
      if (closed || current !== revision) return;
      failed = true;
    }
    redraw();
  }

  async function remove(profile) {
    if (!await confirmDialog({ title: t('lab4.deleteProfile'), message: profile.name, danger: true }) || closed) return;
    try {
      await api('/api/forensics/profiles/' + encodeURIComponent(profile.id), { method: 'DELETE' });
      await refresh();
    } catch (e) { if (!closed) toast(e.message, 'err'); }
  }

  function save({ baseUrl, model, protocol }) {
    let url = null;
    try {
      url = new URL(baseUrl);
    } catch {
      url = null; // intentional: invalid URLs fall through to validation toast below
    }
    if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash || !model) {
      toast(t('lab4.profileValidation'), 'warn');
      return;
    }
    const name = el('input', { class: 'input', required: true, maxLength: 80, autocomplete: 'off' });
    const submit = el('button', { type: 'submit', class: 'btn btn-primary' }, t('lab4.saveProfile'));
    const form = el('form', { class: 'stack' },
      el('label', { class: 'field' }, el('span', null, t('lab4.profileName')), name),
      el('p', { class: 'fs-xs t-2' }, t('lab4.profileContents', { url: url.href, model, protocol })),
      submit);
    const layer = modal({ title: t('lab4.saveProfile'), body: form, onClose: () => { dialog = null; } });
    dialog = layer;
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (!name.value.trim() || submit.disabled) return;
      submit.disabled = true;
      try {
        await post('/api/forensics/profiles', { name: name.value.trim(), baseUrl, model, protocol });
        if (closed) return;
        if (dialog === layer) layer.close();
        await refresh();
      } catch (e) { if (!closed) toast(e.message, 'err'); }
      finally { submit.disabled = false; }
    });
  }

  function makeEndpointForm(label, guided = false) {
    const field = (text, input, span) => el('label', { class: 'field span-' + span }, el('span', null, text), input);
    const testId = id => guided ? 'lab-' + id : undefined;
    const base = el('input', { class: 'input', type: 'url', placeholder: 'https://api.example.com/v1', 'data-testid': testId('base-url') });
    const model = el('input', { class: 'input', autocomplete: 'off', placeholder: t('lab.modelPlaceholder'), 'data-testid': testId('model') });
    const protocol = el('select', { class: 'select', 'data-testid': testId('endpoint') },
      Object.entries({ responses: 'responses', messages: 'messages', chat_completions: 'chat', gemini: 'gemini' })
        .map(([value, key]) => el('option', { value }, key === 'gemini' ? 'Gemini' : t('lab.ep.' + key))));
    const key = el('input', { class: 'input', type: 'password', autocomplete: 'off', spellcheck: 'false',
      'aria-label': t('lab.apiKeyLabel'), placeholder: t('lab.apiKeyPlaceholder'), 'data-testid': testId('api-key') });
    const reveal = iconButton('eye', t('lab.toggleKeyVisibility'), { pressed: false, onClick: () => {
      const visible = key.type === 'password';
      key.type = visible ? 'text' : 'password';
      reveal.setAttribute('aria-pressed', String(visible));
      reveal.replaceChildren(icon(visible ? 'eye-off' : 'eye', { size: 14 }));
    } });
    base.addEventListener('input', () => { key.value = ''; });
    const read = () => ({ baseUrl: base.value.trim(), model: model.value.trim(), protocol: protocol.value, apiKey: key.value || undefined });
    const profileBar = el('div', { class: 'row lab-profile-bar', role: 'group', 'aria-label': t('lab4.profiles') });
    const picker = el('select', { class: 'select' });
    function apply(profile) {
      if (!profile) return;
      if (base.value.trim() !== profile.baseUrl) key.value = '';
      base.value = profile.baseUrl;
      model.value = profile.model || '';
      protocol.value = profile.protocol;
      model.dispatchEvent(new Event('input', { bubbles: true }));
    }
    picker.addEventListener('change', () => apply(profiles.find(p => p.id === picker.value)));
    const copy = el('span', { class: 'section-label' }, t('lab4.profiles'));
    const retry = button(t('action.retry'), { size: 'sm', onClick: refresh });
    function render() {
      if (!guided) {
        const selected = picker.value;
        picker.replaceChildren(el('option', { value: '' }, t('lab4.manual')),
          ...profiles.map(p => el('option', { value: p.id }, p.name)));
        if (profiles.some(p => p.id === selected)) picker.value = selected;
        profileBar.replaceChildren(field(t('lab4.profiles'), picker, 12));
      } else {
        profileBar.replaceChildren(copy);
        for (const p of profiles) {
          profileBar.append(el('div', { class: 'lab-profile-pill' },
            button(p.name, { size: 'sm', variant: 'ghost', onClick: () => apply(p) }),
            p.detected ? badge(t('lab4.detected'), 'cyan') : null,
            !p.builtin && !p.detected ? iconButton('trash-2', t('lab4.removeNamed', { name: p.name }), { size: 13, onClick: () => remove(p) }) : null));
        }
        profileBar.append(button(t('lab4.saveProfile'), { size: 'sm', iconName: 'save', onClick: () => save(read()) }));
      }
      if (failed) profileBar.append(t('lab4.profilesUnavailable'), retry);
    }
    const node = el('div', { class: 'stack', role: 'group', 'aria-label': label },
      profileBar, el('div', { class: 'grid' },
        field(t('lab.baseUrlLabel'), base, 6), field(t('lab.modelLabel'), model, 6),
        field(t('lab.endpointLabel'), protocol, 4),
        el('div', { class: 'field span-8' }, el('span', null, t('lab.apiKeyLabel')),
          el('div', { class: 'lab-key' }, key, reveal), el('small', { class: 't-3' }, t('lab.apiKeyNote')))));
    subscribers.add(render);
    render();
    return { node, read, destroy() { key.value = ''; subscribers.delete(render); } };
  }
  return { makeEndpointForm, refresh, destroy() { closed = true; dialog?.close(); subscribers.clear(); } };
}
