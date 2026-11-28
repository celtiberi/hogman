import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

import { createApiClient } from '../../portal/js/api.js';
import { renderBillingBanner, renderPenDelete } from '../../portal/js/billing.js';
import { renderDirectory } from '../../portal/js/directory.js';
import { createPressTwice, formatUTCDate, formatUTCTime, relativeTime } from '../../portal/js/dom.js';
import { createHostBuilderSection } from '../../portal/js/host_builder.js';

class FakeClassList {
  constructor() {
    this.set = new Set();
  }
  add(c) { this.set.add(c); }
  remove(c) { this.set.delete(c); }
  contains(c) { return this.set.has(c); }
  toggle(c, force) {
    if (force === undefined) {
      if (this.set.has(c)) this.set.delete(c);
      else this.set.add(c);
    } else if (force) {
      this.set.add(c);
    } else {
      this.set.delete(c);
    }
  }
}

class FakeNode {
  constructor(tag, id = '') {
    this.tag = tag;
    this.id = id;
    this.type = '';
    this.className = '';
    this.classList = new FakeClassList();
    this.hidden = false;
    this.disabled = false;
    this.isConnected = true;
    this.value = '';
    this.placeholder = '';
    this.textContent = '';
    this.dataset = {};
    this.children = [];
    this.onclick = null;
    this.oninput = null;
    this.onsubmit = null;
  }
  setAttribute() {}
  remove() { this.isConnected = false; }
  append(...nodes) {
    this.children.push(...nodes);
  }
  replaceChildren(...nodes) {
    this.children = [...nodes];
  }
  focus() {}
}

function makeFakeDoc(ids = []) {
  const byId = Object.fromEntries(ids.map(id => [id, new FakeNode('div', id)]));
  return {
    byId,
    doc: {
      getElementById: id => byId[id] || null,
      createElement: tag => new FakeNode(tag),
      createTextNode: text => ({ textContent: String(text) }),
    },
  };
}

function findButton(root, label) {
  if (root.tag === 'button' && root.textContent === label) return root;
  for (const child of root.children || []) {
    const found = findButton(child, label);
    if (found) return found;
  }
  return null;
}

test('createApiClient sends no-store JSON requests and extracts server or HTTP errors', async () => {
  const calls = [];
  const api = createApiClient(async (url, opts) => {
    calls.push([url, opts]);
    if (url === '/api/ok') {
      return { ok: true, status: 200, async json() { return { hello: 'world' }; } };
    }
    if (url === '/api/err-msg') {
      return { ok: false, status: 403, async json() { return { error: 'admins only' }; } };
    }
    return { ok: false, status: 502, async json() { throw new Error('not json'); } };
  });

  const ok = await api('POST', '/ok', { a: 1 });
  assert.deepEqual(ok, { hello: 'world' });
  assert.equal(calls[0][0], '/api/ok');
  assert.equal(calls[0][1].cache, 'no-store');
  assert.equal(calls[0][1].headers['Content-Type'], 'application/json');
  assert.equal(calls[0][1].body, '{"a":1}');

  await assert.rejects(() => api('GET', '/err-msg'), /admins only/);
  await assert.rejects(() => api('GET', '/err-bad-json'), /HTTP 502/);
});

test('pressTwice requires same connected button, restores label on 2nd click/expiry, and rejects stale re-rendered buttons', () => {
  const timers = new Map();
  let nextId = 1;
  const pressTwice = createPressTwice({
    setTimer(fn) {
      const id = nextId++;
      timers.set(id, fn);
      return id;
    },
    clearTimer(id) {
      timers.delete(id);
    },
  });

  const btn1 = new FakeNode('button');
  btn1.textContent = 'Remove';

  // 1st click arms and changes text.
  assert.equal(pressTwice('dev1', btn1, 'Remove laptop?'), false);
  assert.equal(btn1.textContent, 'Remove laptop?');
  assert.equal(btn1.classList.contains('armed'), true);

  // 2nd click on same connected button restores original label and fires.
  assert.equal(pressTwice('dev1', btn1, 'Remove laptop?'), true);
  assert.equal(btn1.textContent, 'Remove');
  assert.equal(btn1.classList.contains('armed'), false);
  assert.equal(timers.size, 0);

  // Arm btn1, then simulate DOM re-render producing a fresh btn2 with the same key:
  // clicking btn2 must re-arm rather than firing destructively on its 1st click.
  assert.equal(pressTwice('dev1', btn1, 'Remove laptop?'), false);
  btn1.isConnected = false;
  const btn2 = new FakeNode('button');
  btn2.textContent = 'Remove';
  assert.equal(pressTwice('dev1', btn2, 'Remove laptop?'), false);
  assert.equal(btn2.textContent, 'Remove laptop?');
  assert.equal(btn2.classList.contains('armed'), true);

  // Timeout restores original label.
  for (const fn of [...timers.values()]) fn();
  assert.equal(btn2.textContent, 'Remove');
  assert.equal(btn2.classList.contains('armed'), false);
});

test('renderBillingBanner keeps Renew now disabled on successful navigation and re-enables on error', async () => {
  const { doc, byId } = makeFakeDoc(['billing-banner']);
  const navigated = [];
  let mode = 'ok';

  renderBillingBanner(
    {
      doc,
      api: async () => {
        if (mode === 'ok') return { url: 'https://billing.example.com/renew/abc' };
        if (mode === 'bad-url') return { url: 'javascript:alert(1)' };
        throw new Error('billing service unavailable');
      },
      navigate: url => navigated.push(url),
      now: () => Date.UTC(2026, 10, 26, 12, 0, 0),
    },
    { is_admin: true },
    { state: 'renew_only', can_renew: true, wake_until: '2026-11-26T12:20:00Z' },
  );

  assert.equal(byId['billing-banner'].hidden, false);
  const renewBtn = findButton(byId['billing-banner'], 'Renew now');
  assert.ok(renewBtn, 'expected Renew now button');

  // Regression check: on successful navigation, button must remain disabled
  // instead of being re-enabled by a finally block while navigation is in flight.
  await renewBtn.onclick();
  assert.deepEqual(navigated, ['https://billing.example.com/renew/abc']);
  assert.equal(renewBtn.disabled, true, 'Renew now must stay disabled during navigation');

  // On API error, button re-enables and error banner displays the message.
  mode = 'err';
  renewBtn.disabled = false;
  await renewBtn.onclick();
  assert.equal(renewBtn.disabled, false);
  const errP = byId['billing-banner'].children[1];
  assert.equal(errP.hidden, false);
  assert.equal(errP.textContent, 'billing service unavailable');

  // Non-https URL is rejected and re-enables button.
  mode = 'bad-url';
  await renewBtn.onclick();
  assert.equal(renewBtn.disabled, false);
  assert.equal(errP.hidden, false);
  assert.match(errP.textContent, /not returned/i);
});

test('renderPenDelete gates submit on pen name match and keeps button disabled on navigation', async () => {
  const { doc, byId } = makeFakeDoc([
    'pen-delete',
    'pen-delete-name',
    'pen-delete-lead-name',
    'pen-delete-label',
    'pen-delete-input',
    'pen-delete-bullets',
    'pen-delete-open-row',
    'pen-delete-confirm-box',
    'pen-delete-go',
    'pen-delete-err',
    'pen-delete-open',
    'pen-delete-cancel',
    'pen-delete-form',
  ]);

  const navigated = [];
  let failOnce = true;
  renderPenDelete(
    {
      doc,
      api: async () => {
        if (failOnce) {
          failOnce = false;
          throw new Error('rate limited');
        }
        return { url: 'https://billing.example.com/delete/xyz' };
      },
      navigate: url => navigated.push(url),
    },
    {
      is_owner: true,
      pen_delete: { can_delete: true, pen: 'bobo', member_count: 3, device_count: 5, other_owners: ['bob'] },
    },
  );

  byId['pen-delete-open'].onclick();
  assert.equal(byId['pen-delete-go'].disabled, true);

  byId['pen-delete-input'].value = 'BOBO';
  byId['pen-delete-input'].oninput();
  assert.equal(byId['pen-delete-go'].disabled, false);

  // First attempt fails -> error shown and button re-enabled because input still matches.
  await byId['pen-delete-form'].onsubmit({ preventDefault() {} });
  assert.equal(byId['pen-delete-err'].hidden, false);
  assert.equal(byId['pen-delete-err'].textContent, 'rate limited');
  assert.equal(byId['pen-delete-go'].disabled, false);

  // Second attempt succeeds -> navigates and keeps button disabled.
  await byId['pen-delete-form'].onsubmit({ preventDefault() {} });
  assert.deepEqual(navigated, ['https://billing.example.com/delete/xyz']);
  assert.equal(byId['pen-delete-go'].disabled, true);
});

test('relativeTime formats seconds, minutes, hours, days, and empty/invalid inputs', () => {
  const now = Date.UTC(2026, 10, 26, 12, 0, 0);
  assert.equal(relativeTime('', now), '');
  assert.equal(relativeTime('not-a-date', now), '');
  assert.equal(relativeTime(new Date(now - 15_000).toISOString(), now), 'just now');
  assert.equal(relativeTime(new Date(now - 5 * 60_000).toISOString(), now), '5m ago');
  assert.equal(relativeTime(new Date(now - 3 * 3600_000).toISOString(), now), '3h ago');
  assert.equal(relativeTime(new Date(now - 4 * 86400_000).toISOString(), now), '4d ago');
});

test('formatUTCDate and formatUTCTime format ISO strings and Dates without string slicing', () => {
  assert.equal(formatUTCDate('2026-11-05T09:07:00Z'), '2026-11-05');
  assert.equal(formatUTCTime('2026-11-05T09:07:00Z'), '09:07');
  assert.equal(formatUTCDate(new Date(Date.UTC(2026, 0, 2, 3, 4))), '2026-01-02');
  assert.equal(formatUTCTime(new Date(Date.UTC(2026, 0, 2, 3, 4))), '03:04');
  assert.equal(formatUTCDate('not-a-date'), '');
  assert.equal(formatUTCTime(''), '');
});

function findByTag(root, tag) {
  if (root.tag === tag) return root;
  for (const child of root.children || []) {
    const found = findByTag(child, tag);
    if (found) return found;
  }
  return null;
}

test('renderDirectory provides Copy URL to all members and inline Edit note + press-twice Remove to managers', async () => {
  const { byId, doc } = makeFakeDoc(['sites', 'sites-err', 'sites-info', 'sites-empty', 'directory']);
  const apiCalls = [];
  const api = async (method, path, body) => {
    apiCalls.push({ method, path, body });
    return { ok: true };
  };
  let copied = '';
  const clipboard = { writeText: async text => { copied = text; } };
  let refreshed = 0;
  const pressTwice = createPressTwice({ setTimer: () => 1, clearTimer() {} });

  const sites = [
    {
      name: 'other.demo.pens.example.com',
      member: 'alice',
      note: 'Read-only site',
      can_manage: false,
    },
    {
      name: 'photos.demo.pens.example.com',
      short_name: 'photos',
      member: 'bob',
      note: 'Old note',
      can_manage: true,
      remove_device_id: 42,
    },
    {
      name: 'sub.app.demo.pens.example.com',
      short_name: 'sub.app',
      member: 'bob',
      note: '',
      can_manage: true,
    },
  ];

  renderDirectory(doc, sites, {
    api,
    pressTwice,
    clipboard,
    onAfterChange: async () => { refreshed += 1; },
  });

  const items = byId.directory.children;
  assert.equal(items.length, 3);

  // Unmanaged site: Copy URL only, no Edit note or Remove buttons.
  const copyOther = findButton(items[0], 'Copy URL');
  assert.ok(copyOther);
  assert.equal(findButton(items[0], 'Edit note'), null);
  assert.equal(findButton(items[0], 'Remove'), null);
  await copyOther.onclick();
  assert.equal(copied, 'https://other.demo.pens.example.com');
  assert.equal(copyOther.textContent, 'Copied');

  // Managed server site: inline Edit note sends PATCH /names/photos.
  const editBtn = findButton(items[1], 'Edit note');
  assert.ok(editBtn);
  editBtn.onclick();
  const form = findByTag(items[1], 'form');
  const input = findByTag(form, 'input');
  assert.equal(input.value, 'Old note');
  assert.equal(input.maxLength, undefined, 'note input must not use maxLength (D-56)');
  input.value = 'Summer trip';
  await form.onsubmit({ preventDefault() {} });
  assert.deepEqual(apiCalls[0], {
    method: 'PATCH',
    path: '/names/photos',
    body: { note: 'Summer trip' },
  });
  assert.equal(refreshed, 1);

  // Managed sole-name server site: press-twice Remove warns about server disconnect and sends ?only_name=.
  const rmServer = findButton(items[1], 'Remove');
  assert.ok(rmServer);
  await rmServer.onclick();
  assert.equal(apiCalls.length, 1);
  assert.equal(rmServer.textContent, 'Remove photos and disconnect its server?');
  await rmServer.onclick();
  assert.deepEqual(apiCalls[1], { method: 'DELETE', path: '/devices/42?only_name=photos', body: undefined });
  assert.equal(byId['sites-info'].hidden, false);
  assert.ok(byId['sites-info'].textContent.includes('hogman share stop photos'));

  // Managed non-sole-server site: press-twice Remove calls DELETE /names/sub.app.
  const rmName = findButton(items[2], 'Remove');
  assert.ok(rmName);
  await rmName.onclick();
  await rmName.onclick();
  assert.deepEqual(apiCalls[2], { method: 'DELETE', path: '/names/sub.app', body: undefined });
});

test('portal share_commands.js stays byte-for-byte identical to join-page commands.js and #host inputs omit maxlength', () => {
  const joinSrc = fs.readFileSync(new URL('../../join-page/commands.js', import.meta.url), 'utf8');
  const portalSrc = fs.readFileSync(new URL('../../portal/js/share_commands.js', import.meta.url), 'utf8');
  assert.equal(portalSrc, joinSrc, 'core/portal/js/share_commands.js must match core/join-page/commands.js');

  const html = fs.readFileSync(new URL('../../portal/index.html', import.meta.url), 'utf8');
  for (const id of ['host-name', 'host-target', 'host-note']) {
    const m = html.match(new RegExp(`<input[^>]*id="${id}"[^>]*>`));
    assert.ok(m, `missing #${id} input in core/portal/index.html`);
    assert.ok(!/maxlength=/i.test(m[0]), `#${id} must not use HTML maxlength (D-56)`);
  }
});

test('createHostBuilderSection builds short local commands, checks taken names, and supports remote share links', async () => {
  const ids = [
    'host-name', 'host-name-row', 'host-private', 'host-target', 'host-note',
    'host-note-label', 'host-preview', 'host-name-err', 'host-target-err',
    'host-note-err', 'host-cmd', 'host-copy', 'host-copied', 'host-key-warn',
    'host-wizard-tip', 'host-remote-box', 'host-gen-link', 'host-remote-link-wrap',
    'host-share-link', 'host-copy-link', 'host-link-expires', 'host-remote-err',
  ];
  const { byId, doc } = makeFakeDoc(ids);
  const modeBtns = [
    Object.assign(new FakeNode('button'), { dataset: { mode: 'local' } }),
    Object.assign(new FakeNode('button'), { dataset: { mode: 'remote' } }),
  ];
  const osBtns = [
    Object.assign(new FakeNode('button'), { dataset: { os: 'unix' } }),
    Object.assign(new FakeNode('button'), { dataset: { os: 'win' } }),
  ];
  const presetBtns = [
    Object.assign(new FakeNode('button'), { dataset: { preset: 'port' } }),
    Object.assign(new FakeNode('button'), { dataset: { preset: 'folder' } }),
    Object.assign(new FakeNode('button'), { dataset: { preset: 'lan' } }),
  ];
  doc.querySelector = sel => (sel === '#host-mode button[data-mode="remote"]' ? modeBtns[1] : null);
  doc.querySelectorAll = sel => {
    if (sel === '#host-mode button') return modeBtns;
    if (sel === '#host-os button') return osBtns;
    if (sel === '#host-presets button') return presetBtns;
    return [];
  };

  let nowMs = 1_700_000_000_000;
  let intervalFn = null;
  let copied = '';
  const apiCalls = [];
  const api = async (method, path, body) => {
    apiCalls.push({ method, path, body });
    return {
      join_link: 'https://demo.gate.hogman.network/join#k=srvkey99&for=share',
      expires_at: Math.floor(nowMs / 1000) + 3600,
    };
  };

  const sites = [{ name: 'taken.demo.pens.hogman.network', member: 'alice', note: 'Existing' }];
  const section = createHostBuilderSection({
    doc,
    api,
    clipboard: { writeText: async t => { copied = t; } },
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X)',
    getMe: () => ({ zone: 'demo.pens.hogman.network', devices: [{ id: 1 }] }),
    getIsWork: () => false,
    getCachedSites: () => sites,
    setIntervalFn: fn => { intervalFn = fn; return 1; },
    clearIntervalFn: () => { intervalFn = null; },
    now: () => nowMs,
  });

  // Starts in local mode with Copy disabled until fields are filled.
  assert.equal(byId['host-remote-box'].hidden, true);
  assert.equal(byId['host-copy'].disabled, true);

  // Live collision check rejects a name already in the directory.
  byId['host-name'].value = 'taken';
  byId['host-name'].oninput();
  presetBtns[1].onclick(); // ~/Photos
  assert.equal(byId['host-name-err'].hidden, false);
  assert.ok(byId['host-name-err'].textContent.includes('already in use'));
  assert.equal(byId['host-copy'].disabled, true);

  // Unused name produces short ~/hogman share command (no curl/sh, no secret key).
  byId['host-name'].value = 'photos';
  byId['host-name'].oninput();
  byId['host-note'].value = 'Bob\u2019s trips';
  byId['host-note'].oninput();
  assert.equal(byId['host-name-err'].hidden, true);
  assert.equal(byId['host-copy'].disabled, false);
  assert.equal(byId['host-cmd'].textContent, `~/hogman share --pen demo photos ~/Photos --note='Bob\u2019s trips'`);
  assert.equal(byId['host-key-warn'].hidden, true);

  // Windows tab doubles curly quote U+2019 cleanly in local PowerShell command.
  osBtns[1].onclick();
  assert.equal(
    byId['host-cmd'].textContent,
    `& "$env:USERPROFILE\\hogman.exe" 'share' '--pen' 'demo' 'photos' ($HOME + '\\Photos') '--note=Bob\u2019\u2019s trips'`,
  );
  await byId['host-copy'].onclick();
  assert.equal(copied, byId['host-cmd'].textContent);

  // Switch to Mac/Linux + remote mode: Copy disabled until one-time share link is generated.
  osBtns[0].onclick();
  modeBtns[1].onclick();
  assert.equal(byId['host-remote-box'].hidden, false);
  assert.equal(byId['host-copy'].disabled, true);

  await byId['host-gen-link'].onclick();
  assert.deepEqual(apiCalls[0], { method: 'POST', path: '/devices', body: { kind: 'server' } });
  assert.equal(byId['host-copy'].disabled, false);
  assert.equal(byId['host-key-warn'].hidden, false);
  assert.ok(byId['host-cmd'].textContent.includes(`'k=srvkey99&for=share' share photos ~/Photos --note='Bob\u2019s trips'`));

  // Private random name hides name row and works even if name box held a taken name.
  byId['host-name'].value = 'taken';
  byId['host-private'].checked = true;
  byId['host-private'].onchange();
  assert.equal(byId['host-name-row'].hidden, true);
  assert.equal(byId['host-copy'].disabled, false);
  assert.ok(byId['host-cmd'].textContent.includes('share --private-name ~/Photos'));

  // Link expiry disables remote command Copy cleanly.
  nowMs += 3601 * 1000;
  assert.ok(intervalFn);
  intervalFn();
  assert.equal(byId['host-copy'].disabled, true);
  assert.equal(byId['host-key-warn'].hidden, true);
  section.refresh();
});
