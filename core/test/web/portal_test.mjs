import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

import { createApiClient } from '../../portal/js/api.js';
import { renderBillingBanner, renderPenDelete } from '../../portal/js/billing.js';
import { createDeviceLinkAdder, renderMyDevices, renderPendingDeviceKeys } from '../../portal/js/devices.js';
import { renderDirectory } from '../../portal/js/directory.js';
import {
  createPressTwice,
  formatDuration,
  formatTimeLeft,
  formatUTCDate,
  formatUTCTime,
  relativeTime,
} from '../../portal/js/dom.js';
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

  await assert.rejects(() => api('GET', '/err-msg'), err => err.message === 'admins only' && err.status === 403);
  await assert.rejects(() => api('GET', '/err-bad-json'), err => err.message === 'HTTP 502' && err.status === 502);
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

  // Oversize pasted confirmation (>63 code points) shows an explicit error instead of silently truncating (I-53 / D-56).
  byId['pen-delete-input'].value = 'a'.repeat(70);
  byId['pen-delete-input'].oninput();
  assert.equal(byId['pen-delete-err'].hidden, false);
  assert.match(byId['pen-delete-err'].textContent, /max 63 characters/);
  assert.equal(byId['pen-delete-go'].disabled, true);

  byId['pen-delete-input'].value = 'BOBO';
  byId['pen-delete-input'].oninput();
  assert.equal(byId['pen-delete-err'].hidden, true);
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

test('portal share_commands.js stays byte-for-byte identical to join-page commands.js and portal HTML/copy guards hold', () => {
  const joinSrc = fs.readFileSync(new URL('../../join-page/commands.js', import.meta.url), 'utf8');
  const portalSrc = fs.readFileSync(new URL('../../portal/js/share_commands.js', import.meta.url), 'utf8');
  assert.equal(portalSrc, joinSrc, 'core/portal/js/share_commands.js must match core/join-page/commands.js');

  const html = fs.readFileSync(new URL('../../portal/index.html', import.meta.url), 'utf8');
  for (const id of ['host-name', 'host-target', 'host-note']) {
    const m = html.match(new RegExp(`<input[^>]*id="${id}"[^>]*>`));
    assert.ok(m, `missing #${id} input in core/portal/index.html`);
    assert.ok(!/maxlength=/i.test(m[0]), `#${id} must not use HTML maxlength (D-56)`);
  }

  // Layout order: #host directly beneath #sites and above #mine; nav puts Add a site between Sites and Devices.
  const sitesIdx = html.indexOf('<section id="sites"');
  const hostIdx = html.indexOf('<section id="host"');
  const mineIdx = html.indexOf('<section id="mine"');
  assert.ok(sitesIdx > 0 && hostIdx > sitesIdx && mineIdx > hostIdx, '#host must sit between #sites and #mine');
  const navSites = html.indexOf('<a href="#sites">Sites</a>');
  const navHost = html.indexOf('<a href="#host" id="nav-host">Add a site</a>');
  const navMine = html.indexOf('<a href="#mine">Devices</a>');
  assert.ok(navSites > 0 && navHost > navSites && navMine > navHost, 'top nav must order Sites · Add a site · Devices');

  // Removed legacy elements and CSP guards.
  for (const removedId of ['id="add-server"', 'id="phone-line"', 'id="host-remote-box"']) {
    assert.ok(!html.includes(removedId), `core/portal/index.html must not contain removed ${removedId}`);
  }
  assert.ok(!/\sstyle\s*=/i.test(html), 'core/portal/index.html must not contain inline style attributes');
  assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), 'core/portal/index.html must not contain inline scripts');

  // Drop "share link" everywhere in portal HTML/JS, and never hardcode device-key TTL in static HTML or theme.js.
  for (const rel of [
    '../../portal/index.html',
    '../../portal/portal.js',
    '../../portal/js/devices.js',
    '../../portal/js/host_builder.js',
    '../../portal/js/theme.js',
  ]) {
    const src = fs.readFileSync(new URL(rel, import.meta.url), 'utf8');
    assert.ok(!/share link/i.test(src), `${rel} must not contain "share link"`);
  }
  const themeSrc = fs.readFileSync(new URL('../../portal/js/theme.js', import.meta.url), 'utf8');
  for (const [label, src] of [['index.html', html], ['theme.js', themeSrc]]) {
    assert.ok(!/expires in (?:1|an) hour|valid 7 days/i.test(src), `${label} must not hardcode device-key TTL`);
  }
});

test('formatDuration and formatTimeLeft format multi-day and sub-hour TTLs cleanly', () => {
  assert.equal(formatDuration(7 * 86400), '7 days');
  assert.equal(formatDuration(86400), '1 day');
  assert.equal(formatDuration(3600), '1 hour');
  assert.equal(formatDuration(7200), '2 hours');
  assert.equal(formatDuration(1800), '30 minutes');
  assert.equal(formatDuration(0), '');

  const now = 1_700_000_000_000;
  const nowSec = Math.floor(now / 1000);
  assert.equal(formatTimeLeft(nowSec + 7 * 86400, now), '7 days');
  assert.equal(formatTimeLeft(nowSec + 24 * 3600, now), '24 hours');
  assert.equal(formatTimeLeft(nowSec + 3600, now), '60 min');
  assert.equal(formatTimeLeft(nowSec + 30, now), 'under 1 min');
  assert.equal(formatTimeLeft(nowSec - 1, now), '');
});

test('renderMyDevices wires TTL copy dynamically, lists metadata-only pending keys with Cancel, and createDeviceLinkAdder handles personal keys', async () => {
  const ids = [
    'mine', 'devices', 'device-card-hint', 'adderr',
    'my-pending-keys-wrap', 'my-pending-keys', 'my-pending-keys-err',
    'add-personal', 'newlink', 'qr', 'computer-line', 'linktext', 'copy', 'expires',
  ];
  const { byId, doc } = makeFakeDoc(ids);
  byId.qr.removeAttribute = () => {};

  const apiCalls = [];
  const api = async (method, path, body) => {
    apiCalls.push({ method, path, body });
    if (method === 'POST' && path === '/devices') {
      return {
        id: 77,
        join_link: 'https://demo.gate.hogman.network/join#k=pers77',
        join_qr_svg: '<svg/>',
        expires_at: 1_700_000_000 + 7 * 86400,
      };
    }
    return { ok: true };
  };
  const pressTwice = createPressTwice({ setTimer: () => 1, clearTimer() {} });
  const cancelledIds = [];
  let createdCount = 0;

  const me = {
    this_device: { id: 1, name: 'macbook' },
    device_key_ttl_seconds: 7 * 86400,
    devices: [{ id: 1, name: 'macbook', kind: 'personal' }],
    pending_device_keys: [
      { id: 12, kind: 'personal', created_at: 1_700_000_000, expires_at: 1_700_604_800 },
      { id: 13, kind: 'server', created_at: 1_700_000_100, expires_at: 1_700_604_900 },
    ],
  };

  renderMyDevices({
    doc,
    api,
    pressTwice,
    isWork: false,
    onAfterDelete: async () => {},
    onAfterCancelKey: async id => { cancelledIds.push(id); },
  }, me);

  assert.ok(byId['device-card-hint'].textContent.includes('(valid 7 days)'));
  assert.equal(byId['my-pending-keys-wrap'].hidden, false);
  assert.equal(byId['my-pending-keys'].children.length, 2);

  // Press-twice Cancel on key #12 sends DELETE /device-keys/12.
  const cancelBtn = findButton(byId['my-pending-keys'].children[0], 'Cancel');
  assert.ok(cancelBtn);
  await cancelBtn.onclick();
  assert.equal(apiCalls.length, 0);
  await cancelBtn.onclick();
  assert.deepEqual(apiCalls[0], { method: 'DELETE', path: '/device-keys/12', body: undefined });
  assert.deepEqual(cancelledIds, [12]);

  // Changing device_key_ttl_seconds updates the card hint dynamically (no drift).
  renderMyDevices({
    doc,
    api,
    pressTwice,
    isWork: true,
    onAfterDelete: async () => {},
    onAfterCancelKey: async () => {},
  }, { ...me, device_key_ttl_seconds: 3600, pending_device_keys: [] });
  assert.ok(byId['device-card-hint'].textContent.includes('workstation'));
  assert.ok(byId['device-card-hint'].textContent.includes('(valid 1 hour)'));
  assert.equal(byId['my-pending-keys-wrap'].hidden, true);

  // Admin pending list shows member handle label.
  const adminDom = makeFakeDoc(['admin-pending-keys-wrap', 'admin-pending-keys', 'admin-pending-keys-err']);
  renderPendingDeviceKeys({
    doc: adminDom.doc,
    api,
    pressTwice,
    wrapId: 'admin-pending-keys-wrap',
    listId: 'admin-pending-keys',
    errId: 'admin-pending-keys-err',
    keyPrefix: 'admkey',
    showMember: true,
    onAfterCancel: async () => {},
  }, [{ id: 21, kind: 'server', member: 'bob', created_at: 1_700_000_000, expires_at: 1_700_604_800 }]);
  assert.equal(adminDom.byId['admin-pending-keys-wrap'].hidden, false);
  const headChildren = adminDom.byId['admin-pending-keys'].children[0].children[0].children[0].children;
  assert.ok(headChildren.some(c => c.textContent === 'bob'), 'admin pending key row must show member handle');

  // Personal device adder mints personal key, notifies onKeyCreated, and hides link if cancelled.
  const adder = createDeviceLinkAdder({
    doc,
    api,
    clipboard: { writeText: async () => {} },
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    now: () => 1_700_000_000_000,
    onKeyCreated: async () => { createdCount += 1; },
  });
  await byId['add-personal'].onclick();
  assert.deepEqual(apiCalls[1], { method: 'POST', path: '/devices', body: { kind: 'personal' } });
  assert.equal(byId.newlink.hidden, false);
  assert.ok(byId.expires.textContent.includes('7 days'));
  assert.equal(createdCount, 1);

  adder.notifyKeyCancelled(77);
  assert.equal(byId.newlink.hidden, true);
});

test('createHostBuilderSection enforces explicit click minting, --link-stdin toggle, single-key fresh revoke, and expiry', async () => {
  const ids = [
    'host-mode-hint', 'host-name', 'host-name-row', 'host-private', 'host-target-label',
    'host-target', 'host-note', 'host-note-label', 'host-preview', 'host-name-err',
    'host-target-err', 'host-note-err', 'host-step3-title', 'host-remote-cta',
    'host-get-cmd', 'host-remote-cta-hint', 'host-cmd-box', 'host-cmd-lead',
    'host-cmd', 'host-copy', 'host-fresh-cmd', 'host-copied', 'host-link-expires',
    'host-stdin-row', 'host-stdin', 'host-stdin-link-wrap', 'host-stdin-link-lead',
    'host-stdin-link', 'host-copy-stdin-link', 'host-key-warn', 'host-wizard-tip',
    'host-browser-details', 'host-share-link', 'host-copy-link', 'host-remote-err',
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
    Object.assign(new FakeNode('button'), { dataset: { preset: 'media' } }),
    Object.assign(new FakeNode('button'), { dataset: { preset: 'port' } }),
    Object.assign(new FakeNode('button'), { dataset: { preset: 'folder' } }),
    Object.assign(new FakeNode('button'), { dataset: { preset: 'lan' } }),
  ];
  doc.querySelector = sel => {
    if (sel === '#host-mode button[data-mode="local"]') return modeBtns[0];
    if (sel === '#host-mode button[data-mode="remote"]') return modeBtns[1];
    return null;
  };
  doc.querySelectorAll = sel => {
    if (sel === '#host-mode button') return modeBtns;
    if (sel === '#host-os button') return osBtns;
    if (sel === '#host-presets button') return presetBtns;
    return [];
  };

  let nowMs = 1_700_000_000_000;
  let intervalFn = null;
  let copied = '';
  let nextKeyId = 101;
  let keysChangedCalls = 0;
  let failDeleteStatus = 0;
  const apiCalls = [];
  const api = async (method, path, body) => {
    apiCalls.push({ method, path, body });
    if (method === 'DELETE') {
      if (failDeleteStatus) {
        const err = new Error('delete error');
        err.status = failDeleteStatus;
        throw err;
      }
      return { ok: true };
    }
    const id = nextKeyId++;
    return {
      id,
      join_link: `https://demo.gate.hogman.network/join#k=srvkey${id}&for=share`,
      created_at: Math.floor(nowMs / 1000),
      expires_at: Math.floor(nowMs / 1000) + 7 * 86400,
    };
  };

  const sites = [{ name: 'taken.demo.pens.hogman.network', member: 'alice', note: 'Existing' }];
  const section = createHostBuilderSection({
    doc,
    api,
    clipboard: { writeText: async t => { copied = t; } },
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X)',
    getMe: () => ({
      zone: 'demo.pens.hogman.network',
      this_device: { id: 1, name: 'my-mac' },
      devices: [{ id: 1 }],
    }),
    getIsWork: () => false,
    getCachedSites: () => sites,
    onKeysChanged: async () => { keysChangedCalls += 1; },
    setIntervalFn: fn => { intervalFn = fn; return 1; },
    clearIntervalFn: () => { intervalFn = null; },
    now: () => nowMs,
  });

  // Starts in local mode with Copy disabled until fields are filled; 0 API calls.
  assert.equal(byId['host-remote-cta'].hidden, true);
  assert.equal(byId['host-cmd-box'].hidden, false);
  assert.equal(byId['host-copy'].disabled, true);
  assert.ok(byId['host-mode-hint'].textContent.includes('my-mac'));
  assert.equal(apiCalls.length, 0);

  // Port 8096 (media) chip populates 8096; collision check rejects taken site name.
  byId['host-name'].value = 'taken';
  byId['host-name'].oninput();
  presetBtns[0].onclick();
  assert.equal(byId['host-target'].value, '8096');
  assert.equal(byId['host-name-err'].hidden, false);
  assert.ok(byId['host-name-err'].textContent.includes('already in use'));
  assert.equal(byId['host-copy'].disabled, true);

  // Unused name + folder preset produces short ~/hogman share command (0 API calls).
  byId['host-name'].value = 'photos';
  byId['host-name'].oninput();
  presetBtns[2].onclick(); // ~/Photos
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

  // Switch to Mac/Linux + remote mode: CTA visible, command box hidden, ZERO API calls before explicit click (#2070).
  osBtns[0].onclick();
  modeBtns[1].onclick();
  assert.equal(byId['host-remote-cta'].hidden, false);
  assert.equal(byId['host-cmd-box'].hidden, true);
  assert.equal(byId['host-get-cmd'].disabled, false);
  assert.equal(apiCalls.length, 0);

  // Explicit click on "Get command for that computer" mints key #101 and reveals single command box.
  await byId['host-get-cmd'].onclick();
  assert.deepEqual(apiCalls[0], { method: 'POST', path: '/devices', body: { kind: 'server' } });
  assert.equal(keysChangedCalls, 1);
  assert.equal(byId['host-remote-cta'].hidden, true);
  assert.equal(byId['host-cmd-box'].hidden, false);
  assert.equal(byId['host-copy'].disabled, false);
  assert.equal(byId['host-key-warn'].hidden, false);
  assert.ok(byId['host-link-expires'].textContent.includes('7 days'));
  assert.ok(byId['host-cmd'].textContent.includes(`'k=srvkey101&for=share' share photos ~/Photos --note='Bob\u2019s trips'`));
  assert.equal(byId['host-stdin-link-wrap'].hidden, true);

  // Checking "Keep the one-time key out of shell history" removes secret from command and reveals setup link (#2070).
  byId['host-stdin'].checked = true;
  byId['host-stdin'].onchange();
  assert.ok(byId['host-cmd'].textContent.includes('--link-stdin share photos ~/Photos'));
  assert.ok(!byId['host-cmd'].textContent.includes('srvkey101'), 'stdin command must not embed secret key');
  assert.equal(byId['host-stdin-link-wrap'].hidden, false);
  assert.equal(byId['host-stdin-link'].textContent, 'https://demo.gate.hogman.network/join#k=srvkey101&for=share');

  // Windows + stdin emits -LinkStdin without embedding key.
  osBtns[1].onclick();
  assert.ok(byId['host-cmd'].textContent.includes('-LinkStdin'));
  assert.ok(!byId['host-cmd'].textContent.includes('srvkey101'));
  osBtns[0].onclick();

  // "Generate a fresh command" revokes ONLY key #101 before minting key #102 (#2070, #2093).
  byId['host-stdin'].checked = false;
  byId['host-stdin'].onchange();
  await byId['host-fresh-cmd'].onclick();
  assert.deepEqual(apiCalls[1], { method: 'DELETE', path: '/device-keys/101', body: undefined });
  assert.deepEqual(apiCalls[2], { method: 'POST', path: '/devices', body: { kind: 'server' } });
  assert.ok(byId['host-cmd'].textContent.includes(`'k=srvkey102&for=share'`));
  assert.equal(keysChangedCalls, 2);

  // If DELETE fails with non-404 (500), fresh generate aborts without minting a second key.
  failDeleteStatus = 500;
  await byId['host-fresh-cmd'].onclick();
  assert.equal(apiCalls.length, 4); // only the failed DELETE, no POST
  assert.equal(byId['host-remote-err'].hidden, false);
  assert.ok(byId['host-cmd'].textContent.includes('srvkey102'));

  // If prior key returned 404 (already used/expired), fresh generate proceeds cleanly to mint #103.
  failDeleteStatus = 404;
  await byId['host-fresh-cmd'].onclick();
  assert.deepEqual(apiCalls[4], { method: 'DELETE', path: '/device-keys/102', body: undefined });
  assert.deepEqual(apiCalls[5], { method: 'POST', path: '/devices', body: { kind: 'server' } });
  assert.ok(byId['host-cmd'].textContent.includes('srvkey103'));
  failDeleteStatus = 0;

  // Private random name hides name row and works even if name box held a taken name.
  byId['host-name'].value = 'taken';
  byId['host-private'].checked = true;
  byId['host-private'].onchange();
  assert.equal(byId['host-name-row'].hidden, true);
  assert.equal(byId['host-copy'].disabled, false);
  assert.ok(byId['host-cmd'].textContent.includes('share --private-name ~/Photos'));

  // External cancellation of key #103 clears the box and returns to CTA cleanly.
  section.notifyKeyCancelled(103);
  assert.equal(byId['host-remote-cta'].hidden, false);
  assert.equal(byId['host-cmd-box'].hidden, true);

  // Mint #104 and verify link expiry clears command and returns to CTA cleanly.
  await byId['host-get-cmd'].onclick();
  assert.equal(byId['host-cmd-box'].hidden, false);
  nowMs += 7 * 86400 * 1000 + 1000;
  assert.ok(intervalFn);
  intervalFn();
  assert.equal(byId['host-remote-cta'].hidden, false);
  assert.equal(byId['host-cmd-box'].hidden, true);
  assert.equal(byId['host-key-warn'].hidden, true);
  section.refresh();
});

test('portal and join-page HTML/JS contain zero maxlength/maxLength (I-53 / D-56)', () => {
  const dirs = [
    new URL('../../portal/', import.meta.url),
    new URL('../../join-page/', import.meta.url),
  ];
  const walk = (dirURL) => {
    const out = [];
    for (const ent of fs.readdirSync(dirURL, { withFileTypes: true })) {
      const child = new URL(ent.name + (ent.isDirectory() ? '/' : ''), dirURL);
      if (ent.isDirectory()) out.push(...walk(child));
      else if (/\.(html|js|mjs)$/i.test(ent.name)) out.push(child);
    }
    return out;
  };
  let checked = 0;
  for (const d of dirs) {
    const files = walk(d);
    assert.ok(files.length > 0, `expected HTML/JS files in ${d.pathname}`);
    for (const f of files) {
      checked++;
      const src = fs.readFileSync(f, 'utf8');
      assert.doesNotMatch(src, /\bmaxlength\b/i, `${f.pathname} must not use maxlength/maxLength (I-53 / D-56)`);
    }
  }
  assert.ok(checked >= 5);
});
