import {
  copyToClipboard,
  el,
  formatDuration,
  formatTimeLeft,
  formatTimestamp,
  presenceBadge,
  setQR,
  showErrorIn,
} from './dom.js';

export function renderPendingDeviceKeys({
  doc,
  api,
  pressTwice,
  wrapId,
  listId,
  errId,
  keyPrefix,
  showMember = false,
  onAfterCancel,
}, keys) {
  const $ = id => doc.getElementById(id);
  const wrap = $(wrapId);
  const ul = $(listId);
  if (!wrap || !ul) return;
  const list = Array.isArray(keys) ? keys : [];
  ul.replaceChildren();
  wrap.hidden = list.length === 0;
  if ($(errId)) $(errId).hidden = true;

  for (const k of list) {
    const li = el(doc, 'li', 'pending-key-row');
    const main = el(doc, 'div', 'pending-key-main');
    const head = el(doc, 'div', 'pending-key-head');
    head.append(el(doc, 'span', 'tag', k.kind || 'personal'));
    if (showMember && k.member) {
      head.append(el(doc, 'span', 'member-name', k.member));
    }
    const expText = k.expires_at ? `Waiting to be used \u2014 expires ${formatTimestamp(k.expires_at)}` : 'Waiting to be used';
    head.append(el(doc, 'span', 'grow', expText));
    main.append(head);

    const metaParts = [`#${k.id}`];
    if (k.created_at) metaParts.push(`created ${formatTimestamp(k.created_at)}`);
    main.append(el(doc, 'div', 'muted small pending-key-meta', metaParts.join(' \u00b7 ')));

    const cancelBtn = el(doc, 'button', 'link danger', 'Cancel');
    cancelBtn.type = 'button';
    cancelBtn.onclick = async () => {
      if (!pressTwice(keyPrefix + k.id, cancelBtn, 'Press again to cancel')) return;
      cancelBtn.disabled = true;
      if ($(errId)) $(errId).hidden = true;
      try {
        await api('DELETE', '/device-keys/' + k.id);
      } catch (e) {
        if (!e || e.status !== 404) {
          cancelBtn.disabled = false;
          if ($(errId)) showErrorIn(doc, errId, e);
          return;
        }
      }
      if (onAfterCancel) await onAfterCancel(k.id);
    };
    li.append(main, cancelBtn);
    ul.append(li);
  }
}

export function renderMyDevices({
  doc,
  api,
  pressTwice,
  isWork = false,
  onAfterDelete,
  onAfterCancelKey,
}, me) {
  const $ = id => doc.getElementById(id);
  if (!me.devices) return; // servers get a short answer and no device controls
  $('mine').hidden = false;

  const hint = $('device-card-hint');
  if (hint) {
    const ttl = formatDuration(me.device_key_ttl_seconds);
    const validClause = ttl ? ` (valid ${ttl})` : '';
    hint.textContent = isWork
      ? `Connect another Mac, Linux, or Windows workstation under your account. Works once${validClause} \u2014 cancel it here any time before it's used.`
      : `Connect another Mac, Linux, or Windows computer as you so you can browse and manage this pen from it. Works once${validClause} \u2014 cancel it here any time before it's used.`;
  }

  const ul = $('devices');
  ul.replaceChildren();
  for (const d of me.devices) {
    const li = doc.createElement('li');
    const name = el(doc, 'span', 'grow', d.name);
    const kind = el(doc, 'span', 'tag', d.kind);
    li.append(name, kind);
    if (d.id === me.this_device.id) {
      li.append(el(doc, 'span', 'here', 'this device'));
    } else {
      const rm = el(doc, 'button', 'link danger', 'Remove');
      rm.type = 'button';
      rm.onclick = async () => {
        if (!pressTwice('mydev' + d.id, rm, `Remove ${d.name}?`)) return;
        rm.disabled = true;
        $('adderr').hidden = true;
        try {
          await api('DELETE', '/devices/' + d.id);
        } catch (e) {
          rm.disabled = false;
          showErrorIn(doc, 'adderr', e);
          return;
        }
        await onAfterDelete();
      };
      li.append(rm);
    }
    ul.append(li);
  }

  renderPendingDeviceKeys({
    doc,
    api,
    pressTwice,
    wrapId: 'my-pending-keys-wrap',
    listId: 'my-pending-keys',
    errId: 'my-pending-keys-err',
    keyPrefix: 'mykey',
    showMember: false,
    onAfterCancel: onAfterCancelKey,
  }, me.pending_device_keys);
}

export function createDeviceLinkAdder({
  doc,
  api,
  clipboard,
  setIntervalFn = (fn, ms) => setInterval(fn, ms),
  clearIntervalFn = id => clearInterval(id),
  now = () => Date.now(),
  onKeyCreated,
}) {
  const $ = id => doc.getElementById(id);
  let timer = null;
  let activeKeyId = null;

  function clearActiveLink() {
    activeKeyId = null;
    clearIntervalFn(timer);
    timer = null;
    if ($('newlink')) $('newlink').hidden = true;
    if ($('linktext')) $('linktext').textContent = '';
    if ($('qr')) setQR($('qr'), '', false);
  }

  async function addPersonal() {
    $('adderr').hidden = true;
    $('add-personal').disabled = true;
    try {
      const r = await api('POST', '/devices', { kind: 'personal' });
      activeKeyId = r.id ?? null;
      setQR($('qr'), r.join_qr_svg, true);
      if ($('computer-line')) {
        $('computer-line').textContent = 'Open this link on your other computer and follow the steps:';
      }
      $('linktext').textContent = r.join_link;
      $('newlink').hidden = false;
      $('copy').onclick = () => copyToClipboard(r.join_link, $('copy'), clipboard);
      $('copy').textContent = 'Copy link';
      clearIntervalFn(timer);
      const tick = () => {
        const leftText = formatTimeLeft(r.expires_at, now());
        if (!leftText) {
          $('expires').textContent = 'Expired. Make a new one.';
          $('qr').classList.add('expired');
          clearIntervalFn(timer);
          timer = null;
          return;
        }
        $('expires').textContent = `Works once \u00b7 expires in ${leftText} (${formatTimestamp(r.expires_at)}).`;
      };
      $('qr').classList.remove('expired');
      tick();
      timer = setIntervalFn(tick, 15000);
      if (onKeyCreated) {
        await Promise.resolve(onKeyCreated(r)).catch(() => {});
      }
    } catch (e) {
      showErrorIn(doc, 'adderr', e);
    } finally {
      $('add-personal').disabled = false;
    }
  }

  $('add-personal').onclick = () => addPersonal();
  return {
    add: addPersonal,
    notifyKeyCancelled(id) {
      if (activeKeyId != null && activeKeyId === id) {
        clearActiveLink();
      }
    },
  };
}

export function createAdminDevicesSection({
  doc,
  api,
  pressTwice,
  getMe,
  onAfterDelete,
  onAfterCancelKey,
  onLoaded,
}) {
  const $ = id => doc.getElementById(id);
  let cached = [];
  let cachedPendingKeys = [];
  const filter = { q: '', kind: 'all' };

  function render() {
    const me = getMe();
    const ul = $('all-devices-list');
    ul.replaceChildren();
    const { q, kind } = filter;
    const filtered = cached.filter(d => {
      if (kind !== 'all' && d.kind !== kind) return false;
      if (!q) return true;
      const hay = `${d.name || ''} ${d.member || ''} ${d.ipv4 || ''} ${d.kind || ''}`.toLowerCase();
      return hay.includes(q);
    });
    const onlineCount = cached.filter(d => d.online === true).length;
    const hasPresence = cached.some(d => typeof d.online === 'boolean');
    $('all-devices-count').textContent = hasPresence
      ? `${onlineCount} online · ${filtered.length}/${cached.length} shown`
      : `${filtered.length}${filtered.length === cached.length ? '' : '/' + cached.length} device${filtered.length === 1 ? '' : 's'}`;
    $('all-devices-empty').hidden = filtered.length > 0;

    for (const d of filtered) {
      const li = el(doc, 'li', 'device-row');
      const main = el(doc, 'div', 'device-main');
      const titleRow = el(doc, 'div', 'device-title');
      titleRow.append(el(doc, 'span', 'member-name', d.name || `device #${d.id}`));
      titleRow.append(el(doc, 'span', 'tag', d.kind || 'personal'));
      const badge = presenceBadge(doc, d.online, d.last_seen);
      if (badge) titleRow.append(badge);
      main.append(titleRow);

      const metaParts = [];
      if (d.member) metaParts.push(d.member);
      if (d.ipv4) metaParts.push(d.ipv4);
      if (d.created_at) metaParts.push(`added ${formatTimestamp(d.created_at)}`);
      main.append(el(doc, 'div', 'muted small device-meta', metaParts.join(' · ')));

      const right = el(doc, 'div', 'device-right');
      if (me && me.this_device && d.id === me.this_device.id) {
        right.append(el(doc, 'span', 'here', 'this device'));
      } else {
        const rm = el(doc, 'button', 'link danger', 'Remove');
        rm.type = 'button';
        rm.onclick = async () => {
          if (!pressTwice('admdev' + d.id, rm, `Remove ${d.name}?`)) return;
          rm.disabled = true;
          $('all-devices-err').hidden = true;
          try {
            await api('DELETE', '/devices/' + d.id);
          } catch (e) {
            rm.disabled = false;
            showErrorIn(doc, 'all-devices-err', e);
            return;
          }
          await onAfterDelete();
        };
        right.append(rm);
      }
      li.append(main, right);
      ul.append(li);
    }

    renderPendingDeviceKeys({
      doc,
      api,
      pressTwice,
      wrapId: 'admin-pending-keys-wrap',
      listId: 'admin-pending-keys',
      errId: 'admin-pending-keys-err',
      keyPrefix: 'admkey',
      showMember: true,
      onAfterCancel: onAfterCancelKey || onAfterDelete,
    }, cachedPendingKeys);
  }

  async function loadPendingKeys() {
    const keys = await api('GET', '/admin/device-keys');
    cachedPendingKeys = Array.isArray(keys) ? keys : [];
    render();
  }

  async function load() {
    $('all-devices-err').hidden = true;
    const [ds, keys] = await Promise.all([
      api('GET', '/admin/devices'),
      api('GET', '/admin/device-keys').catch(() => []),
    ]);
    cached = Array.isArray(ds) ? ds : [];
    cachedPendingKeys = Array.isArray(keys) ? keys : [];
    render();
    onLoaded(cached);
  }

  $('all-devices-q').oninput = () => {
    const raw = $('all-devices-q').value.trim().toLowerCase();
    if ([...raw].length > 64) {
      showErrorIn(doc, 'all-devices-err', new Error('Filter query is too long (max 64 characters).'));
      return;
    }
    $('all-devices-err').hidden = true;
    filter.q = raw;
    render();
  };
  $('all-devices-kind').addEventListener('click', ev => {
    const btn = ev.target.closest('button[data-kind]');
    if (!btn) return;
    filter.kind = btn.dataset.kind;
    $('all-devices-kind').querySelectorAll('button[data-kind]').forEach(b => {
      const active = b === btn;
      b.classList.toggle('active', active);
      b.setAttribute('aria-pressed', String(active));
    });
    render();
  });
  $('all-devices-refresh').onclick = () => load().catch(e => showErrorIn(doc, 'all-devices-err', e));

  return { load, loadPendingKeys, render, getCached: () => cached, getPendingKeys: () => cachedPendingKeys };
}
