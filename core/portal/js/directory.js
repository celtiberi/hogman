import { copyToClipboard, el, formatTimestamp, formatUTCDate, presenceBadge, showErrorIn } from './dom.js';

export function renderOverview(doc, { me, herd, cachedSites, cachedAdminDevices, penCodeView = null, isWork = false }) {
  if (!me || !me.is_admin) return;
  const $ = id => doc.getElementById(id);
  $('overview').hidden = false;

  const pcBanner = $('overview-pen-code-badge');
  if (pcBanner) {
    if (penCodeView && penCodeView.open) {
      const label = isWork ? 'Join code is open' : 'Pen code is open';
      pcBanner.textContent =
        `${label} \u00b7 ${penCodeView.use_count} of ${penCodeView.max_uses} used \u00b7 Closes ${formatTimestamp(penCodeView.expires_at)} \u00b7 Manage \u2192`;
      pcBanner.hidden = false;
    } else {
      pcBanner.textContent = '';
      pcBanner.hidden = true;
    }
  }

  const totalMembers = herd.q ? herd.unfilteredTotal : herd.total;
  if (totalMembers !== null) {
    $('stat-members').textContent = String(totalMembers);
  }
  const membersSub = $('stat-members-sub');
  if (typeof me.owners === 'number' && me.owners > 0) {
    membersSub.textContent = me.owners === 1
      ? (me.is_owner ? '1 owner — appoint a backup' : '1 owner — no backup')
      : `${me.owners} owners`;
    membersSub.classList.toggle('warn-text', me.owners === 1);
  } else {
    membersSub.textContent = '';
    membersSub.classList.remove('warn-text');
  }

  const devs = cachedAdminDevices || [];
  const hasPresence = devs.some(d => typeof d.online === 'boolean');
  if (hasPresence) {
    const online = devs.filter(d => d.online === true).length;
    $('stat-devices').textContent = `${online} / ${devs.length}`;
    $('stat-devices-sub').textContent = 'online now';
  } else {
    const personal = devs.filter(d => d.kind === 'personal').length;
    const servers = devs.filter(d => d.kind === 'server').length;
    $('stat-devices').textContent = String(devs.length);
    $('stat-devices-sub').textContent = `${personal} personal · ${servers} server${servers === 1 ? '' : 's'}`;
  }

  const sites = cachedSites || [];
  const sitePresence = sites.some(s => typeof s.online === 'boolean');
  if (sitePresence) {
    const up = sites.filter(s => s.online === true).length;
    $('stat-sites').textContent = `${up} / ${sites.length}`;
    $('stat-sites-sub').textContent = 'reachable now';
  } else {
    $('stat-sites').textContent = String(sites.length);
    $('stat-sites-sub').textContent = 'HTTPS (:443) only';
  }

  const b = me.billing;
  const planLabel = b && b.plan
    ? (b.plan === 'work' ? 'Work' : (b.plan === 'personal' ? 'Personal' : (b.plan === 'free' ? 'Free' : String(b.plan))))
    : '';
  $('stat-plan-label').textContent = planLabel ? 'Plan & status' : 'Status';
  const planSub = $('stat-plan-sub');
  planSub.classList.remove('warn-text');
  if (b && b.state === 'grace') {
    $('stat-plan').textContent = planLabel ? `${planLabel} · Grace` : 'Grace period';
    const graceDate = formatUTCDate(b.grace_until);
    planSub.textContent = graceDate
      ? `Sleeps ${graceDate}`
      : 'Renewal needed';
    planSub.classList.add('warn-text');
  } else if (b && b.state === 'renew_only') {
    $('stat-plan').textContent = 'Renewal window';
    planSub.textContent = 'Temporary wake';
    planSub.classList.add('warn-text');
  } else if (b && b.state === 'active') {
    $('stat-plan').textContent = planLabel || 'Active';
    const paidDate = formatUTCDate(b.paid_until);
    planSub.textContent = paidDate
      ? `Paid until ${paidDate}`
      : 'Current';
  } else {
    $('stat-plan').textContent = planLabel || 'Active';
    planSub.textContent = 'Private HTTPS only';
  }
}

export function renderDirectory(doc, sites, optsOrNowMs = {}) {
  const opts = typeof optsOrNowMs === 'number' ? { nowMs: optsOrNowMs } : (optsOrNowMs || {});
  const {
    nowMs = Date.now(),
    api = null,
    pressTwice = null,
    clipboard = globalThis.navigator?.clipboard,
    onAfterChange = null,
  } = opts;
  const $ = id => doc.getElementById(id);
  const list = Array.isArray(sites) ? sites : [];
  $('sites').hidden = false;
  $('sites-err').hidden = true;
  const ul = $('directory');
  ul.replaceChildren();
  $('sites-empty').hidden = list.length > 0;
  const setSitesInfo = msg => {
    const info = $('sites-info');
    if (!info) return;
    info.textContent = msg || '';
    info.hidden = !msg;
  };

  for (const s of list) {
    const li = doc.createElement('li');
    const main = doc.createElement('div');
    main.className = 'site-main';
    const head = el(doc, 'div', 'site-head');
    const a = doc.createElement('a');
    const siteURL = 'https://' + s.name;
    a.href = siteURL;
    a.rel = 'noopener';
    const hasPrivateLabel = Boolean(s.private && s.note);
    a.className = hasPrivateLabel ? 'site-link site-link-label' : 'site-link';
    a.textContent = hasPrivateLabel ? s.note : s.name;
    head.append(a);
    const badge = presenceBadge(doc, s.online, s.last_seen, nowMs);
    if (badge) head.append(badge);
    main.append(head);
    if (hasPrivateLabel) {
      const host = doc.createElement('div');
      host.className = 'muted small site-host';
      host.textContent = s.name;
      main.append(host);
    } else if (s.note) {
      const note = doc.createElement('div');
      note.className = 'muted small';
      note.textContent = s.note;
      main.append(note);
    }

    const foot = el(doc, 'div', 'site-foot');
    const by = el(doc, 'span', 'muted small site-owner', `run by ${s.member}`);
    const actions = el(doc, 'div', 'site-actions');

    const copyBtn = el(doc, 'button', 'link small', 'Copy URL');
    copyBtn.type = 'button';
    copyBtn.onclick = () => copyToClipboard(siteURL, copyBtn, clipboard);
    actions.append(copyBtn);

    if (s.can_manage && api && s.short_name) {
      const editBtn = el(doc, 'button', 'link small', s.note ? 'Edit note' : 'Add note');
      editBtn.type = 'button';
      editBtn.onclick = () => {
        if (main.dataset && main.dataset.editing === '1') return;
        if (main.dataset) main.dataset.editing = '1';
        editBtn.hidden = true;
        const form = el(doc, 'form', 'site-note-form');
        const input = el(doc, 'input', 'site-note-input');
        input.type = 'text';
        input.value = s.note || '';
        input.placeholder = s.private ? 'Label shown in directory' : 'Short description (optional)';
        const saveBtn = el(doc, 'button', 'small primary', 'Save');
        saveBtn.type = 'submit';
        const cancelBtn = el(doc, 'button', 'link small', 'Cancel');
        cancelBtn.type = 'button';
        const closeEditor = () => {
          if (main.dataset) delete main.dataset.editing;
          editBtn.hidden = false;
          if (form.remove) form.remove();
        };
        cancelBtn.onclick = closeEditor;
        form.onsubmit = async ev => {
          if (ev && ev.preventDefault) ev.preventDefault();
          saveBtn.disabled = cancelBtn.disabled = true;
          $('sites-err').hidden = true;
          setSitesInfo('');
          try {
            await api('PATCH', '/names/' + encodeURIComponent(s.short_name), { note: input.value });
          } catch (e) {
            saveBtn.disabled = cancelBtn.disabled = false;
            showErrorIn(doc, 'sites-err', e);
            return;
          }
          if (onAfterChange) await onAfterChange();
        };
        form.append(input, saveBtn, cancelBtn);
        main.append(form);
        if (input.focus) input.focus();
      };
      actions.append(editBtn);

      if (pressTwice) {
        const rmBtn = el(doc, 'button', 'link danger small', 'Remove');
        rmBtn.type = 'button';
        const label = hasPrivateLabel ? s.note : s.short_name;
        const confirmLabel = s.remove_device_id
          ? `Remove ${label} and disconnect its server?`
          : `Remove ${label}?`;
        rmBtn.onclick = async () => {
          if (!pressTwice('site:' + s.name, rmBtn, confirmLabel)) return;
          rmBtn.disabled = true;
          $('sites-err').hidden = true;
          setSitesInfo('');
          try {
            if (s.remove_device_id) {
              await api('DELETE', '/devices/' + s.remove_device_id + '?only_name=' + encodeURIComponent(s.short_name));
              setSitesInfo(`Removed ${s.name} and disconnected its server (run "hogman share stop ${s.short_name}" on its host computer to clean up local files).`);
            } else {
              await api('DELETE', '/names/' + encodeURIComponent(s.short_name));
              setSitesInfo(`Released ${s.name}.`);
            }
          } catch (e) {
            rmBtn.disabled = false;
            showErrorIn(doc, 'sites-err', e);
            return;
          }
          if (onAfterChange) await onAfterChange();
        };
        actions.append(rmBtn);
      }
    }

    foot.append(by, actions);
    li.append(main, foot);
    ul.append(li);
  }
}
