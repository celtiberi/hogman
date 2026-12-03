import { copyToClipboard, el, formatTimestamp, setQR, showErrorIn } from './dom.js';

export function createInvitesSection({ doc, api, pressTwice, clipboard, getMe }) {
  const $ = id => doc.getElementById(id);

  async function load() {
    const me = getMe();
    const all = me.is_admin ? await api('GET', '/admin/invites?open=1') : (await api('GET', '/me')).invites;
    const open = (all || []).filter(i => i.state === 'open');
    const ul = $('invites');
    ul.replaceChildren();
    $('invites-title').hidden = open.length === 0;
    for (const i of open) {
      const li = el(doc, 'li');
      li.append(el(doc, 'span', 'grow', i.note || `invite #${i.id}`));
      if (i.role === 'admin') li.append(el(doc, 'span', 'tag', 'admin'));
      li.append(el(doc, 'span', 'muted small', `until ${formatTimestamp(i.expires_at)}`));
      const rv = el(doc, 'button', 'link danger', 'Revoke');
      rv.type = 'button';
      rv.onclick = async () => {
        if (!pressTwice('inv' + i.id, rv, 'Press again to revoke')) return;
        rv.disabled = true;
        $('invite-err').hidden = true;
        try {
          await api('DELETE', '/invites/' + i.id);
        } catch (e) {
          rv.disabled = false;
          showErrorIn(doc, 'invite-err', e);
          return;
        }
        await load().catch(e => showErrorIn(doc, 'invite-err', e));
      };
      li.append(rv);
      ul.append(li);
    }
  }

  $('invite-form').onsubmit = async ev => {
    ev.preventDefault();
    $('invite-err').hidden = true;
    const note = $('invite-note').value.trim();
    if ([...note].length > 256) {
      showErrorIn(doc, 'invite-err', new Error('Invite note must be at most 256 characters.'));
      return;
    }
    $('invite-make').disabled = true;
    try {
      const r = await api('POST', '/invites', { note });
      setQR($('invite-qr'), r.qr_svg, true);
      $('invite-link').textContent = r.url;
      $('invite-exp').textContent = `Works once, until ${formatTimestamp(r.expires_at)}.`;
      $('invite-copy').textContent = 'Copy link';
      $('invite-copy').onclick = () => copyToClipboard(r.url, $('invite-copy'), clipboard);
      const shortVal = r.short_join || r.code || '';
      if ($('invite-copy-code')) {
        if (shortVal) {
          $('invite-copy-code').hidden = false;
          $('invite-copy-code').textContent = 'Copy code';
          $('invite-copy-code').onclick = () => copyToClipboard(shortVal, $('invite-copy-code'), clipboard);
        } else {
          $('invite-copy-code').hidden = true;
        }
      }
      $('invite-new').hidden = false;
      $('invite-note').value = '';
      await load();
    } catch (e) {
      showErrorIn(doc, 'invite-err', e);
    } finally {
      $('invite-make').disabled = false;
    }
  };

  return { load };
}

export function createPenCodeSection({
  doc,
  api,
  pressTwice,
  clipboard,
  getMe,
  getIsWork = () => false,
  onChanged = null,
  onAuditChanged = null,
  onMembersRevoked = null,
}) {
  const $ = id => doc.getElementById(id);
  let currentView = null;
  let userExpanded = false;

  const codeNoun = () => (getIsWork() ? 'join code' : 'pen code');

  const setCardOpen = open => {
    userExpanded = Boolean(open);
    const card = $('pen-code-card');
    if (card) card.hidden = !userExpanded;
    const toggleBtn = $('toggle-pen-code-btn');
    if (toggleBtn) toggleBtn.setAttribute('aria-expanded', String(userExpanded));
  };

  const setInfo = msg => {
    const elInfo = $('pen-code-info');
    if (!elInfo) return;
    elInfo.textContent = msg || '';
    elInfo.hidden = !msg;
  };

  function render(view) {
    currentView = view;
    const me = getMe();
    const card = $('pen-code-card');
    const toggleBtn = $('toggle-pen-code-btn');
    if (!card) return;
    if (!me || !me.is_admin || !me.pen_code_supported || !view) {
      card.hidden = true;
      if (toggleBtn) toggleBtn.hidden = true;
      if (onChanged) onChanged(null);
      return;
    }
    const hasLeak = Boolean(
      (view.open && Array.isArray(view.removable_handles) && view.removable_handles.length > 0) ||
      (view.recent_closed && Array.isArray(view.recent_closed.removable_handles) && view.recent_closed.removable_handles.length > 0),
    );
    if (toggleBtn) {
      toggleBtn.hidden = false;
      if (view.open || hasLeak) userExpanded = true;
      card.hidden = !userExpanded;
      toggleBtn.setAttribute('aria-expanded', String(userExpanded));
    } else {
      card.hidden = false;
    }

    const badge = $('pen-code-badge');
    if (badge) {
      badge.textContent = view.open ? 'Open' : 'Closed';
      badge.className = view.open ? 'here' : 'tag';
    }
    const btnBadge = $('pen-code-btn-badge');
    if (btnBadge) {
      btnBadge.textContent = view.open ? 'Open' : 'Closed';
      btnBadge.className = view.open ? 'here' : 'tag';
    }
    if ($('pen-code-closed')) $('pen-code-closed').hidden = Boolean(view.open);
    if ($('pen-code-open')) $('pen-code-open').hidden = !view.open;

    if (!view.open) {
      if ($('pen-code-qr')) setQR($('pen-code-qr'), '', false);
      const closedCap = $('pen-code-closed-cap');
      if (closedCap) {
        if (typeof view.remaining_capacity === 'number' && view.remaining_capacity <= 0) {
          closedCap.textContent = 'This network has reached its member or device limit right now.';
          closedCap.hidden = false;
        } else if (view.capacity_bottleneck === 'device_cap') {
          const n = view.remaining_capacity;
          closedCap.textContent = `Room for up to ${n} more join${n === 1 ? '' : 's'} right now (limited by device cap: ${view.devices_used}/${view.devices_max} devices used).`;
          closedCap.hidden = false;
        } else {
          closedCap.textContent = '';
          closedCap.hidden = true;
        }
      }
    } else {
      if ($('pen-code-meta')) {
        $('pen-code-meta').textContent =
          `${view.use_count} of ${view.max_uses} used \u00b7 Closes ${formatTimestamp(view.expires_at)}`;
      }
      const capNote = $('pen-code-cap-note');
      if (capNote) {
        const codeRem = Math.max(0, (view.max_uses || 0) - (view.use_count || 0));
        if (typeof view.remaining_capacity === 'number' && view.remaining_capacity < codeRem) {
          const n = view.remaining_capacity;
          capNote.textContent = view.capacity_bottleneck === 'device_cap'
            ? `Up to ${n} more join${n === 1 ? '' : 's'} can connect right now (${view.devices_used}/${view.devices_max} devices used).`
            : `Up to ${n} more join${n === 1 ? '' : 's'} can connect right now (${view.members_used}/${view.members_max} members used).`;
          capNote.hidden = false;
        } else {
          capNote.textContent = '';
          capNote.hidden = true;
        }
      }

      const hiddenAfterRestart = Boolean(view.code_hidden_after_restart || !view.url);
      if ($('pen-code-restart-note')) {
        $('pen-code-restart-note').hidden = !hiddenAfterRestart;
        if (hiddenAfterRestart) {
          $('pen-code-restart-note').textContent =
            `This ${codeNoun()} is still open, but its text isn't saved on disk and was cleared when the server restarted. People who already have it can still join until it closes, or rotate for a fresh ${codeNoun()}.`;
        }
      }
      if ($('pen-code-active-wrap')) {
        $('pen-code-active-wrap').hidden = hiddenAfterRestart;
      }
      if (hiddenAfterRestart) {
        if ($('pen-code-qr')) setQR($('pen-code-qr'), '', false);
      } else {
        if ($('pen-code-qr')) setQR($('pen-code-qr'), view.qr_svg, true);
        if ($('pen-code-url')) $('pen-code-url').textContent = view.url;
        if ($('pen-code-copy-url')) {
          $('pen-code-copy-url').textContent = 'Copy link';
          $('pen-code-copy-url').onclick = () => copyToClipboard(view.url, $('pen-code-copy-url'), clipboard);
        }
        const shortVal = view.short_join || view.code || '';
        if ($('pen-code-copy-code')) {
          $('pen-code-copy-code').textContent = 'Copy code';
          $('pen-code-copy-code').onclick = () => copyToClipboard(shortVal, $('pen-code-copy-code'), clipboard);
        }
        const cliCmd = shortVal ? `~/hogman join ${shortVal}` : '';
        if ($('pen-code-cli')) $('pen-code-cli').textContent = cliCmd;
        if ($('pen-code-copy-cli')) {
          $('pen-code-copy-cli').textContent = 'Copy command';
          $('pen-code-copy-cli').onclick = () => copyToClipboard(cliCmd, $('pen-code-copy-cli'), clipboard);
        }
      }
    }

    let leakTarget = null;
    if (view.open && Array.isArray(view.removable_handles) && view.removable_handles.length > 0) {
      leakTarget = {
        id: view.id,
        isOpen: true,
        handles: view.removable_handles,
        skipped: Array.isArray(view.skipped_admin_handles) ? view.skipped_admin_handles : [],
      };
    } else if (
      view.recent_closed &&
      Array.isArray(view.recent_closed.removable_handles) &&
      view.recent_closed.removable_handles.length > 0
    ) {
      leakTarget = {
        id: view.recent_closed.id,
        isOpen: false,
        handles: view.recent_closed.removable_handles,
        skipped: Array.isArray(view.recent_closed.skipped_admin_handles)
          ? view.recent_closed.skipped_admin_handles
          : [],
      };
    }

    const leakBox = $('pen-code-leak');
    if (leakBox) {
      if (!leakTarget) {
        leakBox.hidden = true;
      } else {
        leakBox.hidden = false;
        const n = leakTarget.handles.length;
        const handlesList = leakTarget.handles.join(', ');
        if ($('pen-code-leak-summary')) {
          $('pen-code-leak-summary').textContent = leakTarget.isOpen
            ? `Leaked ${codeNoun()}? ${n} member${n === 1 ? '' : 's'} joined via this ${codeNoun()}: ${handlesList}.`
            : `Last closed ${codeNoun()} still has ${n} active member${n === 1 ? '' : 's'}: ${handlesList}.`;
        }
        const skipEl = $('pen-code-leak-skipped');
        if (skipEl) {
          if (leakTarget.skipped.length > 0) {
            skipEl.textContent =
              `Promoted admin/owner account${leakTarget.skipped.length === 1 ? '' : 's'} will not be removed automatically: ${leakTarget.skipped.join(', ')}.`;
            skipEl.hidden = false;
          } else {
            skipEl.textContent = '';
            skipEl.hidden = true;
          }
        }
        const revBtn = $('pen-code-revoke-btn');
        if (revBtn) {
          const baseLabel = leakTarget.isOpen
            ? `Close & remove ${n} member${n === 1 ? '' : 's'}`
            : `Remove ${n} member${n === 1 ? '' : 's'}`;
          revBtn.textContent = baseLabel;
          revBtn.disabled = false;
          revBtn.classList.remove('armed');
          const preview = leakTarget.handles.slice(0, 5).join(', ') + (n > 5 ? ', \u2026' : '');
          const confirmLabel = `Remove ${n} member${n === 1 ? '' : 's'} permanently? (${preview})`;
          const key = `pencode-revoke-${leakTarget.id}-${n}`;
          const targetID = leakTarget.id;
          revBtn.onclick = async () => {
            if (!pressTwice(key, revBtn, confirmLabel)) return;
            revBtn.disabled = true;
            if ($('pen-code-err')) $('pen-code-err').hidden = true;
            setInfo('');
            try {
              const rep = await api('POST', '/admin/pen-code/revoke-members', { pen_code_id: targetID });
              const removed = Array.isArray(rep && rep.removed) ? rep.removed : [];
              setInfo(
                removed.length > 0
                  ? `Removed ${removed.length} member${removed.length === 1 ? '' : 's'}: ${removed.join(', ')}.`
                  : 'No removable members found.',
              );
              await load();
              if (onMembersRevoked) await onMembersRevoked();
            } catch (e) {
              revBtn.disabled = false;
              showErrorIn(doc, 'pen-code-err', e);
            }
          };
        }
      }
    }

    if (onChanged) onChanged(view);
  }

  async function load() {
    const me = getMe();
    if (!me || !me.is_admin || !me.pen_code_supported) {
      if ($('pen-code-card')) $('pen-code-card').hidden = true;
      currentView = null;
      if (onChanged) onChanged(null);
      return null;
    }
    if ($('pen-code-err')) $('pen-code-err').hidden = true;
    const view = await api('GET', '/admin/pen-code');
    render(view);
    return view;
  }

  if ($('pen-code-open-form')) {
    $('pen-code-open-form').onsubmit = async ev => {
      ev.preventDefault();
      if ($('pen-code-err')) $('pen-code-err').hidden = true;
      setInfo('');
      const ttl = ($('pen-code-ttl') && $('pen-code-ttl').value) || '24h';
      const rawMax = String(($('pen-code-max-uses') && $('pen-code-max-uses').value) || '').trim();
      const maxUses = Number(rawMax);
      if (!/^[0-9]+$/.test(rawMax) || !Number.isInteger(maxUses) || maxUses < 1 || maxUses > 100) {
        showErrorIn(doc, 'pen-code-err', new Error('Max joins must be a whole number between 1 and 100.'));
        return;
      }
      const btn = $('pen-code-open-btn');
      if (btn) btn.disabled = true;
      try {
        const view = await api('POST', '/admin/pen-code', { ttl, max_uses: maxUses });
        render(view);
        setInfo(`Opened ${codeNoun()}.`);
        if (onAuditChanged) onAuditChanged();
      } catch (e) {
        showErrorIn(doc, 'pen-code-err', e);
      } finally {
        if (btn) btn.disabled = false;
      }
    };
  }

  if ($('pen-code-extend-btn')) {
    $('pen-code-extend-btn').onclick = async () => {
      if ($('pen-code-err')) $('pen-code-err').hidden = true;
      setInfo('');
      const ttl = ($('pen-code-extend-ttl') && $('pen-code-extend-ttl').value) || '24h';
      const btn = $('pen-code-extend-btn');
      btn.disabled = true;
      try {
        const view = await api('POST', '/admin/pen-code/extend', { ttl });
        render(view);
        setInfo(`Extended ${codeNoun()}.`);
        if (onAuditChanged) onAuditChanged();
      } catch (e) {
        showErrorIn(doc, 'pen-code-err', e);
      } finally {
        btn.disabled = false;
      }
    };
  }

  if ($('pen-code-rotate-btn')) {
    $('pen-code-rotate-btn').onclick = async () => {
      const btn = $('pen-code-rotate-btn');
      const key = 'pencode-rotate-' + (currentView && currentView.id ? currentView.id : 0);
      if (!pressTwice(key, btn, 'Rotate? Old code stops working now')) return;
      if ($('pen-code-err')) $('pen-code-err').hidden = true;
      setInfo('');
      const ttl = ($('pen-code-extend-ttl') && $('pen-code-extend-ttl').value) || '24h';
      const maxUses = (currentView && currentView.max_uses) || 10;
      btn.disabled = true;
      try {
        const view = await api('POST', '/admin/pen-code', { ttl, max_uses: maxUses });
        render(view);
        setInfo(`Rotated ${codeNoun()}. The previous code no longer works.`);
        if (onAuditChanged) onAuditChanged();
      } catch (e) {
        showErrorIn(doc, 'pen-code-err', e);
      } finally {
        btn.disabled = false;
      }
    };
  }

  if ($('pen-code-close-btn')) {
    $('pen-code-close-btn').onclick = async () => {
      if ($('pen-code-err')) $('pen-code-err').hidden = true;
      setInfo('');
      const btn = $('pen-code-close-btn');
      btn.disabled = true;
      try {
        const view = await api('DELETE', '/admin/pen-code');
        render(view);
        setInfo(`Closed ${codeNoun()}.`);
        if (onAuditChanged) onAuditChanged();
      } catch (e) {
        showErrorIn(doc, 'pen-code-err', e);
      } finally {
        btn.disabled = false;
      }
    };
  }

  if ($('toggle-pen-code-btn')) {
    $('toggle-pen-code-btn').onclick = () => setCardOpen(!userExpanded);
  }
  if ($('close-pen-code-card')) {
    $('close-pen-code-card').onclick = () => setCardOpen(false);
  }

  return { load, setCardOpen, getView: () => currentView };
}

export function createHerdSection({
  doc,
  api,
  pressTwice,
  getMe,
  getIsWork,
  onAfterKick,
  onAuditChanged,
  onOverviewChanged,
  onPenCodeChanged = null,
}) {
  const $ = id => doc.getElementById(id);
  const herd = { q: '', offset: 0, total: 0, unfilteredTotal: null, seq: 0 };

  function updateCount() {
    const shown = $('members').children.length;
    const isWork = getIsWork();
    $('herd-count').textContent = herd.q
      ? `${herd.total} match${herd.total === 1 ? '' : 'es'} for “${herd.q}”`
      : `${herd.total} ${isWork ? (herd.total === 1 ? 'member' : 'members') : 'in the pen'}${shown < herd.total ? `, showing ${shown}` : ''}`;
    $('herd-more').hidden = shown >= herd.total;
  }

  function updateSoloOwner() {
    const me = getMe();
    $('solo-owner').hidden = !(me.is_owner && me.owners === 1);
  }

  function closeOtherDrawers(except) {
    for (const row of $('members').children) {
      if (row === except) continue;
      const d = row.querySelector('.member-drawer');
      const b = row.querySelector('.manage-btn');
      if (d && !d.hidden) {
        d.hidden = true;
        if (b) {
          b.setAttribute('aria-expanded', 'false');
          b.textContent = 'Manage';
        }
      }
    }
  }

  function memberRow(m) {
    const me = getMe();
    const isWork = getIsWork();
    const li = el(doc, 'li', 'member-row');
    const main = el(doc, 'div', 'member-main');
    const idCol = el(doc, 'div', 'member-id');
    idCol.append(el(doc, 'span', 'member-name', m.handle));
    if (m.role !== 'member') idCol.append(el(doc, 'span', 'tag', m.role));
    if (m.status === 'suspended') idCol.append(el(doc, 'span', 'tag warn', 'suspended'));
    if (m.pen_code_id != null) {
      idCol.append(el(doc, 'span', 'tag', isWork ? 'joined via join code' : 'joined via pen code'));
    }

    const rightCol = el(doc, 'div', 'member-right');
    rightCol.append(el(doc, 'span', 'muted small member-devices', `${m.devices} device${m.devices === 1 ? '' : 's'}`));
    main.append(idCol, rightCol);
    li.append(main);

    if (m.id === me.member.id) {
      rightCol.append(el(doc, 'span', 'here', 'you'));
      return li;
    }
    // An admin can't act on an owner or another admin; the API refuses if tried.
    if (!me.is_owner && m.role !== 'member') return li;

    const drawer = el(doc, 'div', 'member-drawer');
    drawer.hidden = true;

    const makeBtn = (label, danger, action, body, confirmText, after) => {
      const b = el(doc, 'button', danger ? 'link danger' : 'link', label);
      b.type = 'button';
      b.onclick = async () => {
        if (confirmText && !pressTwice(action + m.id, b, confirmText)) return;
        b.disabled = true;
        $('herd-err').hidden = true;
        try {
          await api('POST', `/admin/members/${encodeURIComponent(m.handle)}/${action}`, body || {});
          after();
        } catch (e) {
          b.disabled = false;
          showErrorIn(doc, 'herd-err', e);
        }
      };
      return b;
    };
    const redraw = () => li.replaceWith(memberRow(m));

    const accessGroup = el(doc, 'div', 'drawer-group');
    accessGroup.append(el(doc, 'span', 'drawer-label', 'Access'));
    if (m.status === 'suspended') {
      accessGroup.append(makeBtn('Resume', false, 'resume', null, null, () => {
        m.status = 'active';
        redraw();
        onAuditChanged();
        if (onPenCodeChanged) onPenCodeChanged();
      }));
    } else {
      accessGroup.append(makeBtn('Suspend', false, 'suspend',
        { reason: isWork ? 'suspended from the portal' : 'suspended from the home page' },
        `Suspend ${m.handle}?`, () => {
          m.status = 'suspended';
          redraw();
          onAuditChanged();
          if (onPenCodeChanged) onPenCodeChanged();
        }));
    }
    accessGroup.append(makeBtn(isWork ? 'Remove' : 'Kick', true, 'kick',
      { reason: isWork ? 'removed from the portal' : 'kicked from the home page' },
      isWork ? `Remove ${m.handle} permanently?` : `Kick ${m.handle} for good?`,
      () => {
        li.remove();
        herd.total = Math.max(0, herd.total - 1);
        herd.offset = Math.max(0, herd.offset - 1);
        if (herd.unfilteredTotal !== null) {
          herd.unfilteredTotal = Math.max(0, herd.unfilteredTotal - 1);
        }
        updateCount();
        onOverviewChanged();
        onAfterKick();
      }));
    drawer.append(accessGroup);

    const roleBtns = [];
    if (me.is_owner && m.role !== 'owner') {
      const to = m.role === 'admin' ? 'member' : 'admin';
      roleBtns.push(makeBtn(`Make ${to}`, false, 'role', { role: to }, null, () => {
        m.role = to;
        redraw();
        onAuditChanged();
        if (onPenCodeChanged) onPenCodeChanged();
      }));
    }
    // A second owner keeps the pen recoverable if one device is lost. Owners are
    // fully trusted: they can do everything, including demoting other owners.
    if (me.is_owner && m.role === 'admin') {
      roleBtns.push(makeBtn('Make owner', false, 'role', { role: 'owner' },
        `Make ${m.handle} an owner? Owners can do everything you can, including demoting you.`,
        () => {
          m.role = 'owner';
          me.owners++;
          redraw();
          updateSoloOwner();
          onOverviewChanged();
          onAuditChanged();
          if (onPenCodeChanged) onPenCodeChanged();
        }));
    }
    if (me.is_owner && m.role === 'owner') {
      roleBtns.push(makeBtn('Make admin', false, 'role', { role: 'admin' },
        `Make ${m.handle} an admin instead of an owner?`,
        () => {
          m.role = 'admin';
          me.owners--;
          redraw();
          updateSoloOwner();
          onOverviewChanged();
          onAuditChanged();
          if (onPenCodeChanged) onPenCodeChanged();
        }));
    }
    if (roleBtns.length) {
      const roleGroup = el(doc, 'div', 'drawer-group');
      roleGroup.append(el(doc, 'span', 'drawer-label', 'Role'), ...roleBtns);
      drawer.append(roleGroup);
    }

    const toggle = el(doc, 'button', 'link manage-btn', 'Manage');
    toggle.type = 'button';
    toggle.setAttribute('aria-expanded', 'false');
    toggle.onclick = () => {
      const opening = drawer.hidden;
      if (opening) closeOtherDrawers(li);
      drawer.hidden = !opening;
      toggle.setAttribute('aria-expanded', String(opening));
      toggle.textContent = opening ? 'Close' : 'Manage';
    };
    rightCol.append(toggle);
    li.append(drawer);
    return li;
  }

  async function load(more = false) {
    $('herd-err').hidden = true;
    if (!more) herd.offset = 0;
    const seq = ++herd.seq; // a slow answer to an old search must not win
    const r = await api('GET', `/admin/herd?q=${encodeURIComponent(herd.q)}&offset=${herd.offset}`);
    if (seq !== herd.seq) return;
    if (!more) $('members').replaceChildren();
    for (const m of r.members) $('members').append(memberRow(m));
    herd.total = r.total;
    if (!herd.q) herd.unfilteredTotal = r.total;
    herd.offset += r.members.length;
    updateCount();
    onOverviewChanged();
  }

  let searchTimer = null;
  $('herd-q').oninput = () => {
    clearTimeout(searchTimer);
    const raw = $('herd-q').value.trim().toLowerCase();
    if ([...raw].length > 32) {
      showErrorIn(doc, 'herd-err', new Error('Search query is too long (max 32 characters).'));
      return;
    }
    $('herd-err').hidden = true;
    searchTimer = setTimeout(() => {
      herd.q = raw;
      load(false).catch(e => showErrorIn(doc, 'herd-err', e));
    }, 250);
  };
  $('herd-form').onsubmit = ev => ev.preventDefault();
  $('herd-more').onclick = () => load(true).catch(e => showErrorIn(doc, 'herd-err', e));

  return { load, updateSoloOwner, getState: () => herd };
}

const AUDIT_ACTION_LABELS = {
  'member.add': 'member added',
  'member.role': 'role changed',
  'member.suspend': 'suspended',
  'member.resume': 'resumed',
  'member.kick': 'removed',
  'invite.mint': 'invite created',
  'invite.revoke': 'invite revoked',
  'invite.redeem': 'invite redeemed',
  'pen_code.open': 'pen code opened',
  'pen_code.rotate': 'pen code rotated',
  'pen_code.extend': 'pen code extended',
  'pen_code.close': 'pen code closed',
  'pen_code.auto_close': 'pen code auto-closed',
  'pen_code.redeem': 'pen code redeemed',
  'pen_code.revoke_members': 'pen code members removed',
  'pen_code.brute_force_alert': 'failed pen-code burst',
  'device.key': 'device link created',
  'device.key_revoke': 'device link cancelled',
  'device.join': 'device joined',
  'device.remove': 'device removed',
  'device.gone': 'device left',
  'device.reject': 'device rejected',
  'name.claim': 'site added',
  'name.note': 'site note updated',
  'name.release': 'site removed',
  'acme.eab': 'cert fallback issued',
  'pen.delete.token': 'delete link created',
};

const WORK_AUDIT_ACTION_LABELS = {
  'pen_code.open': 'join code opened',
  'pen_code.rotate': 'join code rotated',
  'pen_code.extend': 'join code extended',
  'pen_code.close': 'join code closed',
  'pen_code.auto_close': 'join code auto-closed',
  'pen_code.redeem': 'join code redeemed',
  'pen_code.revoke_members': 'join code members removed',
  'pen_code.brute_force_alert': 'failed join-code burst',
};

export function createAuditSection({ doc, api, getIsWork = () => false }) {
  const $ = id => doc.getElementById(id);
  let cached = [];
  let shown = 25;

  function render() {
    const ul = $('audit-list');
    ul.replaceChildren();
    const slice = cached.slice(0, shown);
    const isWork = getIsWork();
    $('audit-count').textContent = cached.length
      ? `${slice.length}${slice.length < cached.length ? ' of ' + cached.length : ''} event${cached.length === 1 ? '' : 's'}`
      : '';
    $('audit-empty').hidden = cached.length > 0;
    $('audit-more').hidden = slice.length >= cached.length;

    for (const a of slice) {
      const li = el(doc, 'li', 'audit-row');
      const main = el(doc, 'div', 'audit-main');
      const head = el(doc, 'div', 'audit-head');
      const rawAct = a.action || 'event';
      const label = (isWork && WORK_AUDIT_ACTION_LABELS[rawAct]) || AUDIT_ACTION_LABELS[rawAct] || rawAct;
      const isWarn = rawAct.includes('kick') || rawAct.includes('suspend') || rawAct.includes('revoke') || rawAct.includes('reject') || rawAct.includes('delete') || rawAct.includes('auto_close') || rawAct.includes('brute_force');
      head.append(el(doc, 'span', isWarn ? 'tag warn' : 'tag', label));
      const summary = a.target ? `${a.actor || 'system'} → ${a.target}` : (a.actor || 'system');
      head.append(el(doc, 'span', 'audit-summary', summary));
      main.append(head);
      if (a.detail) {
        main.append(el(doc, 'div', 'muted small audit-detail', a.detail));
      }
      const ts = el(doc, 'span', 'muted small audit-time', a.at ? formatTimestamp(a.at) : '');
      li.append(main, ts);
      ul.append(li);
    }
  }

  async function load() {
    $('audit-err').hidden = true;
    const log = await api('GET', '/admin/audit?limit=250');
    cached = Array.isArray(log) ? log : [];
    render();
  }

  $('audit-more').onclick = () => {
    shown += 25;
    render();
  };
  $('audit-refresh').onclick = () => load().catch(e => showErrorIn(doc, 'audit-err', e));

  return { load, render };
}
