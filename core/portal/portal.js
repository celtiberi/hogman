import { createApiClient } from './js/api.js';
import { renderBillingBanner, renderPenDelete, renderSettingsPlan } from './js/billing.js';
import { createDeviceLinkAdder, createDevicesSection } from './js/devices.js';
import { renderDirectory, renderOverview } from './js/directory.js';
import { createPressTwice, showErrorIn } from './js/dom.js';
import { createHostBuilderSection } from './js/host_builder.js';
import { createAuditSection, createHerdSection, createInvitesSection, createPenCodeSection } from './js/members.js';
import { applyWorkTheme } from './js/theme.js';

export const PORTAL_VIEWS = Object.freeze(['sites', 'devices', 'members', 'activity', 'settings']);

// Strict static allowlist mapping URL hashes to known views. Unknown hashes
// (including any secret-like fragments such as #k=, #c=, #d=, #s=, #i=) are
// never echoed to the DOM and always fall back to 'sites'.
const HASH_VIEW_ALIASES = Object.freeze({
  sites: { view: 'sites', openHost: false },
  host: { view: 'sites', openHost: true },
  devices: { view: 'devices', openHost: false },
  mine: { view: 'devices', openHost: false },
  'all-devices': { view: 'devices', openHost: false },
  members: { view: 'members', openHost: false },
  herd: { view: 'members', openHost: false },
  invite: { view: 'members', openHost: false, openInvite: true },
  activity: { view: 'activity', openHost: false },
  audit: { view: 'activity', openHost: false },
  settings: { view: 'settings', openHost: false },
  'pen-delete': { view: 'settings', openHost: false },
});

export function canAccessView(view, me) {
  if (view === 'sites') return true;
  if (!me || !me.devices) return false;
  if (view === 'devices' || view === 'settings') return true;
  if (view === 'members') return Boolean(me.is_admin || me.can_invite);
  if (view === 'activity') return Boolean(me.is_admin);
  return false;
}

export function resolvePortalView(rawHash, me) {
  const key = String(rawHash || '').replace(/^#/, '').trim().toLowerCase();
  const entry = Object.prototype.hasOwnProperty.call(HASH_VIEW_ALIASES, key)
    ? HASH_VIEW_ALIASES[key]
    : null;
  if (!entry) return { view: 'sites', openHost: false, openInvite: false };
  if (!canAccessView(entry.view, me)) {
    return { view: 'sites', openHost: false, openInvite: false };
  }
  return {
    view: entry.view,
    openHost: Boolean(entry.openHost),
    openInvite: Boolean(entry.openInvite),
  };
}

export function initPortal({
  doc = document,
  win = typeof window !== 'undefined' ? window : null,
  loc = typeof location !== 'undefined' ? location : { hash: '' },
  fetchFn = fetch,
  clipboard = navigator.clipboard,
  navigate = url => { location.href = url; },
  setIntervalFn = (fn, ms) => setInterval(fn, ms),
  clearIntervalFn = id => clearInterval(id),
  nowFn = () => Date.now(),
  autoRefreshIntervalMs = 15000,
  autoRefreshMinGapMs = 2000,
} = {}) {
  const $ = id => doc.getElementById(id);
  const api = createApiClient(fetchFn);
  const pressTwice = createPressTwice();

  let me = null;
  let isWork = false;
  let workApplied = false;
  let cachedSites = [];
  let lastDirectoryJSON = null;
  let lastMeJSON = null;
  let activeView = 'sites';
  let hostOpen = false;
  let inviteCardOpen = false;
  let drawerOpen = false;
  let autoRefreshTimer = null;
  let autoRefreshActive = false;
  let autoRefreshInFlight = false;
  let lastAutoRefreshAt = 0;

  const isDirectoryBusy = () => Boolean(
    doc.querySelector && doc.querySelector('#directory [data-editing="1"], #directory .armed'),
  );
  const isDevicesBusy = () => Boolean(
    doc.querySelector && doc.querySelector('#devices-panel .armed'),
  );

  const setDrawerOpen = open => {
    drawerOpen = Boolean(open);
    const sb = $('sidebar');
    if (sb && sb.classList) sb.classList.toggle('open', drawerOpen);
    const bd = $('nav-backdrop');
    if (bd) bd.hidden = !drawerOpen;
    const tog = $('nav-toggle');
    if (tog) tog.setAttribute('aria-expanded', String(drawerOpen));
  };

  const setHostOpen = open => {
    hostOpen = Boolean(open);
    if ($('host')) $('host').hidden = !hostOpen;
    const btn = $('toggle-host-btn');
    if (btn) btn.setAttribute('aria-expanded', String(hostOpen));
  };

  const setInviteCardOpen = open => {
    inviteCardOpen = Boolean(open);
    if ($('invite-card')) $('invite-card').hidden = !inviteCardOpen;
    const btn = $('toggle-invite-btn');
    if (btn) btn.setAttribute('aria-expanded', String(inviteCardOpen));
  };

  const applyView = (view, { openHost = false, openInvite = false, openPenCode = false } = {}) => {
    const target = canAccessView(view, me) ? view : 'sites';
    activeView = target;
    for (const v of PORTAL_VIEWS) {
      const pane = $('view-' + v);
      if (pane) pane.hidden = v !== target;
      const navLink = $('nav-' + v);
      if (navLink) {
        const active = v === target;
        if (navLink.classList) navLink.classList.toggle('active', active);
        if (active) navLink.setAttribute('aria-current', 'page');
        else if (navLink.removeAttribute) navLink.removeAttribute('aria-current');
      }
    }
    if (target === 'sites' && openHost) setHostOpen(true);
    if (target === 'members' && openInvite) setInviteCardOpen(true);
    if (target === 'members' && openPenCode) penCodeSection.setCardOpen(true);
    setDrawerOpen(false);
  };

  const syncViewFromHash = () => {
    if (me && me.billing && me.billing.state === 'renew_only') return;
    const resolved = resolvePortalView(loc && loc.hash ? loc.hash : '', me);
    applyView(resolved.view, { openHost: resolved.openHost, openInvite: resolved.openInvite });
  };

  const updateNavVisibility = () => {
    const isPersonal = Boolean(me && me.devices);
    const renewOnly = Boolean(me && me.billing && me.billing.state === 'renew_only');
    if ($('nav-sites')) $('nav-sites').hidden = renewOnly;
    if ($('nav-devices')) $('nav-devices').hidden = renewOnly || !isPersonal;
    if ($('nav-members')) $('nav-members').hidden = renewOnly || !isPersonal || !(me.is_admin || me.can_invite);
    if ($('nav-activity')) $('nav-activity').hidden = renewOnly || !isPersonal || !me.is_admin;
    if ($('nav-settings')) $('nav-settings').hidden = renewOnly || !isPersonal;
  };

  const refreshOverview = () => renderOverview(doc, {
    me,
    herd: herdSection.getState(),
    cachedSites,
    cachedAdminDevices: devicesSection.getCached(),
    penCodeView: penCodeSection.getView(),
    isWork,
  });

  const renderProfile = () => {
    if (me.network && me.network.theme === 'work') {
      isWork = true;
      if (!workApplied) {
        workApplied = true;
        applyWorkTheme(doc);
      }
    }
    if ($('hello')) {
      $('hello').textContent = isWork ? `Signed in as ${me.member.handle}` : `You're in, ${me.member.handle}.`;
    }
    if ($('whoami')) {
      $('whoami').textContent = `${me.member.handle} \u00b7 ${me.this_device.name}`;
    }
    if (doc.querySelectorAll) {
      doc.querySelectorAll('.zone').forEach(node => { node.textContent = me.zone; });
    }
    updateNavVisibility();
    devicesSection.render();
    renderSettingsPlan({ doc, api, navigate }, me, isWork);
    hostBuilderSection.refresh();
  };

  const refreshPendingViews = async () => {
    const tasks = [refreshMeAndDelete()];
    if (me && me.is_admin) {
      tasks.push(devicesSection.loadPendingKeys(), auditSection.load());
    }
    await Promise.allSettled(tasks);
  };

  const handleKeyCancelled = async id => {
    deviceAdder.notifyKeyCancelled(id);
    hostBuilderSection.notifyKeyCancelled(id);
    await refreshPendingViews();
  };

  const loadDirectory = async ({ force = true } = {}) => {
    const sites = await api('GET', '/directory');
    const list = Array.isArray(sites) ? sites : [];
    const snap = JSON.stringify(list);
    if (!force) {
      if (snap === lastDirectoryJSON) return false;
      if (isDirectoryBusy()) return false;
    }
    lastDirectoryJSON = snap;
    cachedSites = list;
    renderDirectory(doc, cachedSites, {
      api,
      pressTwice,
      clipboard,
      onAfterChange: async () => {
        const tasks = [loadDirectory(), refreshMeAndDelete()];
        if (me && me.is_admin) {
          tasks.push(devicesSection.load(), auditSection.load());
        }
        await Promise.allSettled(tasks);
      },
    });
    refreshOverview();
    hostBuilderSection.refresh();
    return true;
  };

  const refreshMeAndDelete = async ({ force = true } = {}) => {
    const fresh = await api('GET', '/me');
    const snap = JSON.stringify(fresh);
    if (!force) {
      if (snap === lastMeJSON) return false;
      if (isDevicesBusy()) return false;
    }
    lastMeJSON = snap;
    me = fresh;
    renderProfile();
    renderPenDelete({ doc, api, navigate }, me);
    refreshOverview();
    return true;
  };

  const deviceAdder = createDeviceLinkAdder({
    doc,
    api,
    clipboard,
    onKeyCreated: () => refreshPendingViews(),
  });

  const hostBuilderSection = createHostBuilderSection({
    doc,
    api,
    clipboard,
    getMe: () => me,
    getIsWork: () => isWork,
    getCachedSites: () => cachedSites,
    onKeysChanged: () => refreshPendingViews(),
  });

  const invitesSection = createInvitesSection({
    doc,
    api,
    pressTwice,
    clipboard,
    getMe: () => me,
  });

  const penCodeSection = createPenCodeSection({
    doc,
    api,
    pressTwice,
    clipboard,
    getMe: () => me,
    getIsWork: () => isWork,
    onChanged: () => refreshOverview(),
    onAuditChanged: () => auditSection.load().catch(() => {}),
    onMembersRevoked: async () => {
      await Promise.allSettled([
        refreshMeAndDelete(),
        loadDirectory(),
        herdSection.load(false),
        devicesSection.load(),
        auditSection.load(),
      ]);
      refreshOverview();
    },
  });

  const auditSection = createAuditSection({ doc, api, getIsWork: () => isWork });

  const devicesSection = createDevicesSection({
    doc,
    api,
    pressTwice,
    getMe: () => me,
    getIsWork: () => isWork,
    onLoaded: () => refreshOverview(),
    onAfterCancelKey: id => handleKeyCancelled(id),
    onAfterDelete: async () => {
      const tasks = [refreshMeAndDelete(), loadDirectory()];
      if (me && me.is_admin) {
        tasks.push(devicesSection.load(), herdSection.load(false), auditSection.load(), penCodeSection.load());
      }
      await Promise.allSettled(tasks);
    },
  });

  const herdSection = createHerdSection({
    doc,
    api,
    pressTwice,
    getMe: () => me,
    getIsWork: () => isWork,
    onOverviewChanged: refreshOverview,
    onAuditChanged: () => auditSection.load().catch(() => {}),
    onPenCodeChanged: () => penCodeSection.load().catch(() => {}),
    onAfterKick: () => {
      refreshMeAndDelete().catch(() => {});
      loadDirectory().catch(() => {});
      if (me && me.can_invite) invitesSection.load().catch(() => {});
      penCodeSection.load().catch(() => {});
      devicesSection.load().catch(() => {});
      auditSection.load().catch(() => {});
    },
  });

  if ($('toggle-host-btn')) $('toggle-host-btn').onclick = () => setHostOpen(!hostOpen);
  if ($('close-host-btn')) $('close-host-btn').onclick = () => setHostOpen(false);
  if ($('toggle-invite-btn')) $('toggle-invite-btn').onclick = () => setInviteCardOpen(!inviteCardOpen);
  if ($('close-invite-card')) $('close-invite-card').onclick = () => setInviteCardOpen(false);
  if ($('nav-toggle')) $('nav-toggle').onclick = () => setDrawerOpen(!drawerOpen);
  if ($('nav-backdrop')) $('nav-backdrop').onclick = () => setDrawerOpen(false);
  if ($('overview-pen-code-badge')) {
    $('overview-pen-code-badge').onclick = ev => {
      if (ev && ev.preventDefault) ev.preventDefault();
      if (loc) loc.hash = '#members';
      applyView('members', { openPenCode: true });
    };
  }
  if ($('nav-links') && $('nav-links').addEventListener) {
    $('nav-links').addEventListener('click', ev => {
      const a = ev.target && ev.target.closest ? ev.target.closest('a[data-view]') : null;
      if (!a) return;
      setDrawerOpen(false);
    });
  }

  const onHashChange = () => syncViewFromHash();
  const onKeyDown = ev => {
    if (ev && ev.key === 'Escape' && drawerOpen) setDrawerOpen(false);
  };

  const refreshInBackground = async ({ respectGap = true } = {}) => {
    if (!autoRefreshActive || autoRefreshInFlight) return;
    if (doc.visibilityState === 'hidden') return;
    if (me && me.billing && me.billing.state === 'renew_only') return;
    const now = nowFn();
    if (respectGap && lastAutoRefreshAt > 0 && now - lastAutoRefreshAt < autoRefreshMinGapMs) return;
    autoRefreshInFlight = true;
    lastAutoRefreshAt = now;
    try {
      const [dirRes, meRes] = await Promise.allSettled([
        loadDirectory({ force: false }),
        refreshMeAndDelete({ force: false }),
      ]);
      const changed = (dirRes.status === 'fulfilled' && dirRes.value)
        || (meRes.status === 'fulfilled' && meRes.value);
      if (changed && me && me.is_admin && !isDevicesBusy()) {
        await devicesSection.load().catch(() => {});
      }
    } finally {
      autoRefreshInFlight = false;
    }
  };

  const onVisibilityChange = () => {
    if (doc.visibilityState === 'visible') {
      refreshInBackground({ respectGap: true });
    }
  };
  const onWindowFocus = () => {
    refreshInBackground({ respectGap: true });
  };
  const onPageHide = ev => {
    if (!ev || !ev.persisted) destroy();
  };
  const onPageShow = ev => {
    if (ev && ev.persisted) {
      startAutoRefresh();
      refreshInBackground({ respectGap: true });
    }
  };

  const startAutoRefresh = () => {
    if (autoRefreshActive) return;
    autoRefreshActive = true;
    lastAutoRefreshAt = nowFn();
    if (doc.addEventListener) {
      doc.addEventListener('visibilitychange', onVisibilityChange);
      doc.addEventListener('keydown', onKeyDown);
    }
    if (win && win.addEventListener) {
      win.addEventListener('focus', onWindowFocus);
      win.addEventListener('pagehide', onPageHide);
      win.addEventListener('pageshow', onPageShow);
      win.addEventListener('hashchange', onHashChange);
    }
    if (autoRefreshIntervalMs > 0) {
      autoRefreshTimer = setIntervalFn(() => refreshInBackground({ respectGap: false }), autoRefreshIntervalMs);
    }
  };

  const destroy = () => {
    if (!autoRefreshActive) return;
    autoRefreshActive = false;
    if (autoRefreshTimer != null) {
      clearIntervalFn(autoRefreshTimer);
      autoRefreshTimer = null;
    }
    if (doc.removeEventListener) {
      doc.removeEventListener('visibilitychange', onVisibilityChange);
      doc.removeEventListener('keydown', onKeyDown);
    }
    if (win && win.removeEventListener) {
      win.removeEventListener('focus', onWindowFocus);
      win.removeEventListener('pagehide', onPageHide);
      win.removeEventListener('pageshow', onPageShow);
      win.removeEventListener('hashchange', onHashChange);
    }
  };

  async function load() {
    try {
      me = await api('GET', '/me');
      lastMeJSON = JSON.stringify(me);
      renderProfile();
      renderBillingBanner({ doc, api, navigate }, me, me.billing);
      renderPenDelete({ doc, api, navigate }, me);
    } catch (e) {
      if ($('whoami')) $('whoami').textContent = 'Could not load your details: ' + e.message;
      return;
    }
    if (me.billing && me.billing.state === 'renew_only') {
      destroy();
      PORTAL_VIEWS.forEach(v => {
        const pane = $('view-' + v);
        if (pane) pane.hidden = true;
      });
      if ($('overview-pen-code-badge')) $('overview-pen-code-badge').hidden = true;
      updateNavVisibility();
      return;
    }
    syncViewFromHash();
    loadDirectory().catch(e => {
      if ($('sites')) $('sites').hidden = false;
      showErrorIn(doc, 'sites-err', e);
    });
    startAutoRefresh();
    if (!me.devices) return; // a server
    if (me.can_invite) {
      if ($('toggle-invite-btn')) $('toggle-invite-btn').hidden = false;
      if (!me.is_admin) setInviteCardOpen(true);
      invitesSection.load().catch(e => showErrorIn(doc, 'invite-err', e));
      if (me.is_admin && me.pen_code_supported) {
        penCodeSection.load().catch(e => {
          penCodeSection.setCardOpen(true);
          showErrorIn(doc, 'pen-code-err', e);
        });
      }
    }
    if (me.is_admin) {
      if ($('herd-body')) $('herd-body').hidden = false;
      herdSection.updateSoloOwner();
      refreshOverview();
      herdSection.load(false).catch(e => showErrorIn(doc, 'herd-err', e));
      devicesSection.load().catch(e => showErrorIn(doc, 'devices-err', e));
      auditSection.load().catch(e => showErrorIn(doc, 'audit-err', e));
    }
  }

  return {
    load,
    refreshInBackground,
    destroy,
    applyView,
    getActiveView: () => activeView,
  };
}

if (typeof document !== 'undefined') {
  initPortal().load();
}
