import { createApiClient } from './js/api.js';
import { renderBillingBanner, renderPenDelete } from './js/billing.js';
import { createAdminDevicesSection, createDeviceLinkAdder, renderMyDevices } from './js/devices.js';
import { renderDirectory, renderOverview } from './js/directory.js';
import { createPressTwice, showErrorIn } from './js/dom.js';
import { createHostBuilderSection } from './js/host_builder.js';
import { createAuditSection, createHerdSection, createInvitesSection, createPenCodeSection } from './js/members.js';
import { applyWorkTheme } from './js/theme.js';

export function initPortal({
  doc = document,
  win = typeof window !== 'undefined' ? window : null,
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
  let autoRefreshTimer = null;
  let autoRefreshActive = false;
  let autoRefreshInFlight = false;
  let lastAutoRefreshAt = 0;

  const isDirectoryBusy = () => Boolean(
    doc.querySelector && doc.querySelector('#directory [data-editing="1"], #directory .armed'),
  );
  const isMyDevicesBusy = () => Boolean(
    doc.querySelector && doc.querySelector('#mine .armed'),
  );
  const isAdminDevicesBusy = () => Boolean(
    doc.querySelector && doc.querySelector('#all-devices .armed'),
  );

  const refreshOverview = () => renderOverview(doc, {
    me,
    herd: herdSection.getState(),
    cachedSites,
    cachedAdminDevices: adminDevicesSection.getCached(),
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
    $('hello').textContent = isWork ? `Signed in as ${me.member.handle}` : `You're in, ${me.member.handle}.`;
    $('whoami').textContent = `On ${me.zone} from ${me.this_device.name}. This page is only reachable from inside the network.`;
    doc.querySelectorAll('.zone').forEach(node => { node.textContent = me.zone; });
    renderMyDevices({
      doc,
      api,
      pressTwice,
      isWork,
      onAfterDelete: () => load(),
      onAfterCancelKey: id => handleKeyCancelled(id),
    }, me);
    hostBuilderSection.refresh();
  };

  const refreshPendingViews = async () => {
    const tasks = [refreshMeAndDelete()];
    if (me && me.is_admin) {
      tasks.push(adminDevicesSection.loadPendingKeys(), auditSection.load());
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
          tasks.push(adminDevicesSection.load(), auditSection.load());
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
      if (isMyDevicesBusy()) return false;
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
        adminDevicesSection.load(),
        auditSection.load(),
      ]);
      refreshOverview();
    },
  });

  const auditSection = createAuditSection({ doc, api, getIsWork: () => isWork });

  const adminDevicesSection = createAdminDevicesSection({
    doc,
    api,
    pressTwice,
    getMe: () => me,
    onLoaded: () => refreshOverview(),
    onAfterCancelKey: id => handleKeyCancelled(id),
    onAfterDelete: async () => {
      await Promise.allSettled([
        refreshMeAndDelete(),
        adminDevicesSection.load(),
        loadDirectory(),
        herdSection.load(false),
        auditSection.load(),
        penCodeSection.load(),
      ]);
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
      adminDevicesSection.load().catch(() => {});
      auditSection.load().catch(() => {});
    },
  });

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
      if (changed && me && me.is_admin && !isAdminDevicesBusy()) {
        await adminDevicesSection.load().catch(() => {});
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
    if (doc.addEventListener) doc.addEventListener('visibilitychange', onVisibilityChange);
    if (win && win.addEventListener) {
      win.addEventListener('focus', onWindowFocus);
      win.addEventListener('pagehide', onPageHide);
      win.addEventListener('pageshow', onPageShow);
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
    if (doc.removeEventListener) doc.removeEventListener('visibilitychange', onVisibilityChange);
    if (win && win.removeEventListener) {
      win.removeEventListener('focus', onWindowFocus);
      win.removeEventListener('pagehide', onPageHide);
      win.removeEventListener('pageshow', onPageShow);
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
      $('whoami').textContent = 'Could not load your details: ' + e.message;
      return;
    }
    if (me.billing && me.billing.state === 'renew_only') {
      destroy();
      ['overview', 'overview-pen-code-badge', 'sites', 'mine', 'invite', 'herd', 'all-devices', 'audit', 'host'].forEach(id => {
        const s = $(id);
        if (s) s.hidden = true;
      });
      return;
    }
    loadDirectory().catch(e => {
      $('sites').hidden = false;
      showErrorIn(doc, 'sites-err', e);
    });
    startAutoRefresh();
    if (!me.devices) return; // a server
    if (me.can_invite) {
      $('invite').hidden = false;
      $('nav-invite').hidden = false;
      invitesSection.load().catch(e => showErrorIn(doc, 'invite-err', e));
      if (me.is_admin && me.pen_code_supported) {
        penCodeSection.load().catch(e => {
          if ($('pen-code-card')) $('pen-code-card').hidden = false;
          showErrorIn(doc, 'pen-code-err', e);
        });
      }
    }
    if (me.is_admin) {
      $('herd').hidden = false;
      $('nav-herd').hidden = false;
      $('all-devices').hidden = false;
      $('nav-all-devices').hidden = false;
      $('audit').hidden = false;
      $('nav-audit').hidden = false;
      herdSection.updateSoloOwner();
      refreshOverview();
      herdSection.load(false).catch(e => showErrorIn(doc, 'herd-err', e));
      adminDevicesSection.load().catch(e => showErrorIn(doc, 'all-devices-err', e));
      auditSection.load().catch(e => showErrorIn(doc, 'audit-err', e));
    }
  }

  return { load, refreshInBackground, destroy };
}

if (typeof document !== 'undefined') {
  initPortal().load();
}
