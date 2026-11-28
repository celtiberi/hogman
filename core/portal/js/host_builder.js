// Interactive #host share command builder on home.<pen>.
// Supports "From this computer" (short `~/hogman share` command, zero curl/share-link)
// and "From another computer" (inline one-time share link + compact /start command),
// with live directory collision checks against GET /api/directory.

import { copyToClipboard, showErrorIn } from './dom.js';
import {
  buildJoinCommands,
  buildLocalShareCommands,
  parseJoinHash,
} from './share_commands.js';

function shortPenLabel(zone) {
  const z = String(zone || '').trim().toLowerCase();
  if (!z) return '';
  const dot = z.indexOf('.');
  return dot > 0 ? z.slice(0, dot) : z;
}

export function createHostBuilderSection({
  doc,
  api,
  clipboard = globalThis.navigator?.clipboard,
  userAgent = globalThis.navigator?.userAgent || '',
  getMe = () => null,
  getIsWork = () => false,
  getCachedSites = () => [],
  setIntervalFn = (fn, ms) => setInterval(fn, ms),
  clearIntervalFn = id => clearInterval(id),
  now = () => Date.now(),
}) {
  const $ = id => doc.getElementById(id);
  const nameEl = $('host-name');
  const nameRowEl = $('host-name-row');
  const privateEl = $('host-private');
  const targetEl = $('host-target');
  const noteEl = $('host-note');
  const noteLabelEl = $('host-note-label');
  const previewEl = $('host-preview');
  const nameErrEl = $('host-name-err');
  const targetErrEl = $('host-target-err');
  const noteErrEl = $('host-note-err');
  const cmdEl = $('host-cmd');
  const copyBtn = $('host-copy');
  const copiedEl = $('host-copied');
  const keyWarnEl = $('host-key-warn');
  const wizardTipEl = $('host-wizard-tip');
  const remoteBoxEl = $('host-remote-box');
  const genLinkBtn = $('host-gen-link');
  const remoteLinkWrapEl = $('host-remote-link-wrap');
  const shareLinkTextEl = $('host-share-link');
  const copyLinkBtn = $('host-copy-link');
  const linkExpiresEl = $('host-link-expires');
  const remoteErrEl = $('host-remote-err');

  if (!nameEl || !targetEl || !cmdEl) {
    return { refresh() {} };
  }

  let mode = 'local'; // 'local' | 'remote'
  let os = /Windows/.test(userAgent) ? 'win' : 'unix';
  let remoteLink = null; // { url, host, cleanLink, expiresAt }
  let linkTimer = null;
  let currentCmd = '';
  let commandReady = false;
  const touched = { name: false, target: false, note: false };

  const setFieldErr = (el, msg) => {
    if (!el) return;
    el.textContent = msg || '';
    el.hidden = !msg;
  };

  const updateSegs = (selector, attr, activeVal) => {
    doc.querySelectorAll(selector).forEach(btn => {
      const on = btn.dataset[attr] === activeVal;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-pressed', String(on));
    });
  };

  const updatePlaceholders = () => {
    const isWork = getIsWork();
    nameEl.placeholder = isWork ? 'cooler-1' : 'photos';
    const folderEx = os === 'win' ? 'C:\\Photos' : '~/Photos';
    targetEl.placeholder = isWork
      ? `http://192.168.1.40, 8080, or ${folderEx}`
      : `8080, http://192.168.1.40, or ${folderEx}`;
  };

  const findTakenSite = (cleanName, zone) => {
    if (!cleanName || !zone) return null;
    const fqdn = `${cleanName}.${zone}`.toLowerCase();
    const sites = getCachedSites() || [];
    for (const s of sites) {
      if (s && typeof s.name === 'string' && s.name.toLowerCase() === fqdn) {
        return s;
      }
    }
    return null;
  };

  const render = () => {
    const me = getMe();
    const zone = (me && me.zone) ? me.zone : '';
    const penShort = shortPenLabel(zone);
    const canGenerateLinks = !me || Boolean(me.devices);

    const remoteModeBtn = doc.querySelector('#host-mode button[data-mode="remote"]');
    if (remoteModeBtn) remoteModeBtn.hidden = !canGenerateLinks;
    if (!canGenerateLinks && mode === 'remote') {
      mode = 'local';
    }

    updateSegs('#host-mode button', 'mode', mode);
    updateSegs('#host-os button', 'os', os);
    updatePlaceholders();

    const privateName = Boolean(privateEl && privateEl.checked);
    const rawName = String(nameEl.value || '');
    const rawTarget = String(targetEl.value || '');
    const rawNote = String((noteEl && noteEl.value) || '');

    if (nameRowEl) nameRowEl.hidden = privateName;
    if (noteLabelEl) {
      noteLabelEl.textContent = privateName
        ? 'Portal label (recommended — stays inside the pen)'
        : 'Description (optional)';
    }

    if (remoteBoxEl) remoteBoxEl.hidden = mode !== 'remote';
    if (wizardTipEl) {
      wizardTipEl.hidden = mode !== 'local';
      wizardTipEl.textContent = os === 'win'
        ? 'Tip: you can also run & "$env:USERPROFILE\\hogman.exe" share in PowerShell for an interactive walkthrough.'
        : 'Tip: you can also run ~/hogman share in a terminal for an interactive walkthrough.';
    }

    const shareInput = { name: rawName, target: rawTarget, privateName, note: rawNote };
    const localBuilt = buildLocalShareCommands({ ...shareInput, pen: penShort });
    const errors = { ...localBuilt.errors };

    if (!privateName && !errors.name && localBuilt.normalized && localBuilt.normalized.name) {
      const taken = findTakenSite(localBuilt.normalized.name, zone);
      if (taken) {
        errors.name = `"${localBuilt.normalized.name}" is already in use in this pen (run by ${taken.member}).`;
      }
    }

    if (previewEl) {
      const z = zone || 'your-pen';
      if (privateName) {
        previewEl.textContent = `Random address under .${z} (friendly label stays inside the pen).`;
      } else if (!errors.name && rawName.trim()) {
        previewEl.textContent = `Address: https://${rawName.trim().toLowerCase()}.${z}`;
      } else {
        previewEl.textContent = `Becomes https://<name>.${z}`;
      }
    }

    const showNameErr = !privateName && (touched.name || rawName.trim().length > 0) ? errors.name : '';
    const showTargetErr = (touched.target || rawTarget.trim().length > 0) ? errors.target : '';
    const showNoteErr = (touched.note || rawNote.trim().length > 0) ? errors.note : '';
    setFieldErr(nameErrEl, showNameErr);
    setFieldErr(targetErrEl, showTargetErr);
    setFieldErr(noteErrEl, showNoteErr);

    const fieldsValid = Object.keys(errors).length === 0;
    const remoteActive = Boolean(remoteLink && remoteLink.expiresAt > now() / 1000);

    if (mode === 'local') {
      if (keyWarnEl) keyWarnEl.hidden = true;
      if (fieldsValid) {
        currentCmd = os === 'win' ? localBuilt.winCmd : localBuilt.unixCmd;
        commandReady = true;
        cmdEl.textContent = currentCmd;
      } else {
        currentCmd = '';
        commandReady = false;
        cmdEl.textContent = privateName
          ? 'Enter what to share above to build your command.'
          : 'Enter a site name and what to share above to build your command.';
      }
    } else {
      if (!remoteActive) {
        if (keyWarnEl) keyWarnEl.hidden = true;
        currentCmd = '';
        commandReady = false;
        cmdEl.textContent = 'Generate a one-time share link above to build the command for another computer.';
      } else if (!fieldsValid) {
        if (keyWarnEl) keyWarnEl.hidden = true;
        currentCmd = '';
        commandReady = false;
        cmdEl.textContent = privateName
          ? 'Enter what to share above to build the command for your other computer.'
          : 'Enter a site name and what to share above to build the command for your other computer.';
      } else {
        const remoteBuilt = buildJoinCommands({
          host: remoteLink.host,
          cleanLink: remoteLink.cleanLink,
          forShare: true,
          isWork: getIsWork(),
          share: shareInput,
        });
        if (remoteBuilt.ok) {
          currentCmd = os === 'win' ? remoteBuilt.winStartCmd : remoteBuilt.startCmd;
          commandReady = true;
          cmdEl.textContent = currentCmd;
          if (keyWarnEl) keyWarnEl.hidden = false;
        } else {
          currentCmd = '';
          commandReady = false;
          cmdEl.textContent = 'Fix the highlighted fields above to build the command.';
          if (keyWarnEl) keyWarnEl.hidden = true;
        }
      }
    }

    if (copyBtn) copyBtn.disabled = !commandReady;
    if (copiedEl) copiedEl.textContent = '';
  };

  doc.querySelectorAll('#host-mode button').forEach(btn => {
    btn.onclick = () => {
      mode = btn.dataset.mode === 'remote' ? 'remote' : 'local';
      render();
    };
  });

  doc.querySelectorAll('#host-os button').forEach(btn => {
    btn.onclick = () => {
      os = btn.dataset.os === 'win' ? 'win' : 'unix';
      render();
    };
  });

  nameEl.oninput = () => { touched.name = true; render(); };
  targetEl.oninput = () => { touched.target = true; render(); };
  if (privateEl) privateEl.onchange = () => { render(); };
  if (noteEl) noteEl.oninput = () => { touched.note = true; render(); };

  doc.querySelectorAll('#host-presets button').forEach(btn => {
    btn.onclick = () => {
      const preset = btn.dataset.preset;
      if (preset === 'port') {
        targetEl.value = '8080';
      } else if (preset === 'folder') {
        targetEl.value = os === 'win' ? 'C:\\Photos' : '~/Photos';
      } else if (preset === 'lan') {
        targetEl.value = 'http://192.168.1.40';
      }
      touched.target = true;
      render();
    };
  });

  if (copyBtn) {
    copyBtn.onclick = async () => {
      if (!commandReady || !currentCmd) return;
      try {
        await clipboard.writeText(currentCmd);
        if (copiedEl) copiedEl.textContent = 'Copied.';
      } catch (_) {
        if (copiedEl) copiedEl.textContent = 'Copy failed — select the command above.';
      }
    };
  }

  if (genLinkBtn) {
    genLinkBtn.onclick = async () => {
      if (remoteErrEl) remoteErrEl.hidden = true;
      genLinkBtn.disabled = true;
      try {
        const r = await api('POST', '/devices', { kind: 'server' });
        const parsedURL = new URL(r.join_link);
        const parsed = parseJoinHash(parsedURL.hash, parsedURL.host);
        if (parsedURL.protocol !== 'https:' || !parsed.ok || !parsed.forShare) {
          throw new Error('Server returned an unexpected share link.');
        }
        remoteLink = {
          url: r.join_link,
          host: parsedURL.host,
          cleanLink: parsed.cleanLink,
          expiresAt: r.expires_at,
        };
        if (shareLinkTextEl) shareLinkTextEl.textContent = r.join_link;
        if (remoteLinkWrapEl) remoteLinkWrapEl.hidden = false;
        if (copyLinkBtn) {
          copyLinkBtn.textContent = 'Copy link';
          copyLinkBtn.onclick = () => copyToClipboard(r.join_link, copyLinkBtn, clipboard);
        }
        clearIntervalFn(linkTimer);
        const tick = () => {
          if (!remoteLink) {
            clearIntervalFn(linkTimer);
            return;
          }
          const left = remoteLink.expiresAt - now() / 1000;
          if (left <= 0) {
            if (linkExpiresEl) linkExpiresEl.textContent = 'Expired. Generate a new share link.';
            remoteLink = null;
            clearIntervalFn(linkTimer);
            render();
            return;
          }
          if (linkExpiresEl) {
            linkExpiresEl.textContent = `Share link. Works once, expires in ${Math.ceil(left / 60)} min.`;
          }
        };
        tick();
        linkTimer = setIntervalFn(tick, 15000);
        render();
      } catch (e) {
        if (remoteErrEl) showErrorIn(doc, 'host-remote-err', e);
      } finally {
        genLinkBtn.disabled = false;
      }
    };
  }

  render();
  return { refresh: render };
}
