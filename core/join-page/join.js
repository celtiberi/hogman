import { buildJoinCommands, parseJoinHash } from './commands.js';

const CHROME_EXTENSION_URL = 'https://chromewebstore.google.com/detail/hogman/mgokdogedagoejnjmjpmbcmicbmhplkk';

function replaceLinks(doc, container, items, sep) {
  if (!container) return;
  container.replaceChildren();
  items.forEach(([label, href], idx) => {
    if (sep && idx > 0) container.append(doc.createTextNode(sep));
    const a = doc.createElement('a');
    a.href = href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.textContent = label;
    container.append(a);
  });
}

function applyWorkTheme(doc, zone, forShare) {
  const $ = id => doc.getElementById(id);
  doc.documentElement.dataset.theme = 'work';
  doc.title = (forShare ? 'Bridge · ' : 'Join · ') + 'Hogman for Work';
  const meta = doc.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', '#14181f');

  $('brand-link').href = 'https://work.hogman.network/';
  $('brand-link').setAttribute('aria-label', 'Hogman for Work');
  $('brand-name').textContent = 'Hogman';
  $('brand-tag').hidden = false;
  $('gate-pill').textContent = 'Network gate';

  replaceLinks(doc, $('nav-links'), [
    ['Onboarding guide', 'https://work.hogman.network/docs/join.html'],
    ['Bridging guide', 'https://work.hogman.network/docs/share.html'],
    ['FAQ', 'https://work.hogman.network/docs/faq.html'],
    ['work.hogman.network', 'https://work.hogman.network/'],
  ]);

  $('vpn-note').replaceChildren(
    Object.assign(doc.createElement('strong'), { textContent: 'Using a corporate VPN (or WireGuard, ProtonVPN, Mullvad)? ' }),
    doc.createTextNode('macOS VPN apps override the system automatic proxy while connected. Use the '),
    Object.assign(doc.createElement('a'), {
      href: CHROME_EXTENSION_URL,
      target: '_blank',
      rel: 'noopener noreferrer',
      textContent: 'Hogman browser extension',
    }),
    doc.createTextNode(' (open its popup and turn on '),
    Object.assign(doc.createElement('code'), { textContent: zone }),
    doc.createTextNode('; Firefox: coming soon), set Firefox\u2019s built-in '),
    Object.assign(doc.createElement('em'), { textContent: 'Automatic proxy configuration URL' }),
    doc.createTextNode(' to the address printed by '),
    Object.assign(doc.createElement('code'), { textContent: 'hogman' }),
    doc.createTextNode(', or pause the VPN while visiting pen dashboards in Safari.')
  );
  if ($('win-vpn-note')) {
    $('win-vpn-note').replaceChildren(
      Object.assign(doc.createElement('strong'), { textContent: 'Using a corporate VPN (or WireGuard, ProtonVPN, Mullvad)? ' }),
      doc.createTextNode('Use the '),
      Object.assign(doc.createElement('a'), {
        href: CHROME_EXTENSION_URL,
        target: '_blank',
        rel: 'noopener noreferrer',
        textContent: 'Hogman browser extension',
      }),
      doc.createTextNode(' (open its popup and turn on '),
      Object.assign(doc.createElement('code'), { textContent: zone }),
      doc.createTextNode('; Firefox: coming soon), or set Firefox\u2019s built-in '),
      Object.assign(doc.createElement('em'), { textContent: 'Automatic proxy configuration URL' }),
      doc.createTextNode(' to the address printed by '),
      Object.assign(doc.createElement('code'), { textContent: 'hogman' }),
      doc.createTextNode('.')
    );
  }

  $('foot-tagline').textContent = 'Hogman for Work \u00b7 Private HTTPS access';
  replaceLinks(doc, $('foot-links'), [
    ['work.hogman.network', 'https://work.hogman.network/'],
    ['Onboarding guide', 'https://work.hogman.network/docs/join.html'],
    ['Security', 'https://work.hogman.network/docs/security.html'],
    ['FAQ', 'https://work.hogman.network/docs/faq.html'],
  ], ' \u00b7 ');
  if (forShare) {
    $('lead').textContent = 'Run this command on the on-site computer or bridge machine. It downloads hogman and bridges your LAN controller or internal web app over HTTPS:';
    $('title').textContent = 'Bridge into ' + zone;
  }
}

export function initJoinPage({
  doc = document,
  loc = location,
  nav = navigator,
  storage,
  hist = history,
  fetchFn = fetch,
} = {}) {
  const $ = id => doc.getElementById(id);
  const err = m => {
    const e = $('err');
    e.textContent = m;
    e.hidden = false;
    $('what').textContent = '';
  };

  // The secret is kept for this tab only (so a refresh still works) and taken
  // out of the address bar and browser history.
  const KEY = 'hogman-link';
  let hash = loc.hash.slice(1);
  try {
    const store = storage === undefined ? sessionStorage : storage;
    if (store) {
      if (hash) store.setItem(KEY, hash);
      else hash = store.getItem(KEY) || '';
    }
  } catch (_) {
    // sessionStorage can throw in restricted privacy contexts; continue with URL hash.
  }
  hist.replaceState(null, '', loc.pathname);

  const parsed = parseJoinHash(hash, loc.host);
  if (!parsed.ok) {
    err(parsed.error);
    return Promise.resolve();
  }

  const { kind, forShare, cleanLink } = parsed;
  const isMobile = /iPhone|iPad|iPod|Android/i.test(nav.userAgent);
  if (isMobile) {
    if (forShare) {
      err('Share links are for computers hosting a site or folder. ' +
          'Open this link on a macOS, Linux, or Windows computer.');
      return Promise.resolve();
    }
    if ($('mobile-copy')) {
      $('mobile-copy').onclick = async () => {
        try {
          await nav.clipboard.writeText(cleanLink);
          if ($('mobile-copied')) {
            $('mobile-copied').textContent = 'Copied. Open the Hogman app and tap Paste link.';
          }
        } catch (_) {
          if ($('mobile-copied')) {
            $('mobile-copied').textContent = 'Copy failed — copy the link from where it was sent and paste it into the Hogman app.';
          }
        }
      };
    }
    return fetchFn('/hogman/v1/network').then(r => {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    }).then(n => {
      if (!n || !n.zone) throw new Error('missing zone');
      if (n.cert_mode && n.cert_mode !== 'public') {
        err('This network returned an unrecognized certificate mode.');
        return;
      }
      const isWork = n.theme === 'work';
      $('title').textContent = 'Join ' + n.zone;
      if (isWork) {
        applyWorkTheme(doc, n.zone, false);
      }
      $('what').textContent = kind === 'invite'
        ? (isWork ? 'You have been invited to join this private network. This link works once.' : 'You have been invited. This link works once.')
        : 'Add another device. This link works once, for an hour.';
      if ($('mobile-panel')) $('mobile-panel').hidden = false;
    }).catch(() => err('Could not reach the network. Try again shortly.'));
  }

  const host = loc.host;
  let isWorkTheme = false;
  let penZone = '';
  let activeOS = /Windows/.test(nav.userAgent) ? 'win' : 'unix';
  const shareBuilderEl = $('share-builder');
  const shareNameEl = $('share-name');
  const sharePrivateEl = $('share-private');
  const shareTargetEl = $('share-target');
  const shareNoteEl = $('share-note');
  const shareNameRowEl = $('share-name-row');
  const sharePreviewEl = $('share-preview');
  const shareNoteLabelEl = $('share-note-label');
  const shareNameErrEl = $('share-name-err');
  const shareTargetErrEl = $('share-target-err');
  const shareNoteErrEl = $('share-note-err');
  const hasShareBuilder = Boolean(forShare && shareBuilderEl && shareNameEl && shareTargetEl);

  const touched = { name: false, target: false, note: false };
  let unixCmd = '';
  let longCmd = '';
  let winStartCmd = '';
  let winManualCmd = '';
  let commandReady = true;

  const setFieldErr = (el, msg) => {
    if (!el) return;
    el.textContent = msg || '';
    el.hidden = !msg;
  };

  const setCopyDisabled = disabled => {
    if ($('copy')) $('copy').disabled = disabled;
    if ($('win-copy')) $('win-copy').disabled = disabled;
  };

  const updateSharePlaceholders = () => {
    if (!hasShareBuilder) return;
    if (shareNameEl) {
      shareNameEl.placeholder = isWorkTheme ? 'cooler-1' : 'photos';
    }
    if (shareTargetEl) {
      const folderEx = activeOS === 'win' ? 'C:\\Photos' : '~/Photos';
      shareTargetEl.placeholder = isWorkTheme
        ? `http://192.168.1.40, 8080, or ${folderEx}`
        : `8080, http://192.168.1.40, or ${folderEx}`;
    }
  };

  const renderCommands = () => {
    if (!hasShareBuilder) {
      ({
        startCmd: unixCmd,
        manualCmd: longCmd,
        winStartCmd,
        winManualCmd,
      } = buildJoinCommands({ host, cleanLink, forShare, isWork: isWorkTheme }));
      commandReady = true;
      $('cmd').textContent = unixCmd;
      $('cmd-manual').textContent = longCmd;
      if ($('win-cmd')) $('win-cmd').textContent = winStartCmd;
      if ($('win-cmd-manual')) $('win-cmd-manual').textContent = winManualCmd;
      setCopyDisabled(false);
      return;
    }

    const privateName = Boolean(sharePrivateEl && sharePrivateEl.checked);
    const rawName = String(shareNameEl.value || '');
    const rawTarget = String(shareTargetEl.value || '');
    const rawNote = String((shareNoteEl && shareNoteEl.value) || '');

    if (shareNameRowEl) shareNameRowEl.hidden = privateName;
    if (shareNoteLabelEl) {
      shareNoteLabelEl.textContent = privateName
        ? 'Portal label (recommended — stays inside the pen)'
        : 'Description (optional)';
    }

    const built = buildJoinCommands({
      host,
      cleanLink,
      forShare: true,
      isWork: isWorkTheme,
      share: { name: rawName, target: rawTarget, privateName, note: rawNote },
    });

    if (sharePreviewEl) {
      const z = penZone || 'your-pen';
      if (privateName) {
        sharePreviewEl.textContent = `Random address under .${z} (friendly label stays inside the pen).`;
      } else if (!built.errors.name && rawName.trim()) {
        sharePreviewEl.textContent = `Address: https://${rawName.trim().toLowerCase()}.${z} (site names appear in public certificate logs; contents stay private).`;
      } else {
        sharePreviewEl.textContent = `Becomes https://<name>.${z} (site names appear in public certificate logs; contents stay private).`;
      }
    }

    const showNameErr = !privateName && (touched.name || rawName.trim().length > 0) ? built.errors.name : '';
    const showTargetErr = (touched.target || rawTarget.trim().length > 0) ? built.errors.target : '';
    const showNoteErr = (touched.note || rawNote.trim().length > 0) ? built.errors.note : '';
    setFieldErr(shareNameErrEl, showNameErr);
    setFieldErr(shareTargetErrEl, showTargetErr);
    setFieldErr(shareNoteErrEl, showNoteErr);

    commandReady = built.ok;
    if (built.ok) {
      unixCmd = built.startCmd;
      longCmd = built.manualCmd;
      winStartCmd = built.winStartCmd;
      winManualCmd = built.winManualCmd;
      $('cmd').textContent = unixCmd;
      $('cmd-manual').textContent = longCmd;
      if ($('win-cmd')) $('win-cmd').textContent = winStartCmd;
      if ($('win-cmd-manual')) $('win-cmd-manual').textContent = winManualCmd;
      setCopyDisabled(false);
    } else {
      unixCmd = '';
      longCmd = '';
      winStartCmd = '';
      winManualCmd = '';
      const placeholder = privateName
        ? 'Enter what to share above to build your command.'
        : 'Enter a site name and what to share above to build your command.';
      $('cmd').textContent = placeholder;
      $('cmd-manual').textContent = placeholder;
      if ($('win-cmd')) $('win-cmd').textContent = placeholder;
      if ($('win-cmd-manual')) $('win-cmd-manual').textContent = placeholder;
      setCopyDisabled(true);
    }
    if ($('copied')) $('copied').textContent = '';
    if ($('win-copied')) $('win-copied').textContent = '';
  };

  if (shareBuilderEl) shareBuilderEl.hidden = !hasShareBuilder;
  if (hasShareBuilder) {
    shareNameEl.oninput = () => { touched.name = true; renderCommands(); };
    shareTargetEl.oninput = () => { touched.target = true; renderCommands(); };
    if (sharePrivateEl) sharePrivateEl.onchange = () => { renderCommands(); };
    if (shareNoteEl) shareNoteEl.oninput = () => { touched.note = true; renderCommands(); };
    doc.querySelectorAll('#share-presets button').forEach(btn => {
      btn.onclick = () => {
        const preset = btn.dataset.preset;
        if (preset === 'port') {
          shareTargetEl.value = '8080';
        } else if (preset === 'folder') {
          shareTargetEl.value = activeOS === 'win' ? 'C:\\Photos' : '~/Photos';
        } else if (preset === 'lan') {
          shareTargetEl.value = 'http://192.168.1.40';
        }
        touched.target = true;
        renderCommands();
      };
    });
  }

  updateSharePlaceholders();
  renderCommands();

  $('manual').hidden = false;
  if ($('win-manual')) $('win-manual').hidden = false;
  // Sharing doesn't need browser proxy setup or VPN coexistence steps.
  $('proxy-note').hidden = forShare;
  $('vpn-note').hidden = forShare;
  if ($('win-proxy-note')) $('win-proxy-note').hidden = forShare;
  if ($('win-vpn-note')) $('win-vpn-note').hidden = forShare;
  if (forShare) {
    $('expect-head').textContent = 'What to expect on macOS';
    if ($('win-expect-head')) $('win-expect-head').textContent = 'What to expect on Windows';
  }

  const updateLead = () => {
    if (forShare) {
      if (isWorkTheme) {
        $('lead').textContent = 'Pick a name and target below, then run the command on the on-site computer or bridge machine:';
      } else if (activeOS === 'win') {
        $('lead').textContent = 'Pick a name and what to share below, then paste the command into PowerShell on that Windows computer:';
      } else {
        $('lead').textContent = 'Pick a name and what to share below, then paste the command into a terminal on that computer:';
      }
      return;
    }
    $('lead').textContent = activeOS === 'win'
      ? 'Open PowerShell on the Windows computer you want to join, and paste this:'
      : 'Open Terminal on the computer you want to join, and paste this:';
  };

  const show = os => {
    activeOS = os === 'win' ? 'win' : 'unix';
    const isWin = activeOS === 'win';
    $('unix-panel').hidden = isWin;
    $('win-panel').hidden = !isWin;
    $('lead').hidden = false;
    $('join-details').hidden = forShare;
    $('share-details').hidden = !forShare;
    $('sums-line').hidden = false;
    updateSharePlaceholders();
    updateLead();
    doc.querySelectorAll('.tabs button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.os === activeOS)));
  };
  doc.querySelectorAll('.tabs button').forEach(b => { b.onclick = () => show(b.dataset.os); });
  show(activeOS);

  $('copy').onclick = async () => {
    if (!commandReady || !unixCmd) return;
    try {
      await nav.clipboard.writeText(unixCmd);
      $('copied').textContent = 'Copied.';
    } catch (_) {
      $('copied').textContent = 'Copy failed — select the command above.';
    }
  };
  if ($('win-copy')) {
    $('win-copy').onclick = async () => {
      if (!commandReady || !winStartCmd) return;
      try {
        await nav.clipboard.writeText(winStartCmd);
        if ($('win-copied')) $('win-copied').textContent = 'Copied.';
      } catch (_) {
        if ($('win-copied')) $('win-copied').textContent = 'Copy failed — select the command above.';
      }
    };
  }
  $('redeem').textContent = kind === 'invite' ? 'asks you to pick your name, validates' : 'verifies';

  return fetchFn('/hogman/v1/network').then(r => {
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json();
  }).then(n => {
    if (!n || !n.zone) throw new Error('missing zone');
    const isWork = n.theme === 'work';
    isWorkTheme = isWork;
    penZone = n.zone;
    doc.querySelectorAll('.zone').forEach(el => { el.textContent = '.' + n.zone; });
    if ($('proxy-zone')) $('proxy-zone').textContent = n.zone;
    if ($('vpn-zone')) $('vpn-zone').textContent = n.zone;
    if ($('win-proxy-zone')) $('win-proxy-zone').textContent = n.zone;
    if ($('win-vpn-zone')) $('win-vpn-zone').textContent = n.zone;
    $('title').textContent = (forShare ? 'Share into ' : 'Join ') + n.zone;
    if (isWork) {
      applyWorkTheme(doc, n.zone, forShare);
    }
    updateSharePlaceholders();
    renderCommands();
    updateLead();
    $('what').textContent = kind === 'invite'
      ? (isWork ? 'You have been invited to join this private network. This link works once.' : 'You have been invited. This link works once.')
      : kind === 'share'
        ? (isWork
            ? 'Bridge a local LAN controller or internal web app into this pen. This link works once, for an hour.'
            : 'Put an app or folder into this pen from this computer. This link works once, for an hour.')
        : 'Add another device. This link works once, for an hour.';
    if (n.cert_mode && n.cert_mode !== 'public') {
      err('This network returned an unrecognized certificate mode.');
      return;
    }
    $('main').hidden = false;
  }).catch(() => err('Could not reach the network. Try again shortly.'));
}

if (typeof document !== 'undefined') {
  initJoinPage();
}
