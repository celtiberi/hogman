import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

import {
  buildJoinCommands,
  buildLocalShareCommands,
  buildManualCommand,
  buildStartCommand,
  buildWindowsManualCommand,
  buildWindowsStartCommand,
  compactLinkArg,
  parseJoinHash,
  validateShareName,
  validateShareNote,
  validateShareTarget,
} from '../../join-page/commands.js';
import { initJoinPage } from '../../join-page/join.js';

const HOST = 'example.gate.hogman.network';

test('parseJoinHash accepts invite, device, and share links and rejects malformed/legacy hashes', () => {
  assert.deepEqual(parseJoinHash('#t=abc_123.XYZ-9', HOST), {
    ok: true,
    kind: 'invite',
    forShare: false,
    cleanLink: `https://${HOST}/join#t=abc_123.XYZ-9`,
  });

  assert.deepEqual(parseJoinHash('k=hskey-123', HOST), {
    ok: true,
    kind: 'device',
    forShare: false,
    cleanLink: `https://${HOST}/join#k=hskey-123`,
  });

  assert.deepEqual(parseJoinHash('k=hskey-123&for=share', HOST), {
    ok: true,
    kind: 'share',
    forShare: true,
    cleanLink: `https://${HOST}/join#k=hskey-123&for=share`,
  });

  // Invite token ignores for=share (only device keys can be share links).
  assert.deepEqual(parseJoinHash('t=inv1&for=share', HOST), {
    ok: true,
    kind: 'invite',
    forShare: false,
    cleanLink: `https://${HOST}/join#t=inv1`,
  });

  for (const [label, hash, host] of [
    ['legacy fp', 't=abc&fp=deadbeef', HOST],
    ['empty hash', '', HOST],
    ['empty token', 't=&for=share', HOST],
    ['both t and k', 't=abc&k=def', HOST],
    ['shell metachar in token', 't=abc;id', HOST],
    ['shell metachar in host', 't=abc', 'evil.com;id'],
  ]) {
    const res = parseJoinHash(hash, host);
    assert.equal(res.ok, false, `expected failure for ${label}`);
    assert.ok(res.error.length > 0, `expected error message for ${label}`);
  }
});

test('validateShareName, validateShareTarget, and validateShareNote match Go rules', () => {
  assert.deepEqual(validateShareName('  Photos  '), { ok: true, value: 'photos' });
  assert.deepEqual(validateShareName('app.sub-1'), { ok: true, value: 'app.sub-1' });
  for (const bad of ['', 'home', 'ns', 'ns1', 'admin', 'registrar', 'list', 'stop', '_acme-challenge.a', 'bad name', '-lead', 'a\nb']) {
    assert.equal(validateShareName(bad).ok, false, `expected invalid share name: ${JSON.stringify(bad)}`);
  }

  assert.deepEqual(validateShareTarget('8080'), { ok: true, value: '8080', kind: 'port' });
  assert.deepEqual(validateShareTarget('http://192.168.1.40/'), { ok: true, value: 'http://192.168.1.40', kind: 'url' });
  assert.deepEqual(validateShareTarget('http://[::1]:3000'), { ok: true, value: 'http://[::1]:3000', kind: 'url' });
  assert.deepEqual(validateShareTarget('unix:///run/app/app.sock'), { ok: true, value: 'unix:///run/app/app.sock', kind: 'unix' });
  assert.deepEqual(validateShareTarget('~/My Photos'), { ok: true, value: '~/My Photos', kind: 'folder' });
  assert.deepEqual(validateShareTarget('C:\\Photos'), { ok: true, value: 'C:\\Photos', kind: 'folder' });
  for (const bad of [
    '',
    '0',
    '70000',
    'http://user:pass@127.0.0.1:8080',
    'http://169.254.169.254/latest',
    'http://metadata.google.internal/',
    'http://8.8.8.8/',
    'http://[2001:4860:4860::8888]/',
    'ftp://192.168.1.10/files',
    'unix://relative.sock',
    '-rf',
    '8080\nid',
  ]) {
    assert.equal(validateShareTarget(bad).ok, false, `expected invalid share target: ${JSON.stringify(bad)}`);
  }

  assert.deepEqual(validateShareNote('  Family   photos  '), { ok: true, value: 'Family photos' });
  assert.equal(validateShareNote('line1\nline2').ok, false);
  assert.equal(validateShareNote('a'.repeat(141)).ok, false);
  assert.equal(validateShareNote('a'.repeat(140)).ok, true);
});

test('buildJoinCommands generates compact zsh-safe and PowerShell-safe start and manual commands', () => {
  const link = `https://${HOST}/join#k=hskey-TEST`;
  assert.equal(compactLinkArg(HOST, link), 'k=hskey-TEST');
  assert.equal(compactLinkArg('other.gate.example.com', link), link);

  const personalJoin = buildJoinCommands({ host: HOST, cleanLink: link, forShare: false, isWork: false });
  assert.equal(
    personalJoin.startCmd,
    `curl -fsSL --proto '=https' --proto-redir '=https' https://${HOST}/start | HOGMAN_EXPECTED_HOST='${HOST}' sh -s -- 'k=hskey-TEST'`,
  );
  assert.equal(
    personalJoin.manualCmd,
    `curl -fsSL --proto '=https' --proto-redir '=https' -o hogman "https://${HOST}/join/dl/hogman-$(uname -s)-$(uname -m)" && chmod +x hogman && ./hogman '${link}'`,
  );

  const shareLink = `https://${HOST}/join#k=hskey-TEST&for=share`;
  const personalShare = buildJoinCommands({ host: HOST, cleanLink: shareLink, forShare: true, isWork: false });
  assert.ok(personalShare.startCmd.endsWith(`'k=hskey-TEST&for=share' share blog 8080`));
  assert.ok(personalShare.manualCmd.endsWith(`share blog 8080 '${shareLink}'`));

  const workShare = buildJoinCommands({ host: HOST, cleanLink: shareLink, forShare: true, isWork: true });
  assert.ok(workShare.startCmd.endsWith(`'k=hskey-TEST&for=share' share cooler-1 http://192.168.1.40`));
  assert.ok(workShare.manualCmd.endsWith(`share cooler-1 http://192.168.1.40 '${shareLink}'`));

  // Custom share with tilde path, spaces, apostrophe, and --private-name.
  const customShare = buildJoinCommands({
    host: HOST,
    cleanLink: shareLink,
    forShare: true,
    share: { name: 'photos', target: '~/My Photos', privateName: false, note: "Mom's pics" },
  });
  assert.equal(customShare.ok, true);
  assert.ok(customShare.startCmd.endsWith(`'k=hskey-TEST&for=share' share photos ~/'My Photos' --note='Mom'\\''s pics'`));
  assert.ok(customShare.manualCmd.endsWith(`share photos ~/'My Photos' --note='Mom'\\''s pics' '${shareLink}'`));
  assert.ok(customShare.winStartCmd.endsWith(`-ExpectedHost '${HOST}' 'k=hskey-TEST&for=share' 'share' 'photos' ($HOME + '\\My Photos') '--note=Mom''s pics' }`));

  const privateShare = buildJoinCommands({
    host: HOST,
    cleanLink: shareLink,
    forShare: true,
    share: { name: '', target: '3000', privateName: true, note: 'Internal status' },
  });
  assert.equal(privateShare.ok, true);
  assert.ok(privateShare.startCmd.endsWith(`'k=hskey-TEST&for=share' share --private-name 3000 --note='Internal status'`));
  assert.ok(privateShare.winStartCmd.endsWith(`-ExpectedHost '${HOST}' 'k=hskey-TEST&for=share' 'share' '--private-name' '3000' '--note=Internal status' }`));

  // Local share helper for home.<pen> #host.
  const localShare = buildLocalShareCommands({ name: 'photos', target: '~/Photos', note: 'Trips', pen: 'bobo' });
  assert.equal(localShare.ok, true);
  assert.equal(localShare.unixCmd, `~/hogman share --pen bobo photos ~/Photos --note='Trips'`);
  assert.equal(localShare.winCmd, `& "$env:USERPROFILE\\hogman.exe" 'share' '--pen' 'bobo' 'photos' ($HOME + '\\Photos') '--note=Trips'`);

  // PowerShell single-quote escaping MUST double ASCII ' and all four Unicode
  // curly single-quote delimiters (U+2018, U+2019, U+201A, U+201B) in notes,
  // regular folder paths, and ~\ paths.
  for (const [label, ch] of [
    ['ASCII apostrophe', "'"],
    ['left single quote U+2018', '\u2018'],
    ['right single quote U+2019', '\u2019'],
    ['low-9 single quote U+201A', '\u201A'],
    ['high-reversed-9 quote U+201B', '\u201B'],
  ]) {
    const dbl = ch + ch;
    const payload = `Bob${ch}s blog${ch}; Write-Host PWNED; ${ch}`;
    const winDir = buildLocalShareCommands({
      name: 'blog',
      target: `C:\\Bob${ch}s Photos`,
      note: payload,
    });
    assert.equal(winDir.ok, true, label);
    assert.ok(winDir.winCmd.includes(`'C:\\Bob${dbl}s Photos'`), `folder failed for ${label}: ${winDir.winCmd}`);
    assert.ok(
      winDir.winCmd.includes(`'--note=Bob${dbl}s blog${dbl}; Write-Host PWNED; ${dbl}'`),
      `note failed for ${label}: ${winDir.winCmd}`,
    );

    const tildeDir = buildLocalShareCommands({
      name: 'blog',
      target: `~\\Bob${ch}s Photos`,
      note: payload,
    });
    assert.equal(tildeDir.ok, true, label);
    assert.ok(
      tildeDir.winCmd.includes(`($HOME + '\\Bob${dbl}s Photos')`),
      `tilde folder failed for ${label}: ${tildeDir.winCmd}`,
    );
  }

  // Direct helpers match buildJoinCommands output.
  assert.equal(buildStartCommand(HOST, link), personalJoin.startCmd);
  assert.equal(buildManualCommand(HOST, link), personalJoin.manualCmd);
  assert.equal(buildWindowsStartCommand(HOST, link), personalJoin.winStartCmd);
  assert.equal(buildWindowsManualCommand(HOST, link), personalJoin.winManualCmd);

  // Windows PowerShell commands enforce HTTPS-only curl.exe, avoid PS 5.1-incompatible '&&',
  // and pass -ExpectedHost and quoted arguments cleanly.
  for (const cmd of [
    personalJoin.winStartCmd,
    personalJoin.winManualCmd,
    personalShare.winStartCmd,
    personalShare.winManualCmd,
    workShare.winStartCmd,
    workShare.winManualCmd,
    customShare.winStartCmd,
    customShare.winManualCmd,
    privateShare.winStartCmd,
    privateShare.winManualCmd,
  ]) {
    assert.ok(cmd.includes("curl.exe -fsSL --proto '=https' --proto-redir '=https'"), `missing strict curl.exe in: ${cmd}`);
    assert.ok(!cmd.includes('&&'), `Windows PowerShell 5.1 does not support '&&': ${cmd}`);
  }
  assert.ok(personalJoin.winStartCmd.includes(`'https://${HOST}/start.ps1'`));
  assert.ok(personalJoin.winStartCmd.includes(`-ExpectedHost '${HOST}' 'k=hskey-TEST'`));
  assert.ok(personalShare.winStartCmd.endsWith(`-ExpectedHost '${HOST}' 'k=hskey-TEST&for=share' 'share' 'blog' '8080' }`));
  assert.ok(workShare.winStartCmd.endsWith(`-ExpectedHost '${HOST}' 'k=hskey-TEST&for=share' 'share' 'cooler-1' 'http://192.168.1.40' }`));
  assert.ok(personalJoin.winManualCmd.includes('hogman-windows-$a.exe'));
  assert.ok(personalShare.winManualCmd.includes(`.\\hogman.exe 'share' 'blog' '8080' '${shareLink}'`));
  assert.ok(workShare.winManualCmd.includes(`.\\hogman.exe 'share' 'cooler-1' 'http://192.168.1.40' '${shareLink}'`));
});

function makeJoinDOM() {
  const elems = new Map();
  const presets = [
    { dataset: { preset: 'port' }, onclick: null },
    { dataset: { preset: 'folder' }, onclick: null },
    { dataset: { preset: 'lan' }, onclick: null },
  ];
  const makeEl = id => {
    const el = {
      id,
      textContent: '',
      value: '',
      checked: false,
      disabled: false,
      placeholder: '',
      hidden: id === 'err' || id === 'main' || id === 'share-builder',
      dataset: {},
      onclick: null,
      oninput: null,
      onchange: null,
      setAttribute() {},
      replaceChildren() {},
    };
    elems.set(id, el);
    return el;
  };
  for (const id of [
    'err', 'what', 'cmd', 'cmd-manual', 'manual', 'proxy-note', 'proxy-zone', 'vpn-note', 'vpn-zone',
    'win-cmd', 'win-cmd-manual', 'win-manual', 'win-proxy-note', 'win-proxy-zone', 'win-vpn-note', 'win-vpn-zone',
    'win-expect-head', 'win-copy', 'win-copied',
    'expect-head', 'lead', 'unix-panel', 'win-panel', 'join-details',
    'share-details', 'sums-line', 'copy', 'copied', 'redeem', 'title', 'main',
    'share-builder', 'share-name-row', 'share-name', 'share-preview', 'share-name-err',
    'share-private', 'share-target', 'share-target-err', 'share-note-label', 'share-note', 'share-note-err',
  ]) {
    makeEl(id);
  }
  const doc = {
    documentElement: { dataset: {} },
    title: '',
    getElementById: id => elems.get(id) || null,
    querySelector: () => null,
    querySelectorAll: sel => (sel === '#share-presets button' ? presets : []),
    createElement: tag => ({ tag }),
    createTextNode: text => ({ text }),
  };
  return { doc, elems, presets };
}

test('initJoinPage tolerates a throwing sessionStorage getter when storage is omitted', async () => {
  const { doc, elems } = makeJoinDOM();

  const prevDesc = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage');
  Object.defineProperty(globalThis, 'sessionStorage', {
    configurable: true,
    get() {
      throw new Error('SecurityError: storage blocked');
    },
  });
  let replacedPath = null;
  try {
    await initJoinPage({
      doc,
      loc: { hash: '#t=abc123', host: HOST, pathname: '/join' },
      nav: { userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X)', clipboard: { writeText: async () => {} } },
      hist: { replaceState: (_s, _t, path) => { replacedPath = path; } },
      fetchFn: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ zone: 'demo.pens.hogman.network', theme: '' }),
      }),
    });
  } finally {
    if (prevDesc) Object.defineProperty(globalThis, 'sessionStorage', prevDesc);
    else delete globalThis.sessionStorage;
  }

  assert.equal(replacedPath, '/join');
  assert.equal(elems.get('err').hidden, true);
  assert.equal(elems.get('err').textContent, '');
  assert.equal(elems.get('main').hidden, false);
  assert.equal(elems.get('share-builder').hidden, true);
  assert.ok(elems.get('cmd').textContent.includes(`'t=abc123'`));
  assert.ok(elems.get('cmd-manual').textContent.includes(`https://${HOST}/join#t=abc123`));
  assert.equal(elems.get('title').textContent, 'Join demo.pens.hogman.network');
  assert.equal(elems.get('proxy-zone').textContent, 'demo.pens.hogman.network');
  assert.equal(elems.get('vpn-zone').textContent, 'demo.pens.hogman.network');
  assert.equal(elems.get('win-proxy-zone').textContent, 'demo.pens.hogman.network');
  assert.equal(elems.get('win-vpn-zone').textContent, 'demo.pens.hogman.network');
  assert.ok(elems.get('win-cmd').textContent.includes(`https://${HOST}/start.ps1`));
  assert.ok(elems.get('win-cmd').textContent.includes(`'t=abc123'`));
});

test('initJoinPage selects Windows panel on Windows UA and copies PowerShell command', async () => {
  const { doc, elems } = makeJoinDOM();

  let copiedText = '';
  await initJoinPage({
    doc,
    loc: { hash: '#t=win123', host: HOST, pathname: '/join' },
    nav: {
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
      clipboard: { writeText: async text => { copiedText = text; } },
    },
    storage: null,
    hist: { replaceState() {} },
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ zone: 'demo.pens.hogman.network', theme: '' }),
    }),
  });

  assert.equal(elems.get('unix-panel').hidden, true);
  assert.equal(elems.get('win-panel').hidden, false);
  assert.equal(elems.get('lead').hidden, false);
  assert.ok(elems.get('lead').textContent.includes('PowerShell'));
  assert.equal(elems.get('join-details').hidden, false);
  assert.equal(elems.get('sums-line').hidden, false);
  await elems.get('win-copy').onclick();
  assert.equal(copiedText, elems.get('win-cmd').textContent);
  assert.equal(elems.get('win-copied').textContent, 'Copied.');
});

test('initJoinPage shows interactive share builder for for=share links and disables copy until valid', async () => {
  const { doc, elems, presets } = makeJoinDOM();
  let copiedText = '';

  await initJoinPage({
    doc,
    loc: { hash: '#k=sharekey123&for=share', host: HOST, pathname: '/join' },
    nav: {
      userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X)',
      clipboard: { writeText: async text => { copiedText = text; } },
    },
    storage: null,
    hist: { replaceState() {} },
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ zone: 'demo.pens.hogman.network', theme: '' }),
    }),
  });

  // Builder visible, manual box visible, copy disabled until name & target are entered.
  assert.equal(elems.get('share-builder').hidden, false);
  assert.equal(elems.get('manual').hidden, false);
  assert.equal(elems.get('copy').disabled, true);
  assert.equal(elems.get('win-copy').disabled, true);
  assert.ok(!elems.get('cmd').textContent.includes('blog 8080'));

  // Reserved name shows error and keeps copy disabled.
  elems.get('share-name').value = 'home';
  elems.get('share-name').oninput();
  assert.equal(elems.get('share-name-err').hidden, false);
  assert.equal(elems.get('copy').disabled, true);

  // Valid name + preset folder + note enables copy and updates both commands.
  elems.get('share-name').value = 'photos';
  elems.get('share-name').oninput();
  presets[1].onclick(); // Folder -> ~/Photos
  elems.get('share-note').value = "Mom's pics";
  elems.get('share-note').oninput();

  assert.equal(elems.get('share-name-err').hidden, true);
  assert.equal(elems.get('share-target-err').hidden, true);
  assert.equal(elems.get('copy').disabled, false);
  assert.ok(elems.get('share-preview').textContent.includes('https://photos.demo.pens.hogman.network'));
  assert.ok(elems.get('cmd').textContent.endsWith(`'k=sharekey123&for=share' share photos ~/Photos --note='Mom'\\''s pics'`));
  assert.ok(elems.get('win-cmd').textContent.endsWith(`'k=sharekey123&for=share' 'share' 'photos' ($HOME + '\\Photos') '--note=Mom''s pics' }`));

  await elems.get('copy').onclick();
  assert.equal(copiedText, elems.get('cmd').textContent);
  assert.equal(elems.get('copied').textContent, 'Copied.');

  // Private random name hides name row and allows empty name.
  elems.get('share-name').value = '';
  elems.get('share-private').checked = true;
  elems.get('share-private').onchange();
  assert.equal(elems.get('share-name-row').hidden, true);
  assert.equal(elems.get('copy').disabled, false);
  assert.ok(elems.get('cmd').textContent.includes('share --private-name ~/Photos'));
});

test('join-page extension install button and copy use same-origin icon and official store URL', () => {
  const html = fs.readFileSync(new URL('../../join-page/index.html', import.meta.url), 'utf8');
  const storeURL = 'https://chromewebstore.google.com/detail/hogman/mgokdogedagoejnjmjpmbcmicbmhplkk';
  assert.ok(!html.includes('nothing else to set'), 'join-page must not claim nothing else to set');
  assert.ok(!html.includes('maxlength='), 'join-page must not use HTML maxlength (D-56: validate instead of truncating)');
  assert.ok(!html.includes('Windows support is coming soon'), 'join-page Windows tab must be active');
  assert.ok(html.includes('href="/start.ps1"'), 'join-page Windows tab must link to /start.ps1');
  assert.ok(
    html.includes(`<a class="ext-btn" href="${storeURL}" target="_blank" rel="noopener noreferrer">`),
    'join-page must render a real anchor button pointing to the official Chrome Web Store URL',
  );
  assert.ok(
    html.includes('<img class="ext-btn-icon" src="/join/assets/hogman-icon.webp" width="32" height="32" alt="">'),
    'join-page extension button must use the same-origin D-46 icon with empty alt',
  );
  assert.ok(html.includes('Install Hogman Extension'));
  assert.ok(html.includes('open its popup and turn on <code id="proxy-zone">this pen</code>. No proxy settings needed'));
  assert.ok(html.includes('open its popup and turn on <code id="vpn-zone">this pen</code>'));
  assert.ok(html.includes('open its popup and turn on <code id="win-proxy-zone">this pen</code>. No proxy settings needed'));
  assert.ok(html.includes('open its popup and turn on <code id="win-vpn-zone">this pen</code>'));
  assert.ok(!html.includes('hogman://'), 'join-page must never use custom hogman:// URL schemes for secrets');
});

test('initJoinPage shows mobile copy-and-paste instructions on phones and refuses share links on phones', async () => {
  const makeFixture = () => {
    const elems = new Map();
    for (const id of [
      'err', 'what', 'title', 'main', 'mobile-panel', 'mobile-copy', 'mobile-copied',
      'brand-link', 'brand-name', 'brand-tag', 'gate-pill', 'nav-links', 'vpn-note',
      'win-vpn-note', 'foot-tagline', 'foot-links', 'lead',
    ]) {
      elems.set(id, {
        id,
        textContent: '',
        hidden: id === 'err' || id === 'main' || id === 'mobile-panel',
        dataset: {},
        onclick: null,
        setAttribute() {},
        replaceChildren() {},
      });
    }
    const doc = {
      documentElement: { dataset: {} },
      title: '',
      getElementById: id => elems.get(id) || null,
      querySelector: () => null,
      querySelectorAll: () => [],
      createElement: tag => ({ tag }),
      createTextNode: text => ({ text }),
    };
    return { elems, doc };
  };

  // Invite link on iPhone shows mobile panel and copies cleanLink (never uses hogman://).
  const f1 = makeFixture();
  let copied = '';
  await initJoinPage({
    doc: f1.doc,
    loc: { hash: '#t=mob123', host: HOST, pathname: '/join' },
    nav: {
      userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)',
      clipboard: { writeText: async text => { copied = text; } },
    },
    storage: null,
    hist: { replaceState() {} },
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ zone: 'demo.pens.hogman.network', cert_mode: 'public', theme: '' }),
    }),
  });
  assert.equal(f1.elems.get('err').hidden, true);
  assert.equal(f1.elems.get('main').hidden, true);
  assert.equal(f1.elems.get('mobile-panel').hidden, false);
  assert.equal(f1.elems.get('title').textContent, 'Join demo.pens.hogman.network');
  await f1.elems.get('mobile-copy').onclick();
  assert.equal(copied, `https://${HOST}/join#t=mob123`);
  assert.ok(f1.elems.get('mobile-copied').textContent.includes('Paste link'));

  // Server share link on Android is refused cleanly.
  const f2 = makeFixture();
  await initJoinPage({
    doc: f2.doc,
    loc: { hash: '#k=srv123&for=share', host: HOST, pathname: '/join' },
    nav: {
      userAgent: 'Mozilla/5.0 (Linux; Android 16; Pixel 9)',
      clipboard: { writeText: async () => {} },
    },
    storage: null,
    hist: { replaceState() {} },
    fetchFn: async () => { throw new Error('should not fetch for share link on mobile'); },
  });
  assert.equal(f2.elems.get('err').hidden, false);
  assert.ok(f2.elems.get('err').textContent.includes('Share links are for computers'));
  assert.equal(f2.elems.get('mobile-panel').hidden, true);
});

test('portal QR onboarding copy reflects mobile app support and single-use 1-hour expiry', () => {
  const html = fs.readFileSync(new URL('../../portal/index.html', import.meta.url), 'utf8');
  assert.ok(!html.includes('(coming soon)'), 'portal phone QR copy should not say coming soon');
  assert.ok(html.includes('works once, valid for 1 hour'));
  assert.ok(!html.includes('hogman://'), 'portal must never emit custom hogman:// links');
});
