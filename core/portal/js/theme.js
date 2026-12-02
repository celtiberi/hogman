import { replaceLinks } from './dom.js';

export function applyWorkTheme(doc) {
  const $ = id => doc.getElementById(id);
  doc.documentElement.dataset.theme = 'work';
  doc.title = 'Portal · Hogman for Work';
  const meta = doc.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', '#14181f');

  $('brand-name').textContent = 'Hogman';
  $('brand-tag').hidden = false;

  $('nav-herd').textContent = 'Members';
  $('nav-host').textContent = 'Bridge';
  $('nav-docs').href = 'https://work.hogman.network/docs/';
  $('stat-sites-label').textContent = 'Bridges & apps';
  $('sites-title').textContent = 'Bridges & apps';
  $('all-devices-intro').textContent = 'Every enrolled staff workstation and bridge server across this pen. Remove a lost laptop or retired bridge at any time.';
  $('audit-intro').textContent = 'Audit log of member onboarding, offboarding, role changes, device enrollments, and bridged services in this pen.';
  $('status-pill-text').textContent = 'Connected to private network \u00b7 HTTPS only';

  $('sites-host-link').textContent = '+ Add a bridge or app \u2193';
  $('sites-empty').textContent = 'No bridged devices or apps yet. Use Add a site or bridge below to put a LAN controller or internal web app into this pen.';

  if ($('device-card-title')) {
    $('device-card-title').textContent = 'Add another workstation';
  }
  if ($('device-card-host-tip')) {
    $('device-card-host-tip').replaceChildren(
      doc.createTextNode('Want to bridge equipment from a Raspberry Pi or mini PC instead? Use '),
      Object.assign(doc.createElement('a'), {
        href: '#host',
        textContent: 'Add a site or bridge',
      }),
      doc.createTextNode(' above.'),
    );
  }
  $('invite-note').placeholder = 'Who is it for? (e.g. Jordan \u2014 HVAC contractor, Store North)';
  if ($('pen-code-title')) $('pen-code-title').textContent = 'Join code';
  if ($('pen-code-intro')) {
    $('pen-code-intro').textContent =
      'Reusable code for onboarding a team or class. Off by default \u2014 open it during a session, then close it. Anyone who joins picks their own handle and gets a 15-minute setup window.';
  }
  if ($('pen-code-open-btn')) $('pen-code-open-btn').textContent = 'Open join code';
  if ($('pen-code-qr')) $('pen-code-qr').setAttribute('alt', 'QR code for the join code');

  $('herd-title').textContent = 'Members';
  $('herd-intro').textContent = 'Everyone with access to this pen. Suspending cuts off all their devices in ~2 seconds and is reversible. Removing ends membership permanently and retires their handle and site names.';
  $('herd-recovery').textContent = 'Someone lost every enrolled device? There is no account recovery: issue a new invite, restore their role, then remove the old account (demote an old owner to admin first).';

  $('host-title').textContent = 'Add a site or bridge';
  $('host-guide-link').textContent = 'Bridging guide \u2192';
  $('host-guide-link').href = 'https://work.hogman.network/docs/share.html';
  $('host-intro').textContent = 'Bridge an existing LAN controller (plain HTTP is fine on the LAN) or an internal web app into this pen over standard HTTPS (port 443).';
  $('host-hint-ctlog').replaceChildren(
    doc.createTextNode('Bridged site names appear in public certificate logs (traffic stays private) \u2014 check "Use a private random name" above if you want a random hostname. A pen hides devices from the internet; it does not patch firmware.'),
  );

  $('foot-tagline').textContent = 'Hogman for Work \u00b7 Open source (AGPL-3.0)';
  replaceLinks(doc, $('foot-links'), [
    ['work.hogman.network', 'https://work.hogman.network/'],
    ['Docs', 'https://work.hogman.network/docs/'],
    ['Bridging guide', 'https://work.hogman.network/docs/share.html'],
    ['Security', 'https://work.hogman.network/docs/security.html'],
    ['FAQ', 'https://work.hogman.network/docs/faq.html'],
  ], ' \u00b7 ');
}
