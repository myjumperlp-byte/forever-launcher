// Legacy of Azeroth launcher UI. Everything privileged happens in Rust (src-tauri); this file only calls its commands.
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);

let state = null;      // snapshot from get_state
let draft = null;      // settings being edited in the drawer
let toastTimer = 0;

// ------------------------------------------------------------------------------------------------ season
// Winter look from 1 December to 6 January: the snow key art, red/gold controls and snow that settles on the
// controls (snow.js). `?theme=christmas` / `?theme=normal` overrides the date, for a screenshot or a support call.
(function season() {
  const force = new URLSearchParams(location.search).get('theme');
  const now = new Date();
  const winter = now.getMonth() === 11 || (now.getMonth() === 0 && now.getDate() <= 6);
  if (force ? force !== 'christmas' : !winter) return;
  document.body.classList.add('christmas');
  window.laosSnow?.start();
})();

function toast(text) {
  const t = $('toast');
  t.textContent = text;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), 4500);
}

function log(line) {
  const pre = $('log');
  const time = new Date().toLocaleTimeString(lang);
  pre.textContent += `[${time}] ${line}\n`;
  pre.scrollTop = pre.scrollHeight;
}

function setStep(text, kind = '') {
  const s = $('step');
  s.textContent = text;
  s.className = 'step' + (kind ? ' ' + kind : '');
}

// ------------------------------------------------------------------------------------------------ state
// '' follows the system language; Rust gets the same language for its messages
function setLanguage(setting) {
  const code = resolveLanguage(setting);
  if (code === lang && document.documentElement.lang === code) return;
  applyLanguage(code);
  invoke('set_language', { language: code });
}

async function refresh() {
  state = await invoke('get_state');
  setLanguage(state.settings.language);
  $('realm-field').textContent = t('realm', { name: state.settings.server.name || 'Legacy of Azeroth' });
  $('version').textContent = `v${state.version} · ${{ windows: 'Windows', macos: 'macOS', linux: 'Linux' }[state.platform]}`;
  $('signup').hidden = !state.settings.server.website;
  const logged = !!state.email;
  $('view-login').hidden = logged;
  // a new login epoch asks for the password once: say why, and keep the address of the dropped session
  $('login-notice').hidden = logged || !state.loginNotice;
  $('login-notice').textContent = logged ? '' : state.loginNotice || '';
  if (!logged && state.prefillEmail && !$('email').value) $('email').value = state.prefillEmail;
  $('view-play').hidden = !logged;
  $('account').hidden = !logged;
  $('game-field').textContent = `${state.settings.server.name || 'Legacy of Azeroth'} ${state.gameVersion || '—'}`;
  // a different build is a hint, not a reason to refuse the start: the realm still accepts the older client,
  // but the player should update it, so the notice says how
  const notice = $('client-notice');
  notice.hidden = !state.buildMismatch;
  if (state.buildMismatch) {
    const { installed, expected } = state.buildMismatch;
    $('client-builds').textContent = `${installed} → ${expected}`;
    $('client-why').textContent = t('clientUpdateWhy', { installed, expected });
    $('client-steps').replaceChildren(...[1, 2, 3].map((i) => {
      const li = document.createElement('li');
      li.textContent = t(`clientUpdateStep${i}`, { expected });
      return li;
    }));
    $('client-help').onclick = () => openLink(state.settings.server.website);
  }
  if (logged) {
    $('account-email').textContent = state.email;
    $('avatar').textContent = state.email[0].toUpperCase();
  }
  // after setLanguage: the cache text carries the count, so it is written here in the player's language
  renderCacheOffer();
  updatePlayButton();
}

// what the Play button is waiting for: the folder to choose, or the file that is missing from the chosen one
function gameDirNotice() {
  return state.gameExe ? t('gameMissingAt', { path: state.gameExe }) : t('chooseGameDir');
}

// the message the step line currently shows about the folder, so it can be taken back once the folder is fine
let gameDirStep = '';

function updatePlayButton() {
  const play = $('play');
  play.disabled = state.playing || !state.gameFound;
  play.classList.toggle('running', state.playing);
  play.textContent = state.playing ? t('inGame') : t('play');
  if (!state.gameFound && !state.playing) {
    gameDirStep = gameDirNotice();
    setStep(gameDirStep, 'err');
  } else if (gameDirStep && $('step').textContent === gameDirStep) {
    // the folder is fine again (picked, or Battle.net finished updating): the hint must not stay
    gameDirStep = '';
    setStep('');
  }
}

async function refreshStatus() {
  const pill = $('status');
  try {
    const s = await invoke('server_status');
    pill.dataset.state = s.online ? 'online' : 'offline';
    $('status-text').textContent = t(s.online ? 'online' : 'offline');
  } catch {
    pill.dataset.state = 'offline';
    $('status-text').textContent = t('unreachable');
  }
}

async function refreshChecks() {
  try {
    const c = await invoke('checks');
    showCheck('check-hosts', c.hosts, c.hostsDetail);
    showCheck('check-cert', c.certificate, c.certificateDetail);
    if (c.wine) showWine(c.wine);
    // on Linux the prefix certificate is installed automatically at launch: only the hosts entry needs the user
    const needsCert = state.platform !== 'linux' && !c.certificate;
    const blocking = !c.hosts || needsCert;
    $('setup-notice').hidden = !blocking;
    $('setup-detail').textContent = [!c.hosts && c.hostsDetail, needsCert && c.certificateDetail]
      .filter(Boolean).join(' · ');
    layoutBanners();
    return c;
  } catch (e) {
    log(t('checks', { e }));
  }
}

function showCheck(id, ok, detail) {
  const el = $(id);
  el.dataset.ok = String(ok);
  el.querySelector('p').textContent = detail;
}

// Linux: Wine sessions an earlier start left behind (a crash leaves winedbg waiting forever), and whether the
// prefix was made by the runner now selected
function showWine(w) {
  let detail;
  if (!w.prefixExists) detail = t('wineNoPrefix');
  else if (w.runnerMismatch) detail = t('wineMismatch', { created: w.createdBy });
  else if (w.processes) detail = t('wineStale', { n: w.processes, mb: w.memoryMb });
  else detail = t('wineOk', { arch: w.arch || 'win64' });
  showCheck('check-wine', w.processes === 0 && w.prefixExists && !w.runnerMismatch, detail);
}

async function repair(btn) {
  btn.disabled = true;
  const label = btn.textContent;
  btn.textContent = t('working');
  try {
    const c = await invoke('repair');
    showCheck('check-hosts', c.hosts, c.hostsDetail);
    showCheck('check-cert', c.certificate, c.certificateDetail);
    toast(c.hosts ? t('pcReady') : t('partialRepair'));
  } catch (e) {
    toast(t('failed', { e }));
  } finally {
    btn.disabled = false;
    btn.textContent = label;
    refreshChecks();
  }
}

// ------------------------------------------------------------------------------------------------ login
$('login-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const btn = $('login-btn');
  const err = $('login-error');
  err.hidden = true;
  btn.disabled = true;
  btn.textContent = t('loggingIn');
  try {
    await invoke('login', { email: $('email').value, password: $('password').value });
    $('password').value = '';
    await refresh();
    refreshChecks();
  } catch (e) {
    err.textContent = String(e);
    err.hidden = false;
  } finally {
    btn.disabled = false;
    btn.textContent = t('loginButton');
  }
});

$('logout').addEventListener('click', async () => {
  await invoke('logout');
  await refresh();
});

$('signup-link').addEventListener('click', (ev) => {
  ev.preventDefault();
  window.__TAURI__.opener.openUrl(state.settings.server.website);
});

// ------------------------------------------------------------------------------------------------ play
// One click, one attempt. Without the guard a second click while the start is running fires another play
// command, and the error the backstop then returns clears state.playing although the first start is still going.
let playInFlight = false;
let lastPlayAt = 0;

$('play').addEventListener('click', async () => {
  const now = Date.now();
  // running attempt, or the same physical press delivered twice: do nothing
  if (playInFlight || now - lastPlayAt < 300) return;
  playInFlight = true;
  lastPlayAt = now;
  $('log').textContent = '';
  state.playing = true;
  updatePlayButton();
  setStep(t('preparing'));
  try {
    await invoke('play');
  } catch (e) {
    state.playing = false;
    updatePlayButton();
    setStep(String(e), 'err');
    log(t('error', { e }));
    refresh();   // an expired session sends back to the login view
  } finally {
    playInFlight = false;
  }
});

$('setup-fix').addEventListener('click', (ev) => repair(ev.currentTarget));
$('toggle-log').addEventListener('click', (ev) => {
  ev.preventDefault();
  $('log-box').hidden = !$('log-box').hidden;
});
$('close-log').addEventListener('click', () => ($('log-box').hidden = true));
$('repair').addEventListener('click', (ev) => repair(ev.currentTarget));

$('wine-clean').addEventListener('click', async (ev) => {
  const btn = ev.currentTarget;
  btn.disabled = true;
  try {
    const n = await invoke('cleanup_wine');
    toast(t('wineCleanDone', { n }));
    await refreshChecks();
  } catch (e) {
    toast(t('failed', { e }));
  } finally {
    btn.disabled = false;
  }
});

$('wine-reset').addEventListener('click', async (ev) => {
  const yes = await window.__TAURI__.dialog.confirm(t('wineResetConfirm'), { title: t('wineReset'), kind: 'warning' });
  if (!yes) return;
  const btn = ev.currentTarget;
  btn.disabled = true;
  try {
    const p = await invoke('reset_prefix');
    toast(t('wineResetDone', { p }));
    await refreshChecks();
  } catch (e) {
    toast(t('failed', { e }));
  } finally {
    btn.disabled = false;
  }
});

listen('game', ({ payload }) => {
  const { kind, message } = payload;
  if (kind === 'log') return log(message);
  log(message);
  if (kind === 'step' || kind === 'running') setStep(message);
  if (kind === 'ready') setStep(message, 'ok');
  // the key is in place, but a store the client kept was not written: "partly", not a success that is not there
  if (kind === 'warn') setStep(message, 'warn');
  if (kind === 'error') setStep(message, 'err');
  if (kind === 'closed' || kind === 'error') {
    state.playing = false;
    updatePlayButton();
    if (kind === 'closed') setStep('');
  }
});

// ------------------------------------------------------------------------------------------------ settings
function option(select, value, label) {
  const o = document.createElement('option');
  o.value = value;
  o.textContent = label;
  select.append(o);
}

function fillSettings() {
  draft = structuredClone(state.settings);
  $('s-game-dir').value = draft.gameDir;
  const loc = $('s-locale');
  loc.replaceChildren();
  state.locales.forEach((l) => option(loc, l, l));
  loc.value = draft.locale;
  $('linux-settings').hidden = state.platform !== 'linux';
  if (state.platform === 'linux') {
    const r = $('s-runner');
    r.replaceChildren();
    state.runners.forEach(([name, path]) => option(r, path, name));
    if (![...r.options].some((o) => o.value === draft.linux.runner) && draft.linux.runner) option(r, draft.linux.runner, draft.linux.runner);
    r.value = draft.linux.runner;
    $('s-prefix').value = draft.linux.prefix;
    $('s-gamescope').checked = draft.linux.gamescope;
    $('s-gamescope-args').value = draft.linux.gamescopeArgs;
    $('s-keyboard').value = draft.linux.keyboard;
  }
  const language = $('s-language');
  language.replaceChildren();
  option(language, '', t('systemLanguage'));
  Object.entries(LANGUAGES).forEach(([code, name]) => option(language, code, name));
  language.value = draft.language || '';
  $('s-address').value = draft.server.address;
  $('s-website').value = draft.server.website;
  $('s-portal').value = draft.server.portal;
  $('s-bnet-port').value = draft.server.bnetPort;
  $('s-rest-port').value = draft.server.restPort;
  $('s-world-port').value = draft.server.worldPort;
  gameDirState();
}

function gameDirState() {
  const el = $('game-dir-state');
  const dir = $('s-game-dir').value.trim();
  const same = dir === state.settings.gameDir;
  const game = state.platform === 'macos' ? t('gameApp') : 'Wow.exe';
  el.textContent = !dir ? t('noFolder') : same && state.gameFound ? t('gameFound', { game }) : same ? t('gameMissing', { game }) : '';
  el.className = 'small ' + (same && state.gameFound ? 'ok' : dir && same ? 'ko' : '');
}

function openSettings() {
  fillSettings();
  $('settings').hidden = false;
  $('scrim').hidden = false;
  refreshChecks();
}

function closeSettings() {
  $('settings').hidden = true;
  $('scrim').hidden = true;
}

// a port the field does not hold (empty, 0, nonsense) keeps the value that was saved before
function port(input, fallback) {
  const n = Number(input.value);
  return Number.isInteger(n) && n > 0 && n < 65536 ? n : fallback;
}

async function pick(input, title) {
  const dir = await window.__TAURI__.dialog.open({ directory: true, title, defaultPath: input.value || undefined });
  if (dir) {
    input.value = dir;
    if (input.id === 's-game-dir') {
      // the install root is not the folder the game starts from: the launcher takes the channel folder inside it
      input.value = await invoke('resolve_game_dir', { gameDir: dir });
      const loc = await invoke('detect_locale', { gameDir: input.value });
      if (loc) $('s-locale').value = loc;
      gameDirState();
    }
  }
}

$('open-settings').addEventListener('click', openSettings);
$('play-settings').addEventListener('click', openSettings);
$('close-settings').addEventListener('click', closeSettings);
$('cancel-settings').addEventListener('click', closeSettings);
$('scrim').addEventListener('click', closeSettings);
$('pick-game').addEventListener('click', () => pick($('s-game-dir'), t('pickGameDir')));
$('pick-prefix').addEventListener('click', () => pick($('s-prefix'), t('pickPrefix')));
$('s-game-dir').addEventListener('input', gameDirState);
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('settings').hidden) closeSettings(); });

$('save-settings').addEventListener('click', async () => {
  draft.gameDir = $('s-game-dir').value.trim();
  draft.locale = $('s-locale').value;
  draft.language = $('s-language').value;
  if (state.platform === 'linux') {
    draft.linux.runner = $('s-runner').value;
    draft.linux.prefix = $('s-prefix').value.trim();
    draft.linux.gamescope = $('s-gamescope').checked;
    draft.linux.gamescopeArgs = $('s-gamescope-args').value.trim();
    draft.linux.keyboard = $('s-keyboard').value.trim();
  }
  draft.server.address = $('s-address').value.trim();
  draft.server.website = $('s-website').value.trim();
  draft.server.portal = $('s-portal').value.trim();
  draft.server.bnetPort = port($('s-bnet-port'), state.settings.server.bnetPort);
  draft.server.restPort = port($('s-rest-port'), state.settings.server.restPort);
  draft.server.worldPort = port($('s-world-port'), state.settings.server.worldPort);
  try {
    await invoke('save_settings', { settings: draft });
    closeSettings();
    await refresh();
    refreshStatus();
    refreshChecks();
    refreshNews();
    toast(t('saved'));
  } catch (e) {
    toast(t('saveFailed', { e }));
  }
});

// ------------------------------------------------------------------------------------------------ news
// shown until the website has a blog (<website>/api/news)
const defaultNews = () => [1, 2, 3].map((i) => ({ tag: t(`news${i}Tag`), title: t(`news${i}`), image: '', url: '' }));

function openLink(url) {
  if (url) window.__TAURI__.opener.openUrl(url);
}

async function refreshNews() {
  let items = [];
  try {
    items = await invoke('news');
  } catch (e) {
    console.debug('news:', e);
  }
  const fromSite = items.length > 0;
  if (!fromSite) items = defaultNews();
  const website = state.settings.server.website;
  $('news-more').hidden = !fromSite || !website;
  $('news-more').onclick = (ev) => { ev.preventDefault(); openLink(website); };
  $('news').replaceChildren(...items.slice(0, 3).map((n) => {
    const card = document.createElement('button');
    card.className = 'news-card';
    card.type = 'button';
    // a drawn placeholder when the post has no image (or it does not load)
    const thumb = () => Object.assign(document.createElement('div'), { className: 'thumb', textContent: 'F' });
    let img = thumb();
    if (n.image) {
      img = document.createElement('img');
      img.src = n.image;
      img.alt = '';
      img.onerror = () => img.replaceWith(thumb());
    }
    const body = document.createElement('div');
    body.className = 'body';
    const tag = document.createElement('span');
    tag.className = 'tag';
    tag.textContent = n.tag || t('newsTag');
    const title = document.createElement('strong');
    title.textContent = n.title;
    body.append(tag, title);
    if (n.date) {
      const date = document.createElement('span');
      date.className = 'date';
      date.textContent = n.date;
      body.append(date);
    }
    card.append(img, body);
    card.addEventListener('click', () => openLink(n.url || website));
    return card;
  }));
}

// ------------------------------------------------------------------------------------------------ update
// asked once per start; the banner updates in place, the download page is the fallback
let updateUrl = '';

// The banners are fixed at the same place: each one below every banner that is shown above it (cache offer,
// PC setup, then the update notice).
function layoutBanners() {
  const cache = !$('cache-notice').hidden;
  const setup = !$('setup-notice').hidden;
  $('setup-notice').classList.toggle('pushed', cache);
  $('update-notice').classList.toggle('pushed', cache || setup);
  $('update-notice').classList.toggle('pushed2', cache && setup);
}

async function checkUpdate() {
  try {
    const u = await invoke('check_update');
    if (!u) return;
    updateUrl = u.url;
    $('update-detail').textContent = t('updateDetail', { latest: u.latest, current: u.current });
    $('update-notice').hidden = false;
    layoutBanners();
  } catch (e) {
    console.debug('update:', e);
  }
}

// download, then restart: the new build is put in place at the start of the next launch
$('update-download').addEventListener('click', async (ev) => {
  const btn = ev.currentTarget;
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = t('updateInstalling');
  try {
    const version = await invoke('install_update');
    log(t('updateReady', { version }));
    await invoke('relaunch');
  } catch (e) {
    // whatever went wrong, the release page still carries the file for this system
    toast(t('updateFailed', { e }));
    openLink(updateUrl);
    btn.disabled = false;
    btn.textContent = label;
  }
});

$('update-dismiss').addEventListener('click', () => ($('update-notice').hidden = true));

// ------------------------------------------------------------------------------------------------ client cache
// The client's Cache folder is offered once: this side only deletes it after the player confirmed in the dialog,
// and the Rust side remembers that confirmation per install root (see config::clear_cache_once). "Later" writes
// nothing, so the offer is back on the next start.
let cacheDismissed = false;
function renderCacheOffer() {
  const offer = state && state.cacheOffer;
  $('cache-notice').hidden = !offer || cacheDismissed;
  if (offer) $('cache-detail').textContent = t('cacheText', { entries: offer.entries });
  layoutBanners();
}

$('cache-later').addEventListener('click', () => {
  cacheDismissed = true;
  $('cache-notice').hidden = true;
  layoutBanners();
});

$('cache-clear').addEventListener('click', async () => {
  const btn = $('cache-clear');
  try {
    const confirmed = await window.__TAURI__.dialog.confirm(t('cacheConfirm'), {
      title: t('cacheTitle'),
      kind: 'warning',
    });
    if (!confirmed) return;
    btn.disabled = true;
    const entries = await invoke('clear_client_cache');
    $('cache-notice').hidden = true;
    layoutBanners();
    if (entries) toast(t('cacheCleared', { entries }));
  } catch (e) {
    toast(t('cacheFailed', { e }));
  } finally {
    btn.disabled = false;
  }
});

// ------------------------------------------------------------------------------------------------ start
// one status poll per window, also when the retry runs the start a second time
let statusTimer = 0;
async function boot() {
  // the builds the realm accepts are read from the launcher repository first, so the client notice above the
  // Play button compares against the build the server really runs and not against the one this build shipped with
  try {
    await invoke('check_client');
  } catch (e) {
    console.debug('client builds:', e);
  }
  await refresh();
  refreshStatus();
  refreshNews();
  checkUpdate();
  if (state.email) refreshChecks();
  if (!statusTimer) statusTimer = setInterval(refreshStatus, 20000);
  // a start that failed before and worked on the retry: the reason and the button go away
  $('retry-startup').hidden = true;
  $('login-error').hidden = true;
  $('login-error').textContent = '';
}

// A start that cannot read the native state must not leave an empty window (#view-login is hidden in the HTML):
// the login view comes back with the reason and a button that runs the same start again.
function startupFailed(e) {
  console.error('startup:', e);
  $('view-play').hidden = true;
  $('view-login').hidden = false;
  const err = $('login-error');
  err.textContent = t('startupFailed', { e });
  err.hidden = false;
  $('retry-startup').hidden = false;
}

$('retry-startup').addEventListener('click', () => {
  $('retry-startup').hidden = true;
  boot().catch(startupFailed);
});

boot().catch(startupFailed);

// Battle.net can update or replace the client while the launcher stays open: read the folder and the build
// again whenever the window comes back to the front, so an outdated build or a momentarily missing game app
// is not kept until the next start.
window.addEventListener('focus', () => refresh().catch((e) => console.debug('refresh:', e)));
