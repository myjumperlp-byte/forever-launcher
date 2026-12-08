// Startup, login and client-cache behaviour of app/ui without a browser: `node --test app/ui/tests`.
// The DOM comes from index.html (every id, plus the `hidden` attribute as written), Tauri is stubbed, so the
// start path can be tested without building or starting the app.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ui = path.join(__dirname, '..');
const markup = fs.readFileSync(path.join(ui, 'index.html'), 'utf8');

function fakeElement(id) {
  const el = {
    id,
    hidden: false,
    disabled: false,
    value: '',
    checked: false,
    textContent: '',
    className: '',
    placeholder: '',
    title: '',
    dataset: {},
    style: {},
    children: [],
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
    setAttribute() {},
    removeAttribute() {},
    focus() {},
    append() {},
    replaceChildren() {},
    insertAdjacentHTML() {},
    querySelector: () => fakeElement(`${id}-child`),
    querySelectorAll: () => [],
    getContext: () => null,
    addEventListener(event, handler) {
      el[`on${event}`] = handler;
    },
  };
  return el;
}

function state(overrides = {}) {
  const { settings, ...rest } = overrides;
  return {
    settings: {
      server: { name: 'Legacy of Azeroth', website: 'https://legacy-of-azeroth.com' },
      language: 'en',
      gameDir: '/games/WoWF/_forever_',
      ...(settings || {}),
    },
    email: null,
    platform: 'macos',
    version: '1.4.12',
    locales: [],
    runners: [],
    gameFound: true,
    gameVersion: '1.60.1',
    gameExe: '/games/WoWF/_forever_/Wow.exe',
    playing: false,
    buildMismatch: null,
    cacheOffer: null,
    prefillEmail: null,
    loginNotice: null,
    ...rest,
  };
}

function start(scenario) {
  const elements = {};
  for (const match of markup.matchAll(/<[^>]*\bid="([^"]+)"[^>]*>/g)) {
    const el = fakeElement(match[1]);
    el.hidden = /\shidden[\s>]/.test(match[0]);
    // the translation attributes, so applyLanguage() fills the elements it fills in the real window
    for (const attribute of match[0].matchAll(/(data-i18n(?:-title|-placeholder)?)="([^"]*)"/g)) {
      const suffix = attribute[1].slice('data-i18n'.length).replace(/^-([a-z])/, (_, c) => c.toUpperCase());
      el.dataset[suffix === '' ? 'i18n' : `i18n${suffix}`] = attribute[2];
    }
    elements[match[1]] = el;
  }
  const calls = [];
  const dialogs = [];
  let stateCalls = 0;
  const invoke = async (command) => {
    calls.push(command);
    switch (command) {
      case 'get_state': {
        stateCalls += 1;
        if (scenario.fail || (scenario.failFirst && stateCalls === 1)) {
          throw new Error('native state unavailable');
        }
        const s = typeof scenario.state === 'function' ? scenario.state() : scenario.state;
        return { ...s, settings: { ...s.settings, server: { ...s.settings.server } } };
      }
      case 'check_client':
        return [];
      case 'server_status':
        return { online: true };
      case 'news':
        return [];
      case 'checks':
        return { hosts: true, certificate: true };
      case 'clear_client_cache':
        return { cleared: true, entries: 12 };
      default:
        return null;
    }
  };
  const context = {
    console: { log() {}, debug() {}, error() {}, warn() {} },
    document: {
      documentElement: { lang: 'en' },
      body: { classList: { add() {}, remove() {}, toggle() {} } },
      getElementById: (id) => (elements[id] ||= fakeElement(id)),
      createElement: (tag) => fakeElement(tag),
      querySelector: () => null,
      querySelectorAll: (selector) => {
        const key = { '[data-i18n]': 'i18n', '[data-i18n-title]': 'i18nTitle', '[data-i18n-placeholder]': 'i18nPlaceholder' }[selector];
        return key ? Object.values(elements).filter((el) => el.dataset[key]) : [];
      },
      addEventListener() {},
      title: '',
    },
    navigator: { languages: ['en'], language: 'en' },
    location: { search: '' },
    setTimeout: () => 1,
    clearTimeout() {},
    setInterval: () => 1,
    clearInterval() {},
    URLSearchParams,
    structuredClone,
    addEventListener() {},
    __TAURI__: {
      core: { invoke },
      event: { listen: async () => () => {} },
      dialog: {
        confirm: (message, options) => {
          dialogs.push({ message, options });
          return scenario.confirm ? scenario.confirm() : Promise.resolve(false);
        },
        open: async () => null,
      },
      opener: { openUrl: async () => {} },
    },
  };
  context.window = context;
  context.globalThis = context;
  vm.createContext(context);
  for (const file of ['i18n.js', 'app.js']) {
    vm.runInContext(fs.readFileSync(path.join(ui, file), 'utf8'), context, { filename: file });
  }
  return { elements, calls, dialogs };
}

// invoke is async and boot() starts several without awaiting: let their microtasks run
async function settle() {
  for (let i = 0; i < 25; i += 1) await new Promise((resolve) => setImmediate(resolve));
}

test('a failing start shows the login view with the reason and a retry button', async () => {
  const { elements } = start({ fail: true, state: state() });
  await settle();
  assert.equal(elements['view-login'].hidden, false, 'the login view is visible instead of an empty window');
  assert.equal(elements['login-error'].hidden, false);
  assert.match(elements['login-error'].textContent, /native state unavailable/);
  assert.equal(elements['retry-startup'].hidden, false, 'the retry button is offered');
});

test('retry runs the same start again and reaches the play view', async () => {
  const { elements } = start({ failFirst: true, state: state({ email: 'player@example.com' }) });
  await settle();
  assert.equal(elements['retry-startup'].hidden, false);

  await elements['retry-startup'].onclick();
  await settle();
  assert.equal(elements['retry-startup'].hidden, true, 'the button is gone once the start worked');
  assert.equal(elements['login-error'].hidden, true);
  assert.equal(elements['view-login'].hidden, true);
  assert.equal(elements['view-play'].hidden, false);
});

test('a signed-out start shows the login form with the address of the dropped session', async () => {
  const { elements } = start({
    state: state({ prefillEmail: 'old@example.com', loginNotice: 'Please log in again.' }),
  });
  await settle();
  assert.equal(elements['view-login'].hidden, false);
  assert.equal(elements['view-play'].hidden, true);
  assert.equal(elements['email'].value, 'old@example.com');
  assert.equal(elements['login-notice'].hidden, false);
  assert.equal(elements['login-notice'].textContent, 'Please log in again.');
});

test('a signed-in start shows the play view and enables Play', async () => {
  const { elements } = start({ state: state({ email: 'player@example.com' }) });
  await settle();
  assert.equal(elements['view-login'].hidden, true);
  assert.equal(elements['view-play'].hidden, false);
  assert.equal(elements['play'].disabled, false);
  assert.equal(elements['cache-notice'].hidden, true, 'no offer without a cache');
});

test('the cache is cleared once, and only after the dialog was confirmed', async () => {
  const { elements, calls, dialogs } = start({
    confirm: () => Promise.resolve(false),
    state: state({ email: 'player@example.com', cacheOffer: { entries: 12 } }),
  });
  await settle();
  assert.equal(elements['cache-notice'].hidden, false, 'the offer is shown');
  assert.match(elements['cache-detail'].textContent, /12/);

  // a declined dialog leaves the client's files alone and keeps the offer
  await elements['cache-clear'].onclick();
  await settle();
  assert.equal(dialogs.length, 1);
  assert.equal(dialogs[0].options.kind, 'warning');
  assert.equal(calls.filter((c) => c === 'clear_client_cache').length, 0);
  assert.equal(elements['cache-notice'].hidden, false);

  // a confirmed dialog deletes exactly once
  const confirmed = start({
    confirm: () => Promise.resolve(true),
    state: state({ email: 'player@example.com', cacheOffer: { entries: 12 } }),
  });
  await settle();
  await confirmed.elements['cache-clear'].onclick();
  await settle();
  assert.equal(confirmed.calls.filter((c) => c === 'clear_client_cache').length, 1);
  assert.equal(confirmed.elements['cache-notice'].hidden, true);
});

test('the cache text is written in the language the state names, on the first paint', async () => {
  const { elements } = start({
    state: state({ settings: { language: 'fr' }, cacheOffer: { entries: 5 } }),
  });
  await settle();
  assert.equal(elements['cache-notice'].hidden, false);
  assert.match(elements['cache-detail'].textContent, /Le cache du client contient 5 fichiers/);
  assert.equal(elements['cache-clear'].textContent, 'Vider le cache');
});

test('"Later" hides the offer without touching the client files', async () => {
  const { elements, calls, dialogs } = start({
    confirm: () => Promise.resolve(true),
    state: state({ email: 'player@example.com', cacheOffer: { entries: 3 } }),
  });
  await settle();
  await elements['cache-later'].onclick();
  await settle();
  assert.equal(elements['cache-notice'].hidden, true);
  assert.equal(calls.filter((c) => c === 'clear_client_cache').length, 0);
  assert.equal(dialogs.length, 0, 'no dialog for "Later"');
});
