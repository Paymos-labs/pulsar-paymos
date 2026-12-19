import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const pkgModule = require('../lib/main.js');
const { core, createPaymosToolsPackage } = pkgModule;

function createMockDom() {
  class MockElement {
    constructor(tagName) {
      this.tagName = tagName.toUpperCase();
      this.children = [];
      this.listeners = new Map();
      this.value = '';
      this.textContent = '';
      this.className = '';
      this.type = '';
      this.name = '';
      this.placeholder = '';
      this.autocomplete = '';
      this.spellcheck = true;
      this.focused = false;
    }

    appendChild(child) {
      this.children.push(child);
      return child;
    }

    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, new Set());
      this.listeners.get(type).add(fn);
    }

    removeEventListener(type, fn) {
      const set = this.listeners.get(type);
      if (set) set.delete(fn);
    }

    dispatchEvent(event) {
      const set = this.listeners.get(event.type);
      if (!set) return;
      for (const fn of [...set]) {
        fn(event);
      }
    }

    focus() {
      this.focused = true;
    }
  }

  return {
    createElement(tagName) {
      return new MockElement(tagName);
    },
  };
}

function createMockAtom({
  selectedText = '',
  bufferText = '',
  cursorLine = '',
  configValues = {},
} = {}) {
  const registeredCommands = new Map();
  let disposedCount = 0;
  const notifications = [];
  const modalPanels = [];
  const insertedTexts = [];

  const editor = {
    getSelectedText: () => selectedText,
    getText: () => bufferText,
    getCursorBufferPosition: () => ({ row: 0, column: 0 }),
    lineTextForBufferRow: () => cursorLine,
    insertText: (text) => {
      insertedTexts.push(text);
    },
  };

  let activeEditor = editor;

  const atom = {
    config: {
      get: (key) => configValues[key],
      set: () => {
        throw new Error('paymos-tools must never write secrets or state into atom.config');
      },
    },
    commands: {
      add(target, map) {
        const keys = Object.keys(map);
        for (const cmd of keys) {
          registeredCommands.set(cmd, { target, handler: map[cmd] });
        }
        return {
          dispose() {
            disposedCount += 1;
            for (const cmd of keys) {
              registeredCommands.delete(cmd);
            }
          },
        };
      },
    },
    workspace: {
      getActiveTextEditor: () => activeEditor,
      addModalPanel({ item, visible }) {
        const destroyListeners = new Set();
        const panel = {
          item,
          visible,
          destroyed: false,
          onDidDestroy(fn) {
            destroyListeners.add(fn);
            return {
              dispose() {
                destroyListeners.delete(fn);
              },
            };
          },
          destroy() {
            if (this.destroyed) return;
            this.destroyed = true;
            this.visible = false;
            for (const fn of [...destroyListeners]) {
              fn();
            }
          },
        };
        modalPanels.push(panel);
        return panel;
      },
    },
    notifications: {
      addSuccess: (message, options) => notifications.push({ level: 'success', message, options }),
      addWarning: (message, options) => notifications.push({ level: 'warning', message, options }),
      addError: (message, options) => notifications.push({ level: 'error', message, options }),
      addInfo: (message, options) => notifications.push({ level: 'info', message, options }),
    },
  };

  return {
    atom,
    registeredCommands,
    notifications,
    modalPanels,
    insertedTexts,
    getDisposedCount: () => disposedCount,
    setActiveEditor: (ed) => {
      activeEditor = ed;
    },
  };
}

describe('Package Metadata, Menus, and CSON Snippets', () => {
  it('enforces zero runtime/dev dependencies, non-secret configSchema, and valid menus', () => {
    const pkgJson = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
    const menusJson = JSON.parse(
      fs.readFileSync(path.join(rootDir, 'menus', 'paymos-tools.json'), 'utf8')
    );

    assert.equal(pkgJson.name, 'paymos-tools');
    assert.equal(pkgJson.main, './lib/main');
    assert.equal(pkgJson.license, 'MIT');
    assert.equal(pkgJson.engines.atom, '>=1.0.0 <2.0.0');
    assert.equal(pkgJson.repository, 'https://github.com/Paymos-labs/pulsar-paymos');
    assert.equal(pkgJson.homepage, 'https://paymos.io/docs/overview');
    assert.equal(pkgJson.bugs, 'https://github.com/Paymos-labs/pulsar-paymos/issues');
    assert.deepEqual(pkgJson.dependencies, {});
    assert.deepEqual(pkgJson.devDependencies, {});

    // Config keys in package.json match lib/main.js and NEVER contain secret fields
    const pkgConfigKeys = Object.keys(pkgJson.configSchema).sort();
    const mainConfigKeys = Object.keys(pkgModule.config).sort();
    assert.deepEqual(pkgConfigKeys, mainConfigKeys);
    assert.deepEqual(pkgConfigKeys, [
      'clockSkewWarningSeconds',
      'replayToleranceSeconds',
      'requestTimeoutMs',
    ]);
    for (const key of pkgConfigKeys) {
      assert.equal(/secret|key|token|password/i.test(key), false);
    }

    // All menu commands exist in activationCommands
    const activeSet = new Set(pkgJson.activationCommands['atom-workspace']);
    const packageSubmenu = menusJson.menu[0].submenu[0].submenu;
    assert.equal(packageSubmenu.length, 4);
    for (const item of packageSubmenu) {
      assert.equal(activeSet.has(item.command), true, `Unregistered menu command: ${item.command}`);
    }
  });

  it('ships Electron 12 / Node 14.16 compatible runtime imports and valid CSON snippets', () => {
    const libFiles = [
      path.join(rootDir, 'lib', 'main.js'),
      ...fs
        .readdirSync(path.join(rootDir, 'lib', 'core'))
        .map((file) => path.join(rootDir, 'lib', 'core', file)),
    ];
    for (const filePath of libFiles) {
      const src = fs.readFileSync(filePath, 'utf8');
      assert.equal(
        /require\(\s*['"]node:/.test(src),
        false,
        `Runtime file must not use node: specifier for Electron 12 compat: ${path.basename(filePath)}`
      );
    }

    const cson = fs.readFileSync(
      path.join(rootDir, 'snippets', 'paymos-tools.cson'),
      'utf8'
    );
    assert.equal(/require\(\s*['"]node:/.test(cson), false);
    assert.match(cson, /'prefix': 'paymos-sign'/);
    assert.match(cson, /'prefix': 'paymos-verify-webhook'/);
    assert.match(cson, /'prefix': 'paymos-create-invoice'/);
    assert.match(cson, /https:\/\/api\.paymos\.io/);
    assert.match(cson, /X-Request-Timestamp/);
    assert.match(cson, /HMAC-SHA256 /);

    // Extract triple-quoted snippet bodies, unescape CSON \\n -> \n, strip TextMate tabstops, and parse as JS
    const bodyMatches = [...cson.matchAll(/"""\r?\n([\s\S]*?)\r?\n\s*"""/g)];
    assert.equal(bodyMatches.length, 3);
    for (const [, rawBody] of bodyMatches) {
      const jsSource = rawBody
        .replace(/\\\\/g, '\\')
        .replace(/\$\{\d+:([^}]+)\}/g, '$1')
        .replace(/\$\d+/g, '');
      assert.doesNotThrow(() => new Function(jsSource));
    }

    // Verify paymos-sign snippet hashes empty Buffer.alloc(0) as empty string "" (matching post_empty_body_signing)
    const signJs = bodyMatches[0][1].replace(/\\\\/g, '\\').replace(/\$0/g, '');
    const signFn = new Function('require', `${signJs}\nreturn signPaymosRequest;`)(require);
    const emptyBufHeaders = signFn({
      apiKey: 'pk_test_key',
      apiSecret: 'sk_test_secret',
      timestamp: 1700000000,
      method: 'POST',
      path: '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
      body: Buffer.alloc(0),
    });
    assert.equal(
      emptyBufHeaders.Authorization,
      'HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8='
    );
  });
});

describe('Pulsar Package Lifecycle & Commands (Mocked atom API)', () => {
  it('activates, disposes cleanly on deactivate(), and serializes empty object (zero secret persistence)', () => {
    const mock = createMockAtom();
    const pkg = createPaymosToolsPackage({ atom: mock.atom, document: createMockDom() });

    pkg.activate({});
    assert.equal(mock.registeredCommands.size, 4);
    assert.equal(mock.registeredCommands.has('paymos-tools:verify-webhook-selection'), true);
    assert.equal(mock.registeredCommands.has('paymos-tools:check-api-time'), true);
    assert.equal(mock.registeredCommands.has('paymos-tools:validate-checkout-url'), true);
    assert.equal(mock.registeredCommands.has('paymos-tools:insert-webhook-snippet'), true);
    assert.deepEqual(pkg.serialize(), {});

    pkg.deactivate();
    assert.equal(mock.registeredCommands.size, 0);
    assert.equal(mock.getDisposedCount(), 1);
  });

  it('verifies selected webhook offline via password-masked modal without leaking secrets', () => {
    const rawBody =
      '{"event_id":"evt_pulsar_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
    const transientSecret = ['whsec', 'pulsar99'].join('_');
    const signed = core.webhook.signWebhook({
      secret: transientSecret,
      timestamp: 1700000000,
      rawBody,
    });

    const mock = createMockAtom({
      selectedText: rawBody,
      configValues: { 'paymos-tools.replayToleranceSeconds': 300 },
    });
    const pkg = createPaymosToolsPackage({
      atom: mock.atom,
      document: createMockDom(),
      clock: () => 1_700_000_000_000,
    });

    pkg.activate();
    const modal = mock.registeredCommands.get('paymos-tools:verify-webhook-selection').handler();

    assert.equal(mock.modalPanels.length, 1);
    assert.equal(modal.secretInput.type, 'password');
    assert.equal(modal.secretInput.autocomplete, 'off');

    modal.headerInput.value = signed.header;
    modal.secretInput.value = transientSecret;
    modal.form.dispatchEvent({ type: 'submit', preventDefault() {} });

    // Inputs cleared immediately and modal destroyed
    assert.equal(modal.headerInput.value, '');
    assert.equal(modal.secretInput.value, '');
    assert.equal(mock.modalPanels[0].destroyed, true);

    assert.equal(mock.notifications.length, 1);
    const notif = mock.notifications[0];
    assert.equal(notif.level, 'success');
    assert.match(notif.options.detail, /invoice\.paid/);
    assert.match(notif.options.detail, /evt_pulsar_1/);

    const serializedNotifs = JSON.stringify(mock.notifications);
    assert.equal(serializedNotifs.includes('pulsar99'), false);
    assert.equal(serializedNotifs.includes(signed.signature), false);

    pkg.deactivate();
  });

  it('wipes password modal input on deactivate() and redacts secrets on failed verification', () => {
    const rawBody =
      '{"event_id":"evt_fail","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
    const badSecret = ['whsec', 'wrong77'].join('_');
    const mock = createMockAtom({ bufferText: rawBody });
    const pkg = createPaymosToolsPackage({
      atom: mock.atom,
      document: createMockDom(),
      clock: () => 1_700_000_000_000,
    });

    pkg.activate();

    // Open modal and close via deactivate()
    const modal1 = mock.registeredCommands.get('paymos-tools:verify-webhook-selection').handler();
    modal1.secretInput.value = badSecret;
    pkg.deactivate();
    assert.equal(modal1.secretInput.value, '');
    assert.equal(mock.modalPanels[0].destroyed, true);

    // Re-activate and submit invalid signature
    pkg.activate();
    const modal2 = mock.registeredCommands.get('paymos-tools:verify-webhook-selection').handler();
    modal2.headerInput.value = `t=1700000000,v1=${'0'.repeat(64)}`;
    modal2.secretInput.value = badSecret;
    modal2.form.dispatchEvent({ type: 'submit', preventDefault() {} });

    assert.equal(mock.notifications[0].level, 'error');
    const serialized = JSON.stringify(mock.notifications);
    assert.equal(serialized.includes('wrong77'), false);
    assert.equal(serialized.includes('0'.repeat(64)), false);
    pkg.deactivate();
  });

  it('reports /v1/time success, clock-skew warning, and safe error without leaking raw exceptions', async () => {
    const mock = createMockAtom({
      configValues: {
        'paymos-tools.requestTimeoutMs': 5000,
        'paymos-tools.clockSkewWarningSeconds': 30,
      },
    });

    // 1. Healthy clock skew
    const okPkg = createPaymosToolsPackage({
      atom: mock.atom,
      fetchServerTime: async () => ({
        url: 'https://api.paymos.io/v1/time',
        serverTime: 1700000000,
        serverIso: '2023-11-14T22:13:20.000Z',
        localTime: 1700000002,
        offsetSeconds: 2,
        skewSeconds: 2,
        latencyMs: 18,
      }),
    });
    okPkg.activate();
    await mock.registeredCommands.get('paymos-tools:check-api-time').handler();
    assert.equal(mock.notifications[0].level, 'success');
    assert.match(mock.notifications[0].message, /clock skew 2s/);
    okPkg.deactivate();

    // 2. High clock skew warning
    const skewPkg = createPaymosToolsPackage({
      atom: mock.atom,
      fetchServerTime: async () => ({
        url: 'https://api.paymos.io/v1/time',
        serverTime: 1700000000,
        serverIso: '2023-11-14T22:13:20.000Z',
        localTime: 1700000090,
        offsetSeconds: 90,
        skewSeconds: 90,
        latencyMs: 22,
      }),
    });
    skewPkg.activate();
    await mock.registeredCommands.get('paymos-tools:check-api-time').handler();
    assert.equal(mock.notifications[1].level, 'warning');
    assert.match(mock.notifications[1].message, /clock skew is 90s/);
    skewPkg.deactivate();

    // 3. Unexpected raw exception with embedded secret MUST NOT leak into notifications
    const leaked = ['sk', 'test', 'rawerr5'].join('_');
    const errPkg = createPaymosToolsPackage({
      atom: mock.atom,
      fetchServerTime: async () => {
        throw new Error(`internal socket error with ${leaked} and stack trace`);
      },
    });
    errPkg.activate();
    await mock.registeredCommands.get('paymos-tools:check-api-time').handler();
    assert.equal(mock.notifications[2].level, 'error');
    const errSerialized = JSON.stringify(mock.notifications[2]);
    assert.equal(errSerialized.includes('rawerr5'), false);
    assert.equal(errSerialized.includes('internal socket error'), false);
    errPkg.deactivate();
  });

  it('validates Hosted Checkout URLs and inserts canonical webhook verification snippet', () => {
    const mockValid = createMockAtom({
      selectedText: '  https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX  ',
    });
    const pkg1 = createPaymosToolsPackage({ atom: mockValid.atom });
    pkg1.activate();
    const validRes = mockValid.registeredCommands.get('paymos-tools:validate-checkout-url').handler();
    assert.equal(validRes.valid, true);
    assert.equal(mockValid.notifications[0].level, 'success');

    const inserted = mockValid.registeredCommands.get('paymos-tools:insert-webhook-snippet').handler();
    assert.equal(inserted, true);
    assert.equal(mockValid.insertedTexts.length, 1);
    assert.match(mockValid.insertedTexts[0], /X-Webhook-Signature/);
    assert.equal(mockValid.notifications[1].level, 'info');
    pkg1.deactivate();

    // Cursor-line fallback + invalid URL rejection
    const mockInvalid = createMockAtom({
      cursorLine: 'https://checkout.paymos.io:443/invoice/inv_1',
    });
    const pkg2 = createPaymosToolsPackage({ atom: mockInvalid.atom });
    pkg2.activate();
    const invalidRes = mockInvalid.registeredCommands
      .get('paymos-tools:validate-checkout-url')
      .handler();
    assert.equal(invalidRes.valid, false);
    assert.equal(invalidRes.reason, 'forbidden_port');
    assert.equal(mockInvalid.notifications[0].level, 'error');
    pkg2.deactivate();
  });

  it('aborts in-flight /v1/time on deactivate(), wipes secrets on external panel destroy, and rejects >1 MiB buffers before modal', async () => {
    // 1. In-flight /v1/time aborted on deactivate() emits ZERO notifications
    let receivedSignal = null;
    let resolveLate = null;
    const mockDeact = createMockAtom();
    const pkgDeact = createPaymosToolsPackage({
      atom: mockDeact.atom,
      fetchServerTime: ({ signal }) => {
        receivedSignal = signal;
        return new Promise((resolve) => {
          resolveLate = resolve;
        });
      },
    });
    pkgDeact.activate();
    const pendingCheck = mockDeact.registeredCommands.get('paymos-tools:check-api-time').handler();
    assert.equal(receivedSignal.aborted, false);
    pkgDeact.deactivate();
    assert.equal(receivedSignal.aborted, true);
    resolveLate({
      url: 'https://api.paymos.io/v1/time',
      serverTime: 1700000000,
      serverIso: '2023-11-14T22:13:20.000Z',
      localTime: 1700000000,
      offsetSeconds: 0,
      skewSeconds: 0,
      latencyMs: 5,
    });
    const lateResult = await pendingCheck;
    assert.equal(lateResult, null);
    assert.equal(mockDeact.notifications.length, 0);

    // 2. External panel.destroy() triggers panel.onDidDestroy and immediately wipes secret input without recursing
    const mockExt = createMockAtom({ selectedText: '{"event_id":"evt_1"}' });
    const pkgExt = createPaymosToolsPackage({ atom: mockExt.atom, document: createMockDom() });
    pkgExt.activate();
    const modal = mockExt.registeredCommands.get('paymos-tools:verify-webhook-selection').handler();
    modal.headerInput.value = 't=1700000000,v1=' + 'a'.repeat(64);
    modal.secretInput.value = ['whsec', 'extwipe'].join('_');
    mockExt.modalPanels[0].destroy();
    assert.equal(modal.headerInput.value, '');
    assert.equal(modal.secretInput.value, '');
    pkgExt.deactivate();

    // 3. Oversized (> 1 MiB) editor buffer is rejected BEFORE opening password modal
    const oversized = 'x'.repeat(core.catalog.DEFAULT_WEBHOOK_MAX_BODY_BYTES + 1);
    const mockBig = createMockAtom({ bufferText: oversized });
    const pkgBig = createPaymosToolsPackage({ atom: mockBig.atom, document: createMockDom() });
    pkgBig.activate();
    const resBig = mockBig.registeredCommands.get('paymos-tools:verify-webhook-selection').handler();
    assert.equal(resBig, null);
    assert.equal(mockBig.modalPanels.length, 0);
    assert.equal(mockBig.notifications.length, 1);
    assert.equal(mockBig.notifications[0].level, 'error');
    assert.match(mockBig.notifications[0].message, /exceeds maximum allowed size/);
    pkgBig.deactivate();
  });
});
