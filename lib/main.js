'use strict';

const catalog = require('./core/catalog');
const signer = require('./core/signer');
const webhook = require('./core/webhook');
const checkout = require('./core/checkout');
const problem = require('./core/problem');
const redact = require('./core/redact');
const client = require('./core/client');

/**
 * Non-secret Pulsar Editor settings schema.
 * Webhook signing secrets and API secrets are NEVER stored in atom.config or disk state.
 */
const config = Object.freeze({
  replayToleranceSeconds: {
    title: 'Webhook Replay Tolerance (seconds)',
    description:
      'Maximum allowed clock skew between X-Webhook-Signature timestamp (t=) and local time (0 to 86400 seconds; default 300).',
    type: 'integer',
    default: catalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    minimum: catalog.MIN_WEBHOOK_TOLERANCE_SECONDS,
    maximum: catalog.MAX_WEBHOOK_TOLERANCE_SECONDS,
    order: 1,
  },
  requestTimeoutMs: {
    title: 'API Time Probe Timeout (ms)',
    description:
      'Timeout in milliseconds for unauthenticated GET https://api.paymos.io/v1/time reachability and clock-skew checks (1000 to 60000 ms).',
    type: 'integer',
    default: catalog.DEFAULT_REQUEST_TIMEOUT_MS,
    minimum: catalog.MIN_REQUEST_TIMEOUT_MS,
    maximum: catalog.MAX_REQUEST_TIMEOUT_MS,
    order: 2,
  },
  clockSkewWarningSeconds: {
    title: 'Clock Skew Warning Threshold (seconds)',
    description:
      'Show a warning notification if local clock skew against GET /v1/time exceeds this threshold (1 to 300 seconds).',
    type: 'integer',
    default: catalog.DEFAULT_CLOCK_SKEW_WARNING_SECONDS,
    minimum: catalog.MIN_CLOCK_SKEW_WARNING_SECONDS,
    maximum: catalog.MAX_CLOCK_SKEW_WARNING_SECONDS,
    order: 3,
  },
});

class DisposableGroup {
  constructor() {
    this._items = [];
    this._disposed = false;
  }

  add(disposable) {
    if (!disposable || typeof disposable.dispose !== 'function') {
      return;
    }
    if (this._disposed) {
      disposable.dispose();
      return;
    }
    this._items.push(disposable);
  }

  dispose() {
    if (this._disposed) return;
    this._disposed = true;
    while (this._items.length > 0) {
      const item = this._items.pop();
      try {
        item.dispose();
      } catch {
        // Ignore disposal errors during shutdown.
      }
    }
  }
}

function readClampedIntConfig(atomApi, key, fallback, min, max) {
  if (!atomApi || !atomApi.config || typeof atomApi.config.get !== 'function') {
    return fallback;
  }
  const value = atomApi.config.get(`${catalog.PACKAGE_NAME}.${key}`);
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max) {
    return value;
  }
  return fallback;
}

function notifySafe(atomApi, level, message, options) {
  if (!atomApi || !atomApi.notifications) return;
  const methodName =
    level === 'success'
      ? 'addSuccess'
      : level === 'warning'
        ? 'addWarning'
        : level === 'error'
          ? 'addError'
          : 'addInfo';
  const fn = atomApi.notifications[methodName];
  if (typeof fn === 'function') {
    const safeMessage = redact.redactAndTruncate(message, 280);
    if (options && typeof options.detail === 'string') {
      fn.call(atomApi.notifications, safeMessage, {
        ...options,
        detail: redact.redactAndTruncate(options.detail, 400),
      });
    } else {
      fn.call(atomApi.notifications, safeMessage, options);
    }
  }
}

function createCancelSignal() {
  const listeners = new Set();
  return {
    aborted: false,
    addEventListener(type, listener) {
      if (type !== 'abort' || typeof listener !== 'function') return;
      if (this.aborted) {
        listener();
        return;
      }
      listeners.add(listener);
    },
    removeEventListener(type, listener) {
      if (type !== 'abort') return;
      listeners.delete(listener);
    },
    abort() {
      if (this.aborted) return;
      this.aborted = true;
      for (const listener of [...listeners]) {
        try {
          listener();
        } catch {
          // Ignore abort listener failures during shutdown.
        }
      }
      listeners.clear();
    },
  };
}

function createPaymosToolsPackage(deps = {}) {
  const getAtom = () => deps.atom || (typeof globalThis !== 'undefined' ? globalThis.atom : null);
  const getDocument = () =>
    deps.document || (typeof globalThis !== 'undefined' ? globalThis.document : null);
  const fetchTimeImpl = deps.fetchServerTime || client.fetchServerTime;
  const clockImpl = deps.clock || (() => Date.now());

  let disposables = null;
  let activeModalCleanup = null;
  let activationEpoch = 0;
  const activeTimeSignals = new Set();

  function abortInFlightTimeRequests() {
    for (const signal of [...activeTimeSignals]) {
      signal.abort();
    }
    activeTimeSignals.clear();
  }

  function closeActiveModal() {
    if (typeof activeModalCleanup === 'function') {
      const cleanup = activeModalCleanup;
      activeModalCleanup = null;
      cleanup();
    }
  }

  function openWebhookVerificationModal(rawBody, sourceLabel) {
    const atomApi = getAtom();
    const doc = getDocument();

    if (!atomApi || !atomApi.workspace || typeof atomApi.workspace.addModalPanel !== 'function') {
      notifySafe(atomApi, 'error', 'Paymos Tools: Workspace modal API is unavailable.');
      return null;
    }

    if (!doc || typeof doc.createElement !== 'function') {
      notifySafe(atomApi, 'error', 'Paymos Tools: Document DOM API is unavailable.');
      return null;
    }

    closeActiveModal();

    const container = doc.createElement('div');
    container.className = 'paymos-tools-modal native-key-bindings';

    const heading = doc.createElement('h3');
    heading.textContent = 'Verify Paymos X-Webhook-Signature';
    container.appendChild(heading);

    const hint = doc.createElement('p');
    hint.textContent = `Verifying ${sourceLabel} (${Buffer.byteLength(rawBody, 'utf8')} bytes) offline. Secret is kept in memory only and cleared immediately after verification.`;
    container.appendChild(hint);

    const form = doc.createElement('form');

    const headerLabel = doc.createElement('label');
    headerLabel.textContent = 'X-Webhook-Signature Header (t=<unix>,v1=<64-lower-hex>)';
    form.appendChild(headerLabel);

    const headerInput = doc.createElement('input');
    headerInput.type = 'text';
    headerInput.name = 'signatureHeader';
    headerInput.placeholder = 't=1700000000,v1=...';
    headerInput.autocomplete = 'off';
    headerInput.spellcheck = false;
    form.appendChild(headerInput);

    const secretLabel = doc.createElement('label');
    secretLabel.textContent = 'Webhook Signing Secret (whsec_...)';
    form.appendChild(secretLabel);

    const secretInput = doc.createElement('input');
    secretInput.type = 'password';
    secretInput.name = 'webhookSecret';
    secretInput.placeholder = 'whsec_...';
    secretInput.autocomplete = 'off';
    secretInput.spellcheck = false;
    form.appendChild(secretInput);

    const actions = doc.createElement('div');
    actions.className = 'paymos-tools-modal-actions';

    const verifyButton = doc.createElement('button');
    verifyButton.type = 'submit';
    verifyButton.textContent = 'Verify Offline';
    actions.appendChild(verifyButton);

    const cancelButton = doc.createElement('button');
    cancelButton.type = 'button';
    cancelButton.textContent = 'Cancel';
    actions.appendChild(cancelButton);

    form.appendChild(actions);
    container.appendChild(form);

    const panel = atomApi.workspace.addModalPanel({ item: container, visible: true });

    let cleanedUp = false;
    let destroySubscription = null;

    const cleanup = () => {
      if (cleanedUp) return;
      cleanedUp = true;
      headerInput.value = '';
      secretInput.value = '';
      if (destroySubscription && typeof destroySubscription.dispose === 'function') {
        try {
          destroySubscription.dispose();
        } catch {
          // Ignore disposal errors during cleanup.
        }
        destroySubscription = null;
      }
      if (typeof container.removeEventListener === 'function') {
        container.removeEventListener('keydown', onKeyDown);
      }
      if (typeof form.removeEventListener === 'function') {
        form.removeEventListener('submit', onSubmit);
      }
      if (typeof cancelButton.removeEventListener === 'function') {
        cancelButton.removeEventListener('click', onCancel);
      }
      if (panel && typeof panel.destroy === 'function') {
        panel.destroy();
      }
      if (activeModalCleanup === cleanup) {
        activeModalCleanup = null;
      }
    };

    if (panel && typeof panel.onDidDestroy === 'function') {
      destroySubscription = panel.onDidDestroy(() => cleanup());
    }

    const onCancel = (event) => {
      if (event && typeof event.preventDefault === 'function') {
        event.preventDefault();
      }
      cleanup();
    };

    const onKeyDown = (event) => {
      if (event && event.key === 'Escape') {
        if (typeof event.preventDefault === 'function') {
          event.preventDefault();
        }
        cleanup();
      }
    };

    const onSubmit = (event) => {
      if (event && typeof event.preventDefault === 'function') {
        event.preventDefault();
      }
      const signatureHeader = typeof headerInput.value === 'string' ? headerInput.value : '';
      const secretValue = typeof secretInput.value === 'string' ? secretInput.value : '';

      // Clear transient sensitive values and tear down modal BEFORE processing/notifying.
      cleanup();

      const toleranceSeconds = readClampedIntConfig(
        atomApi,
        'replayToleranceSeconds',
        catalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        catalog.MIN_WEBHOOK_TOLERANCE_SECONDS,
        catalog.MAX_WEBHOOK_TOLERANCE_SECONDS
      );
      const nowSeconds = Math.floor(clockImpl() / 1000);

      const inspection = webhook.verifyAndInspectWebhook({
        secret: secretValue,
        signatureHeader,
        rawBody,
        nowSeconds,
        toleranceSeconds,
      });

      if (inspection.ok) {
        const v = inspection.verification;
        const knownNote = inspection.knownEventType
          ? 'canonical event'
          : 'unrecognized event type';
        const detail = [
          `Event: ${inspection.eventType} (${knownNote})`,
          `Event ID: ${inspection.eventId}`,
          `Schema version: v${inspection.version}`,
          `Timestamp: ${v.timestamp} (skew: ${v.skewSeconds}s <= ${toleranceSeconds}s)`,
          `Matched signature #${v.matchedSignatureIndex + 1} of ${v.signatureCount}`,
        ].join(' | ');
        notifySafe(atomApi, 'success', 'Paymos Tools: Webhook signature verified offline.', {
          detail,
        });
      } else {
        const safeDetail = redact.redactAndTruncate(
          `Stage: ${inspection.stage} | Reason: ${inspection.reason} | ${inspection.message}`,
          320,
          [secretValue, signatureHeader]
        );
        notifySafe(atomApi, 'error', 'Paymos Tools: Webhook verification failed.', {
          detail: safeDetail,
        });
      }
    };

    if (typeof form.addEventListener === 'function') {
      form.addEventListener('submit', onSubmit);
    }
    if (typeof cancelButton.addEventListener === 'function') {
      cancelButton.addEventListener('click', onCancel);
    }
    if (typeof container.addEventListener === 'function') {
      container.addEventListener('keydown', onKeyDown);
    }
    if (typeof headerInput.focus === 'function') {
      headerInput.focus();
    }

    activeModalCleanup = cleanup;
    return {
      panel,
      container,
      form,
      headerInput,
      secretInput,
      verifyButton,
      cancelButton,
      submit: onSubmit,
      cancel: onCancel,
    };
  }

  function handleVerifyWebhookSelection() {
    const atomApi = getAtom();
    const editor =
      atomApi && atomApi.workspace && typeof atomApi.workspace.getActiveTextEditor === 'function'
        ? atomApi.workspace.getActiveTextEditor()
        : null;

    if (!editor) {
      notifySafe(
        atomApi,
        'warning',
        'Paymos Tools: Open a text editor containing a raw webhook payload first.'
      );
      return null;
    }

    const selected = typeof editor.getSelectedText === 'function' ? editor.getSelectedText() : '';
    const hasSelection = typeof selected === 'string' && selected.length > 0;
    const rawBody = hasSelection
      ? selected
      : typeof editor.getText === 'function'
        ? editor.getText()
        : '';

    if (typeof rawBody !== 'string' || rawBody.length === 0) {
      notifySafe(
        atomApi,
        'warning',
        'Paymos Tools: Active editor is empty. Select or paste a raw webhook payload first.'
      );
      return null;
    }

    const rawByteLength = Buffer.byteLength(rawBody, 'utf8');
    if (rawByteLength > catalog.DEFAULT_WEBHOOK_MAX_BODY_BYTES) {
      notifySafe(
        atomApi,
        'error',
        `Paymos Tools: Payload exceeds maximum allowed size (${catalog.DEFAULT_WEBHOOK_MAX_BODY_BYTES} bytes).`
      );
      return null;
    }

    return openWebhookVerificationModal(
      rawBody,
      hasSelection ? 'selected text' : 'active buffer'
    );
  }

  async function handleCheckApiTime() {
    const atomApi = getAtom();
    const epoch = activationEpoch;
    const timeoutMs = readClampedIntConfig(
      atomApi,
      'requestTimeoutMs',
      catalog.DEFAULT_REQUEST_TIMEOUT_MS,
      catalog.MIN_REQUEST_TIMEOUT_MS,
      catalog.MAX_REQUEST_TIMEOUT_MS
    );
    const warnThreshold = readClampedIntConfig(
      atomApi,
      'clockSkewWarningSeconds',
      catalog.DEFAULT_CLOCK_SKEW_WARNING_SECONDS,
      catalog.MIN_CLOCK_SKEW_WARNING_SECONDS,
      catalog.MAX_CLOCK_SKEW_WARNING_SECONDS
    );

    const signal = createCancelSignal();
    activeTimeSignals.add(signal);

    try {
      const result = await fetchTimeImpl({ timeoutMs, clock: clockImpl, signal });
      if (epoch !== activationEpoch || signal.aborted) {
        return null;
      }
      const detail = [
        `Endpoint: ${result.url}`,
        `server_time: ${result.serverTime} (${result.serverIso})`,
        `local_time: ${result.localTime}`,
        `skew: ${result.skewSeconds}s`,
        `latency: ${result.latencyMs}ms`,
      ].join(' | ');

      if (result.skewSeconds > warnThreshold) {
        notifySafe(
          atomApi,
          'warning',
          `Paymos Tools: API reachable, but local clock skew is ${result.skewSeconds}s (threshold ${warnThreshold}s).`,
          { detail }
        );
      } else {
        notifySafe(
          atomApi,
          'success',
          `Paymos Tools: https://api.paymos.io/v1/time reachable (clock skew ${result.skewSeconds}s).`,
          { detail }
        );
      }
      return result;
    } catch (err) {
      if (epoch !== activationEpoch || signal.aborted) {
        return null;
      }
      let safeMessage = 'Unable to reach https://api.paymos.io/v1/time.';
      if (
        err instanceof problem.PaymosApiError ||
        err instanceof problem.PaymosTransportError ||
        err instanceof problem.PaymosValidationError
      ) {
        safeMessage = err.message;
      }
      notifySafe(atomApi, 'error', 'Paymos Tools: API /v1/time check failed.', {
        detail: redact.redactAndTruncate(safeMessage, 280),
      });
      return null;
    } finally {
      activeTimeSignals.delete(signal);
    }
  }

  function handleValidateCheckoutUrl() {
    const atomApi = getAtom();
    const editor =
      atomApi && atomApi.workspace && typeof atomApi.workspace.getActiveTextEditor === 'function'
        ? atomApi.workspace.getActiveTextEditor()
        : null;

    if (!editor) {
      notifySafe(
        atomApi,
        'warning',
        'Paymos Tools: Open a text editor and select a Hosted Checkout URL first.'
      );
      return null;
    }

    let rawCandidate =
      typeof editor.getSelectedText === 'function' ? editor.getSelectedText() : '';
    if (
      (!rawCandidate || rawCandidate.trim() === '') &&
      typeof editor.getCursorBufferPosition === 'function' &&
      typeof editor.lineTextForBufferRow === 'function'
    ) {
      const pos = editor.getCursorBufferPosition();
      if (pos && typeof pos.row === 'number') {
        rawCandidate = editor.lineTextForBufferRow(pos.row) || '';
      }
    }

    const candidate = typeof rawCandidate === 'string' ? rawCandidate.trim() : '';
    if (candidate === '') {
      notifySafe(
        atomApi,
        'warning',
        'Paymos Tools: Select a Paymos Hosted Checkout URL to validate.'
      );
      return null;
    }

    const result = checkout.validateCheckoutUrl(candidate);
    if (result.valid) {
      notifySafe(atomApi, 'success', 'Paymos Tools: Valid Paymos Hosted Checkout URL.', {
        detail: `Host: ${result.host} | Invoice ID: ${result.invoiceId} | Canonical: ${result.canonicalUrl}`,
      });
    } else {
      notifySafe(atomApi, 'error', 'Paymos Tools: Invalid Paymos Hosted Checkout URL.', {
        detail: redact.redactAndTruncate(`Reason: ${result.reason} | ${result.message}`, 280),
      });
    }
    return result;
  }

  function handleInsertWebhookSnippet() {
    const atomApi = getAtom();
    const editor =
      atomApi && atomApi.workspace && typeof atomApi.workspace.getActiveTextEditor === 'function'
        ? atomApi.workspace.getActiveTextEditor()
        : null;

    if (!editor || typeof editor.insertText !== 'function') {
      notifySafe(
        atomApi,
        'warning',
        'Paymos Tools: Open a text editor to insert the webhook verification snippet.'
      );
      return false;
    }

    editor.insertText(signer.getWebhookVerificationSnippet());
    notifySafe(
      atomApi,
      'info',
      'Paymos Tools: Inserted canonical Node.js X-Webhook-Signature verification snippet.'
    );
    return true;
  }

  function activate() {
    deactivate();
    activationEpoch += 1;
    const atomApi = getAtom();
    disposables = new DisposableGroup();

    if (atomApi && atomApi.commands && typeof atomApi.commands.add === 'function') {
      disposables.add(
        atomApi.commands.add('atom-workspace', {
          'paymos-tools:verify-webhook-selection': () => handleVerifyWebhookSelection(),
          'paymos-tools:check-api-time': () => handleCheckApiTime(),
          'paymos-tools:validate-checkout-url': () => handleValidateCheckoutUrl(),
          'paymos-tools:insert-webhook-snippet': () => handleInsertWebhookSnippet(),
        })
      );
    }
  }

  function deactivate() {
    activationEpoch += 1;
    abortInFlightTimeRequests();
    closeActiveModal();
    if (disposables) {
      disposables.dispose();
      disposables = null;
    }
  }

  function serialize() {
    // Explicitly return an empty object — never persist transient inputs or secrets.
    return {};
  }

  return {
    config,
    activate,
    deactivate,
    serialize,
    commands: Object.freeze({
      verifyWebhookSelection: handleVerifyWebhookSelection,
      checkApiTime: handleCheckApiTime,
      validateCheckoutUrl: handleValidateCheckoutUrl,
      insertWebhookSnippet: handleInsertWebhookSnippet,
    }),
  };
}

const defaultPackage = createPaymosToolsPackage();

module.exports = {
  config,
  activate: defaultPackage.activate,
  deactivate: defaultPackage.deactivate,
  serialize: defaultPackage.serialize,
  createPaymosToolsPackage,
  core: Object.freeze({
    catalog,
    signer,
    webhook,
    checkout,
    problem,
    redact,
    client,
  }),
};
