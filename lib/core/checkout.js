'use strict';

const { isWellFormedUtf8String } = require('./redact');
const { PaymosValidationError } = require('./problem');

const MAX_CHECKOUT_URL_LENGTH = 2048;
const NON_PRINTABLE_OR_WHITESPACE_RE = /[^\x21-\x7e]/;
const INVOICE_ID_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const STRICT_CHECKOUT_URL_RE =
  /^https:\/\/(?:(checkout\.paymos\.io)\/(invoice)|(pay\.paymos\.io)\/(i))\/([A-Za-z0-9][A-Za-z0-9_-]{0,127})$/;

/**
 * Strictly validates a Paymos Hosted Checkout URL against the canonical allowlist:
 *   - https://checkout.paymos.io/invoice/{id}
 *   - https://pay.paymos.io/i/{id}
 *
 * Fail-closed rejections:
 *   - non-https schemes (including http://, javascript:, data:)
 *   - query strings ('?'), fragments ('#'), percent-encoding ('%'), path traversal ('..')
 *   - explicit ports (including ':443'), trailing host dot ('.'), userinfo ('@'), backslashes ('\\')
 *   - unknown hosts, wrong host/path prefix combinations, extra path segments, trailing slashes
 *   - whitespace, control characters, or non-ASCII characters
 */
function validateCheckoutUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0) {
    return {
      valid: false,
      reason: 'empty_url',
      message: 'Hosted Checkout URL must be a non-empty string.',
    };
  }

  if (rawUrl.length > MAX_CHECKOUT_URL_LENGTH) {
    return {
      valid: false,
      reason: 'url_too_long',
      message: 'Hosted Checkout URL exceeds maximum allowed length (2048 characters).',
    };
  }

  if (!isWellFormedUtf8String(rawUrl) || NON_PRINTABLE_OR_WHITESPACE_RE.test(rawUrl)) {
    return {
      valid: false,
      reason: 'invalid_characters',
      message:
        'Hosted Checkout URL must contain only printable ASCII characters without whitespace or control characters.',
    };
  }

  if (!rawUrl.startsWith('https://')) {
    return {
      valid: false,
      reason: 'invalid_scheme',
      message: 'Hosted Checkout URL must start with lowercase "https://".',
    };
  }

  if (rawUrl.includes('\\')) {
    return {
      valid: false,
      reason: 'forbidden_backslash',
      message: 'Hosted Checkout URL must not contain backslashes.',
    };
  }

  if (rawUrl.includes('?')) {
    return {
      valid: false,
      reason: 'forbidden_query',
      message: 'Hosted Checkout URL must not contain a query string ("?").',
    };
  }

  if (rawUrl.includes('#')) {
    return {
      valid: false,
      reason: 'forbidden_fragment',
      message: 'Hosted Checkout URL must not contain a fragment ("#").',
    };
  }

  if (rawUrl.includes('%')) {
    return {
      valid: false,
      reason: 'forbidden_percent_encoding',
      message: 'Hosted Checkout URL must not contain percent-encoded characters ("%").',
    };
  }

  if (rawUrl.includes('..')) {
    return {
      valid: false,
      reason: 'forbidden_traversal',
      message: 'Hosted Checkout URL must not contain path traversal ("..").',
    };
  }

  const afterScheme = rawUrl.slice('https://'.length);
  const slashIdx = afterScheme.indexOf('/');
  if (slashIdx <= 0) {
    return {
      valid: false,
      reason: 'invalid_path',
      message:
        'Hosted Checkout URL must include an allowed path (/invoice/{id} or /i/{id}).',
    };
  }

  const authority = afterScheme.slice(0, slashIdx);
  if (authority.includes('@')) {
    return {
      valid: false,
      reason: 'forbidden_userinfo',
      message: 'Hosted Checkout URL must not include userinfo ("@").',
    };
  }

  if (authority.includes(':')) {
    return {
      valid: false,
      reason: 'forbidden_port',
      message: 'Hosted Checkout URL must not specify an explicit port (including ":443").',
    };
  }

  if (authority.endsWith('.')) {
    return {
      valid: false,
      reason: 'forbidden_trailing_dot',
      message: 'Hosted Checkout URL hostname must not end with a trailing dot (".").',
    };
  }

  if (authority !== 'checkout.paymos.io' && authority !== 'pay.paymos.io') {
    return {
      valid: false,
      reason: 'unknown_host',
      message:
        'Hosted Checkout URL host is not allowlisted. Allowed hosts are checkout.paymos.io and pay.paymos.io.',
    };
  }

  const match = STRICT_CHECKOUT_URL_RE.exec(rawUrl);
  if (!match) {
    return {
      valid: false,
      reason: 'invalid_path',
      message:
        'Hosted Checkout URL must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}.',
    };
  }

  const host = match[1] || match[3];
  const pathPrefix = match[2] ? '/invoice/' : '/i/';
  const invoiceId = match[5];

  if (!INVOICE_ID_SEGMENT_RE.test(invoiceId)) {
    return {
      valid: false,
      reason: 'invalid_invoice_id',
      message: 'Hosted Checkout URL invoice identifier contains invalid characters.',
    };
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      valid: false,
      reason: 'malformed_url',
      message: 'Hosted Checkout URL could not be parsed.',
    };
  }

  if (
    parsed.protocol !== 'https:' ||
    parsed.hostname !== host ||
    parsed.port !== '' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== '' ||
    parsed.pathname !== `${pathPrefix}${invoiceId}` ||
    parsed.href !== rawUrl
  ) {
    return {
      valid: false,
      reason: 'malformed_url',
      message: 'Hosted Checkout URL did not survive strict canonical URL normalization.',
    };
  }

  return Object.freeze({
    valid: true,
    url: rawUrl,
    host,
    pathPrefix,
    kind: host === 'checkout.paymos.io' ? 'canonical' : 'short',
    invoiceId,
    canonicalUrl: `https://checkout.paymos.io/invoice/${invoiceId}`,
  });
}

function assertCheckoutUrl(rawUrl) {
  const result = validateCheckoutUrl(rawUrl);
  if (!result.valid) {
    throw new PaymosValidationError(result.message, { code: result.reason });
  }
  return result;
}

module.exports = Object.freeze({
  validateCheckoutUrl,
  assertCheckoutUrl,
});
