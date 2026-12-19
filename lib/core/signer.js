'use strict';

const crypto = require('crypto');
const { AUTH_SCHEME, REQUEST_TIMESTAMP_HEADER } = require('./catalog');
const { isWellFormedUtf8String } = require('./redact');
const { PaymosValidationError } = require('./problem');

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const NON_PRINTABLE_OR_NON_ASCII_RE = /[^\x21-\x7e]/;
const LEADING_ZERO_DIGITS_RE = /^0\d+/;
const ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c|00|0a|0d|3f|23)/i;
const ASCII_METHOD_RE = /^[A-Za-z]+$/;

function rfc3986Encode(value) {
  if (typeof value !== 'string' || !isWellFormedUtf8String(value)) {
    throw new PaymosValidationError('Query value must be a well-formed UTF-8 string.');
  }
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

function normalizeQueryScalar(key, value) {
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new PaymosValidationError(`Query parameter '${key}' must be a finite number.`);
    }
    return String(value);
  }
  if (typeof value !== 'string') {
    throw new PaymosValidationError(`Query parameter '${key}' must be a string or finite number.`);
  }
  if (value === '') {
    throw new PaymosValidationError(`Query parameter '${key}' cannot be empty.`);
  }
  return value;
}

/**
 * Builds a canonical Paymos query string:
 * RFC 3986 percent-encoding, sorted keys, sorted repeated values, and a leading '?' when non-empty.
 */
function buildCanonicalQuery(params) {
  if (params === undefined || params === null) return '';

  const parts = [];

  if (params instanceof URLSearchParams) {
    const grouped = new Map();
    for (const [key, value] of params.entries()) {
      if (key === '') {
        throw new PaymosValidationError('Query parameter key cannot be empty.');
      }
      const list = grouped.get(key);
      if (list) {
        list.push(value);
      } else {
        grouped.set(key, [value]);
      }
    }

    for (const key of [...grouped.keys()].sort()) {
      const values = [...grouped.get(key)].sort();
      for (const value of values) {
        if (value === '') {
          throw new PaymosValidationError(`Query parameter '${key}' cannot be empty.`);
        }
        parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(value)}`);
      }
    }

    return parts.length === 0 ? '' : `?${parts.join('&')}`;
  }

  if (typeof params !== 'object' || Array.isArray(params)) {
    throw new PaymosValidationError('Query params must be a plain object or URLSearchParams.');
  }

  for (const key of Object.keys(params).sort()) {
    const raw = params[key];
    if (raw === undefined || raw === null) continue;
    if (key === '') {
      throw new PaymosValidationError('Query parameter key cannot be empty.');
    }
    const values = Array.isArray(raw)
      ? raw.map((item) => normalizeQueryScalar(key, item)).sort()
      : [normalizeQueryScalar(key, raw)];
    if (values.length === 0) {
      throw new PaymosValidationError(`Query parameter '${key}' cannot be an empty array.`);
    }
    for (const value of values) {
      parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(value)}`);
    }
  }

  return parts.length === 0 ? '' : `?${parts.join('&')}`;
}

function normalizeRawQuery(query) {
  if (query === undefined || query === null || query === '' || query === '?') {
    return '';
  }
  if (typeof query !== 'string') {
    throw new PaymosValidationError('Raw request query must be a string.');
  }
  if (
    NON_PRINTABLE_OR_NON_ASCII_RE.test(query) ||
    query.includes('#') ||
    query.startsWith('??')
  ) {
    throw new PaymosValidationError(
      'Request query must contain only printable ASCII characters without whitespace, "#", or leading "??".'
    );
  }
  const body = query.startsWith('?') ? query.slice(1) : query;
  if (body.length === 0 || body.includes('?')) {
    throw new PaymosValidationError('Request query must not contain extra "?" characters.');
  }
  return `?${body}`;
}

/**
 * Computes the Paymos canonical body hash:
 * lowercase hex SHA-256 of exact UTF-8 body bytes, or EMPTY STRING "" when body is empty.
 * Never returns sha256("") = e3b0c442... for body-less requests.
 */
function computeBodyHash(body) {
  if (body === undefined || body === null) return '';

  if (typeof body === 'string') {
    if (!isWellFormedUtf8String(body)) {
      throw new PaymosValidationError('Request body contains invalid UTF-8 surrogate code units.');
    }
    if (body.length === 0) return '';
    return crypto.createHash('sha256').update(Buffer.from(body, 'utf8')).digest('hex');
  }

  if (Buffer.isBuffer(body) || body instanceof Uint8Array) {
    if (body.byteLength === 0) return '';
    return crypto.createHash('sha256').update(body).digest('hex');
  }

  throw new PaymosValidationError('Request body must be a string, Buffer, Uint8Array, or undefined.');
}

function normalizeTimestamp(timestamp) {
  if (typeof timestamp === 'number') {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
      throw new PaymosValidationError('Request timestamp must be a non-negative safe integer.');
    }
    return String(timestamp);
  }
  if (
    typeof timestamp !== 'string' ||
    !/^\d+$/.test(timestamp) ||
    LEADING_ZERO_DIGITS_RE.test(timestamp)
  ) {
    throw new PaymosValidationError(
      'Request timestamp must be a canonical non-negative integer Unix seconds string.'
    );
  }
  const parsed = Number(timestamp);
  if (!Number.isSafeInteger(parsed)) {
    throw new PaymosValidationError('Request timestamp must fit within safe integer bounds.');
  }
  return timestamp;
}

/**
 * Signs a Paymos Merchant API request using canonical HMAC-SHA256:
 *   Canonical string: "{timestamp}\n{UPPER_METHOD}\n{path}\n{query}\n{body_hash}"
 *   Authorization: "HMAC-SHA256 {api_key}:{base64_hmac_sha256}"
 *   X-Request-Timestamp: "{timestamp}"
 */
function signRequest(input) {
  if (!input || typeof input !== 'object') {
    throw new PaymosValidationError('Signing input must be an object.');
  }

  const { apiKey, apiSecret, timestamp, method, path, query, body } = input;

  if (
    typeof apiKey !== 'string' ||
    apiKey.length === 0 ||
    NON_PRINTABLE_OR_NON_ASCII_RE.test(apiKey) ||
    apiKey.includes(':')
  ) {
    throw new PaymosValidationError(
      'apiKey must be a non-empty printable ASCII string without whitespace, control chars, or ":".',
      { secrets: typeof apiKey === 'string' ? [apiKey] : [] }
    );
  }

  if (
    typeof apiSecret !== 'string' ||
    apiSecret.trim() === '' ||
    CONTROL_CHARS_RE.test(apiSecret)
  ) {
    throw new PaymosValidationError(
      'apiSecret must be a non-empty string without control characters.',
      { secrets: typeof apiSecret === 'string' ? [apiSecret] : [] }
    );
  }

  if (typeof method !== 'string' || !ASCII_METHOD_RE.test(method)) {
    throw new PaymosValidationError('HTTP method must be a non-empty ASCII alphabetic token.');
  }

  if (
    typeof path !== 'string' ||
    !path.startsWith('/') ||
    NON_PRINTABLE_OR_NON_ASCII_RE.test(path) ||
    /[?#\\]/.test(path) ||
    /(?:^|\/)\.\.?(?:\/|$)/.test(path) ||
    ENCODED_TRAVERSAL_RE.test(path)
  ) {
    throw new PaymosValidationError(
      'Request path must start with "/" and contain only printable ASCII without traversal, "?", "#", or "\\".'
    );
  }

  const normalizedTimestamp = normalizeTimestamp(timestamp);
  const upperMethod = method.toUpperCase();
  const normalizedQuery =
    typeof query === 'string' ? normalizeRawQuery(query) : buildCanonicalQuery(query);
  const bodyHash = computeBodyHash(body);
  const canonicalString = `${normalizedTimestamp}\n${upperMethod}\n${path}\n${normalizedQuery}\n${bodyHash}`;

  const signature = crypto
    .createHmac('sha256', Buffer.from(apiSecret, 'utf8'))
    .update(Buffer.from(canonicalString, 'utf8'))
    .digest('base64');

  const authorization = `${AUTH_SCHEME} ${apiKey}:${signature}`;

  return Object.freeze({
    timestamp: normalizedTimestamp,
    bodyHash,
    canonicalString,
    signature,
    authorization,
    headers: Object.freeze({
      Authorization: authorization,
      [REQUEST_TIMESTAMP_HEADER]: normalizedTimestamp,
    }),
  });
}

function getWebhookVerificationSnippet() {
  return [
    "const crypto = require('crypto');",
    '',
    '/**',
    ' * Verify Paymos X-Webhook-Signature (t=<unix>,v1=<64-lower-hex>[,v1=...])',
    ' * Docs: https://paymos.io/docs/webhooks/verify',
    ' */',
    'function verifyPaymosWebhook(rawBody, signatureHeader, secret, toleranceSeconds = 300) {',
    "  if (typeof signatureHeader !== 'string' || typeof secret !== 'string' || !secret.trim()) {",
    '    return false;',
    '  }',
    '  let timestamp = null;',
    '  const signatures = [];',
    "  for (const part of signatureHeader.split(',')) {",
    "    const sep = part.indexOf('=');",
    '    if (sep < 1) return false;',
    '    const key = part.slice(0, sep);',
    '    const value = part.slice(sep + 1);',
    "    if (key === 't' && /^(?:0|[1-9]\\d*)$/.test(value) && timestamp === null) {",
    '      timestamp = Number(value);',
    "    } else if (key === 'v1' && /^[0-9a-f]{64}$/.test(value)) {",
    '      signatures.push(value);',
    '    } else {',
    '      return false;',
    '    }',
    '  }',
    '  if (timestamp === null || signatures.length === 0) return false;',
    '  const now = Math.floor(Date.now() / 1000);',
    '  if (Math.abs(now - timestamp) > toleranceSeconds) return false;',
    '',
    '  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, \'utf8\');',
    '  const signedPayload = Buffer.concat([Buffer.from(`${timestamp}.`, \'utf8\'), bodyBuf]);',
    "  const expected = crypto.createHmac('sha256', Buffer.from(secret, 'utf8')).update(signedPayload).digest();",
    '',
    '  let matched = false;',
    '  for (const candidateHex of signatures) {',
    "    const candidate = Buffer.from(candidateHex, 'hex');",
    '    if (candidate.length === expected.length && crypto.timingSafeEqual(expected, candidate)) {',
    '      matched = true;',
    '    }',
    '  }',
    '  return matched;',
    '}',
    '',
  ].join('\n');
}

module.exports = Object.freeze({
  rfc3986Encode,
  buildCanonicalQuery,
  normalizeRawQuery,
  computeBodyHash,
  signRequest,
  getWebhookVerificationSnippet,
});
