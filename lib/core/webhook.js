'use strict';

const crypto = require('crypto');
const {
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_SAFE_UNIX_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  WEBHOOK_SIGNATURE_HEADER,
  isWebhookEvent,
} = require('./catalog');
const {
  isWellFormedUtf8String,
  redactAndTruncate,
  toAsciiLowerCase,
} = require('./redact');
const {
  JsonNestingDepthError,
  UnsafeJsonKeyError,
  PaymosValidationError,
  hasUnsafeOwnKeys,
  safeJsonParse,
} = require('./problem');

const MAX_ROTATION_SECRETS = 8;
const MAX_WEBHOOK_HEADER_LENGTH = 8_192;
const MAX_WEBHOOK_SIGNATURES = 16;
const DUMMY_TIMING_HMAC_KEY = Buffer.from('paymos_pulsar_constant_time_dummy_key', 'utf8');
const NON_PRINTABLE_ASCII_HEADER_RE = /[^\x20-\x7e]/;
const HEX_64_LOWER_RE = /^[0-9a-f]{64}$/;
const LEADING_ZERO_DIGITS_RE = /^0\d+/;
const fatalUtf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function isStringOrBytes(value) {
  return typeof value === 'string' || Buffer.isBuffer(value) || value instanceof Uint8Array;
}

function toBuffer(value) {
  if (typeof value === 'string') {
    return Buffer.from(value, 'utf8');
  }
  if (Buffer.isBuffer(value)) {
    return value;
  }
  if (value instanceof Uint8Array) {
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  }
  throw new PaymosValidationError('Webhook body must be a string, Buffer, or Uint8Array.');
}

/**
 * Strictly parses a Paymos X-Webhook-Signature header:
 *   t=<unix>,v1=<64-lower-hex>[,v1=<64-lower-hex>]
 * Fails closed on whitespace, unknown keys, duplicate/leading-zero t=,
 * uppercase or malformed v1=, oversized headers, or >16 signatures.
 */
function parseWebhookSignatureHeader(header) {
  if (
    typeof header !== 'string' ||
    header.length === 0 ||
    header.length > MAX_WEBHOOK_HEADER_LENGTH ||
    NON_PRINTABLE_ASCII_HEADER_RE.test(header) ||
    header.trim() === ''
  ) {
    return null;
  }

  let timestamp;
  let timestampCount = 0;
  const signatures = [];

  for (const rawPart of header.split(',')) {
    if (rawPart.length === 0 || rawPart !== rawPart.trim()) {
      return null;
    }
    const separator = rawPart.indexOf('=');
    if (separator < 1) {
      return null;
    }
    const key = rawPart.slice(0, separator);
    const value = rawPart.slice(separator + 1);
    if (
      key === '' ||
      value === '' ||
      value.includes('=') ||
      /\s/.test(key) ||
      /\s/.test(value)
    ) {
      return null;
    }

    if (key === 't') {
      timestampCount += 1;
      if (timestampCount > 1 || !/^\d+$/.test(value) || LEADING_ZERO_DIGITS_RE.test(value)) {
        return null;
      }
      const parsedTimestamp = Number(value);
      if (
        !Number.isSafeInteger(parsedTimestamp) ||
        parsedTimestamp < 0 ||
        parsedTimestamp > MAX_SAFE_UNIX_SECONDS
      ) {
        return null;
      }
      timestamp = parsedTimestamp;
    } else if (key === 'v1') {
      if (!HEX_64_LOWER_RE.test(value) || signatures.length >= MAX_WEBHOOK_SIGNATURES) {
        return null;
      }
      signatures.push(value);
    } else {
      return null;
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return Object.freeze({
    timestamp,
    signatures: Object.freeze(signatures),
  });
}

/**
 * Extracts ONLY the canonical X-Webhook-Signature header (case-insensitive ASCII match).
 * Never falls back to non-canonical alias header names; fails closed on duplicates or arrays.
 */
function extractWebhookSignatureHeader(headers) {
  if (headers === undefined || headers === null) {
    return { ok: false, reason: 'missing_signature' };
  }

  if (typeof Headers !== 'undefined' && headers instanceof Headers) {
    const val = headers.get(WEBHOOK_SIGNATURE_HEADER);
    if (val === null || val.trim() === '') {
      return { ok: false, reason: 'missing_signature' };
    }
    return { ok: true, value: val };
  }

  if (typeof headers !== 'object' || Array.isArray(headers)) {
    return { ok: false, reason: 'malformed_header' };
  }

  const targetLower = toAsciiLowerCase(WEBHOOK_SIGNATURE_HEADER);
  let foundValue;
  let matchCount = 0;

  for (const key of Object.keys(headers)) {
    if (toAsciiLowerCase(key) === targetLower) {
      matchCount += 1;
      if (matchCount > 1) {
        return { ok: false, reason: 'malformed_header' };
      }
      foundValue = headers[key];
    }
  }

  if (foundValue === undefined) {
    return { ok: false, reason: 'missing_signature' };
  }
  if (Array.isArray(foundValue)) {
    if (foundValue.length === 0) return { ok: false, reason: 'missing_signature' };
    if (foundValue.length > 1) return { ok: false, reason: 'malformed_header' };
    const single = foundValue[0];
    if (typeof single !== 'string' || single.trim() === '') {
      return { ok: false, reason: 'missing_signature' };
    }
    return { ok: true, value: single };
  }
  if (typeof foundValue !== 'string' || foundValue.trim() === '') {
    return { ok: false, reason: 'missing_signature' };
  }
  return { ok: true, value: foundValue };
}

function normalizeSecrets(secret) {
  if (typeof secret === 'string') {
    return secret.trim() === '' ? null : [secret];
  }
  if (!Array.isArray(secret) || secret.length === 0 || secret.length > MAX_ROTATION_SECRETS) {
    return null;
  }
  const unique = [];
  const seen = new Set();
  for (const item of secret) {
    if (typeof item !== 'string' || item.trim() === '') {
      return null;
    }
    if (!seen.has(item)) {
      seen.add(item);
      unique.push(item);
    }
  }
  return unique.length > 0 ? unique : null;
}

function computeWebhookSignatureHex(secret, timestamp, rawBody) {
  if (typeof secret !== 'string' || secret.trim() === '') {
    throw new PaymosValidationError('Webhook secret must be a non-empty string.');
  }
  if (!Number.isSafeInteger(timestamp) || timestamp < 0 || timestamp > MAX_SAFE_UNIX_SECONDS) {
    throw new PaymosValidationError('Webhook timestamp must be a valid non-negative integer.');
  }
  if (!isStringOrBytes(rawBody)) {
    throw new PaymosValidationError('Webhook rawBody must be a string, Buffer, or Uint8Array.');
  }
  if (typeof rawBody === 'string' && !isWellFormedUtf8String(rawBody)) {
    throw new PaymosValidationError('Webhook rawBody contains invalid UTF-8 surrogate code units.');
  }

  const payload = Buffer.concat([Buffer.from(`${timestamp}.`, 'utf8'), toBuffer(rawBody)]);
  return crypto.createHmac('sha256', Buffer.from(secret, 'utf8')).update(payload).digest('hex');
}

function signWebhook(input) {
  if (!input || typeof input !== 'object') {
    throw new PaymosValidationError('signWebhook input must be an object.');
  }
  const signature = computeWebhookSignatureHex(input.secret, input.timestamp, input.rawBody);
  const parts = [`t=${input.timestamp}`, `v1=${signature}`];
  let secondarySignature;

  if (typeof input.secondarySecret === 'string' && input.secondarySecret.trim() !== '') {
    secondarySignature = computeWebhookSignatureHex(
      input.secondarySecret,
      input.timestamp,
      input.rawBody
    );
    parts.push(`v1=${secondarySignature}`);
  }

  const result = {
    timestamp: input.timestamp,
    signature,
    header: parts.join(','),
  };
  if (secondarySignature !== undefined) {
    result.secondarySignature = secondarySignature;
  }
  return Object.freeze(result);
}

/**
 * Verifies a Paymos X-Webhook-Signature header strictly offline using Node crypto.timingSafeEqual
 * across every (secret, candidateSignature) pair without short-circuiting.
 */
function verifyWebhookSignature(input) {
  if (!input || typeof input !== 'object') {
    return Object.freeze({
      valid: false,
      reason: 'invalid_input',
      message: 'Webhook verification input must be an object.',
    });
  }

  if (!isStringOrBytes(input.rawBody)) {
    return Object.freeze({
      valid: false,
      reason: 'invalid_body',
      message: 'Webhook rawBody must be a string, Buffer, or Uint8Array.',
    });
  }
  if (typeof input.rawBody === 'string' && !isWellFormedUtf8String(input.rawBody)) {
    return Object.freeze({
      valid: false,
      reason: 'invalid_body',
      message: 'Webhook rawBody contains invalid UTF-8 surrogate code units.',
    });
  }

  const maxBodyBytes =
    input.maxBodyBytes === undefined ? DEFAULT_WEBHOOK_MAX_BODY_BYTES : input.maxBodyBytes;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    return Object.freeze({
      valid: false,
      reason: 'invalid_body',
      message: 'maxBodyBytes must be a positive safe integer.',
    });
  }

  const rawByteLength =
    typeof input.rawBody === 'string'
      ? Buffer.byteLength(input.rawBody, 'utf8')
      : input.rawBody.byteLength;
  if (rawByteLength > maxBodyBytes) {
    return Object.freeze({
      valid: false,
      reason: 'payload_too_large',
      message: `Webhook body exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    });
  }

  const bodyBuffer = toBuffer(input.rawBody);

  const toleranceSeconds =
    input.toleranceSeconds === undefined
      ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
      : input.toleranceSeconds;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return Object.freeze({
      valid: false,
      reason: 'invalid_tolerance',
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    });
  }

  const nowSeconds =
    input.nowSeconds === undefined ? Math.floor(Date.now() / 1000) : input.nowSeconds;
  if (
    !Number.isSafeInteger(nowSeconds) ||
    nowSeconds < 0 ||
    nowSeconds > MAX_SAFE_UNIX_SECONDS
  ) {
    return Object.freeze({
      valid: false,
      reason: 'invalid_timestamp',
      message: 'Reference Unix timestamp must be a valid non-negative safe integer.',
    });
  }

  let rawHeader;
  if (input.signatureHeader !== undefined) {
    if (typeof input.signatureHeader !== 'string' || input.signatureHeader.trim() === '') {
      return Object.freeze({
        valid: false,
        reason: 'missing_signature',
        message: `Missing ${WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    rawHeader = input.signatureHeader;
  } else {
    const resolved = extractWebhookSignatureHeader(input.headers);
    if (!resolved.ok) {
      return Object.freeze({
        valid: false,
        reason: resolved.reason,
        message:
          resolved.reason === 'missing_signature'
            ? `Missing ${WEBHOOK_SIGNATURE_HEADER} header.`
            : `Malformed ${WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    rawHeader = resolved.value;
  }

  const parsed = parseWebhookSignatureHeader(rawHeader);
  if (!parsed) {
    return Object.freeze({
      valid: false,
      reason: 'malformed_header',
      message: `Malformed ${WEBHOOK_SIGNATURE_HEADER} header (expected t=<unix>,v1=<64-lower-hex>).`,
    });
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return Object.freeze({
      valid: false,
      reason: 'timestamp_skew',
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds the ${toleranceSeconds}s replay tolerance.`,
      timestamp: parsed.timestamp,
      skewSeconds,
    });
  }

  const signedPayload = Buffer.concat([
    Buffer.from(`${parsed.timestamp}.`, 'utf8'),
    bodyBuffer,
  ]);
  const candidateBuffers = parsed.signatures.map((hex) => Buffer.from(hex, 'hex'));

  const secrets = normalizeSecrets(input.secret);
  if (!secrets) {
    const dummyExpected = crypto
      .createHmac('sha256', DUMMY_TIMING_HMAC_KEY)
      .update(signedPayload)
      .digest();
    for (const candidateBuf of candidateBuffers) {
      if (candidateBuf.length === dummyExpected.length) {
        crypto.timingSafeEqual(dummyExpected, candidateBuf);
      }
    }
    return Object.freeze({
      valid: false,
      reason: 'empty_secret',
      message: 'Webhook signing secret is required.',
      timestamp: parsed.timestamp,
      skewSeconds,
    });
  }

  let matchedSignatureIndex = -1;
  let matchedSecretIndex = -1;
  let matchedSignature = '';

  for (let secretIndex = 0; secretIndex < secrets.length; secretIndex += 1) {
    const expected = crypto
      .createHmac('sha256', Buffer.from(secrets[secretIndex], 'utf8'))
      .update(signedPayload)
      .digest();

    for (let sigIndex = 0; sigIndex < candidateBuffers.length; sigIndex += 1) {
      const candidateBuf = candidateBuffers[sigIndex];
      if (candidateBuf.length !== expected.length) continue;
      const isMatch = crypto.timingSafeEqual(expected, candidateBuf);
      if (isMatch && matchedSignatureIndex === -1) {
        matchedSignatureIndex = sigIndex;
        matchedSecretIndex = secretIndex;
        matchedSignature = parsed.signatures[sigIndex];
      }
    }
  }

  if (matchedSignatureIndex !== -1) {
    return Object.freeze({
      valid: true,
      timestamp: parsed.timestamp,
      matchedSignature,
      matchedSignatureIndex,
      matchedSecretIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
    });
  }

  return Object.freeze({
    valid: false,
    reason: 'signature_mismatch',
    message: 'Webhook signature did not match payload bytes.',
    timestamp: parsed.timestamp,
    skewSeconds,
  });
}

function verifyAndInspectWebhook(input) {
  const secretList =
    input && typeof input.secret === 'string'
      ? [input.secret]
      : input && Array.isArray(input.secret)
        ? input.secret.filter((item) => typeof item === 'string')
        : [];
  const headerSecrets =
    input && typeof input.signatureHeader === 'string' ? [input.signatureHeader] : [];
  const redactionList = [...secretList, ...headerSecrets];

  const verification = verifyWebhookSignature(input);
  if (!verification.valid) {
    return Object.freeze({
      ok: false,
      stage: 'signature',
      reason: verification.reason,
      message: redactAndTruncate(verification.message, 240, redactionList),
    });
  }

  let jsonText;
  if (typeof input.rawBody === 'string') {
    jsonText = input.rawBody;
  } else {
    try {
      jsonText = fatalUtf8Decoder.decode(input.rawBody);
    } catch {
      return Object.freeze({
        ok: false,
        stage: 'payload',
        reason: 'invalid_utf8',
        message: 'Webhook body contains invalid UTF-8 byte sequences.',
      });
    }
  }

  let parsed;
  try {
    parsed = safeJsonParse(jsonText);
  } catch (err) {
    if (err instanceof UnsafeJsonKeyError) {
      return Object.freeze({
        ok: false,
        stage: 'payload',
        reason: 'unsafe_json_payload',
        message: 'Webhook JSON payload contains forbidden prototype-polluting keys.',
      });
    }
    if (err instanceof JsonNestingDepthError) {
      return Object.freeze({
        ok: false,
        stage: 'payload',
        reason: 'invalid_json',
        message: 'Webhook JSON payload exceeds maximum allowed nesting depth.',
      });
    }
    return Object.freeze({
      ok: false,
      stage: 'payload',
      reason: 'invalid_json',
      message: 'Webhook body is not valid JSON.',
    });
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return Object.freeze({
      ok: false,
      stage: 'payload',
      reason: 'validation_error',
      message: 'Webhook JSON payload must be a JSON object.',
    });
  }

  if (hasUnsafeOwnKeys(parsed)) {
    return Object.freeze({
      ok: false,
      stage: 'payload',
      reason: 'unsafe_json_payload',
      message: 'Webhook JSON payload contains forbidden prototype-polluting keys.',
    });
  }

  const CONTROL_OR_LINE_SEP_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
  const rawEventId = typeof parsed.event_id === 'string' ? parsed.event_id : '';
  const rawEventType = typeof parsed.event_type === 'string' ? parsed.event_type : '';
  const eventId = rawEventId.trim();
  const eventType = rawEventType.trim();
  const version =
    typeof parsed.version === 'number' && Number.isSafeInteger(parsed.version)
      ? parsed.version
      : -1;
  const occurredAt =
    typeof parsed.occurred_at === 'number' &&
    Number.isSafeInteger(parsed.occurred_at) &&
    parsed.occurred_at >= 0 &&
    parsed.occurred_at <= MAX_SAFE_UNIX_SECONDS
      ? parsed.occurred_at
      : -1;
  const data = parsed.data;

  if (
    eventId === '' ||
    eventType === '' ||
    CONTROL_OR_LINE_SEP_RE.test(rawEventId) ||
    CONTROL_OR_LINE_SEP_RE.test(rawEventType) ||
    version < 1 ||
    occurredAt < 0 ||
    data === null ||
    typeof data !== 'object' ||
    Array.isArray(data)
  ) {
    return Object.freeze({
      ok: false,
      stage: 'payload',
      reason: 'validation_error',
      message:
        'Webhook payload must include non-blank event_id and event_type without control characters, positive integer version, integer occurred_at, and object data.',
    });
  }

  return Object.freeze({
    ok: true,
    verification,
    eventId: redactAndTruncate(eventId, 128, redactionList),
    eventType: redactAndTruncate(eventType, 128, redactionList),
    knownEventType: isWebhookEvent(eventType),
    version,
    occurredAt,
    data,
  });
}

module.exports = Object.freeze({
  parseWebhookSignatureHeader,
  extractWebhookSignatureHeader,
  computeWebhookSignatureHex,
  signWebhook,
  verifyWebhookSignature,
  verifyAndInspectWebhook,
});
