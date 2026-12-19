'use strict';

const { HTTP_ERROR_CODES } = require('./catalog');
const { redactAndTruncate, sanitizeHeaders } = require('./redact');

const DEFAULT_MAX_JSON_DEPTH = 64;
const MAX_FIELD_LENGTH = 512;
const FORBIDDEN_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

class UnsafeJsonKeyError extends Error {
  constructor(key) {
    super(`Forbidden prototype-polluting key '${key}' is not allowed in JSON payloads.`);
    this.name = 'UnsafeJsonKeyError';
    this.forbiddenKey = key;
  }
}

class JsonNestingDepthError extends Error {
  constructor(maxDepth) {
    super(`JSON nesting depth exceeds maximum allowed depth (${maxDepth}).`);
    this.name = 'JsonNestingDepthError';
    this.maxDepth = maxDepth;
  }
}

function assertSafeJsonNestingDepth(jsonText, maxDepth = DEFAULT_MAX_JSON_DEPTH) {
  if (typeof jsonText !== 'string') {
    throw new TypeError('JSON input must be a string.');
  }
  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = 0; i < jsonText.length; i += 1) {
    const code = jsonText.charCodeAt(i);
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (code === 0x5c) {
        escaped = true;
      } else if (code === 0x22) {
        inString = false;
      }
      continue;
    }

    if (code === 0x22) {
      inString = true;
      continue;
    }

    if (code === 0x7b || code === 0x5b) {
      depth += 1;
      if (depth > maxDepth) {
        throw new JsonNestingDepthError(maxDepth);
      }
    } else if (code === 0x7d || code === 0x5d) {
      if (depth > 0) {
        depth -= 1;
      }
    }
  }
}

function safeJsonParse(jsonText, maxDepth = DEFAULT_MAX_JSON_DEPTH) {
  assertSafeJsonNestingDepth(jsonText, maxDepth);
  return JSON.parse(jsonText, (key, value) => {
    if (key !== '' && FORBIDDEN_OBJECT_KEYS.has(key)) {
      throw new UnsafeJsonKeyError(key);
    }
    return value;
  });
}

function hasUnsafeOwnKeys(value, maxDepth = DEFAULT_MAX_JSON_DEPTH) {
  const seen = new WeakSet();

  function walk(node, depth) {
    if (node === null || typeof node !== 'object') {
      return false;
    }
    if (depth > maxDepth) {
      return true;
    }
    if (seen.has(node)) {
      return false;
    }
    seen.add(node);

    const keys = Object.getOwnPropertyNames(node);
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      if (FORBIDDEN_OBJECT_KEYS.has(key)) {
        return true;
      }
      if (Array.isArray(node) && key === 'length') {
        continue;
      }
      if (walk(node[key], depth + 1)) {
        return true;
      }
    }

    return false;
  }

  return walk(value, 0);
}

function mapHttpStatusToCode(status) {
  if (typeof status === 'number' && Object.prototype.hasOwnProperty.call(HTTP_ERROR_CODES, status)) {
    return HTTP_ERROR_CODES[status];
  }
  if (typeof status === 'number' && status >= 500) {
    return 'server';
  }
  return 'api_error';
}

function normalizeProblemErrors(rawErrors, secrets = []) {
  if (!Array.isArray(rawErrors)) return [];
  const normalized = [];
  for (const item of rawErrors) {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) continue;
    const code =
      typeof item.code === 'string' ? redactAndTruncate(item.code, MAX_FIELD_LENGTH, secrets) : '';
    const message =
      typeof item.message === 'string'
        ? redactAndTruncate(item.message, MAX_FIELD_LENGTH, secrets)
        : '';
    const field =
      typeof item.field === 'string'
        ? redactAndTruncate(item.field, MAX_FIELD_LENGTH, secrets)
        : item.field === null
          ? null
          : undefined;
    if (code !== '' || message !== '') {
      const entry = { code, message };
      if (field !== undefined) {
        entry.field = field;
      }
      normalized.push(Object.freeze(entry));
    }
  }
  return Object.freeze(normalized);
}

/**
 * Parses an RFC 9457 ProblemDetails JSON body (flat or multi-error shape),
 * redacting all string fields before truncation and rejecting unsafe keys.
 */
function parseProblemDetails(rawBody, secrets = []) {
  if (typeof rawBody !== 'string' || rawBody.trim() === '') {
    return null;
  }

  let parsed;
  try {
    parsed = safeJsonParse(rawBody);
  } catch {
    return null;
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return null;
  }

  if (hasUnsafeOwnKeys(parsed)) {
    return null;
  }

  const out = {};
  if (typeof parsed.type === 'string') {
    out.type = redactAndTruncate(parsed.type, MAX_FIELD_LENGTH, secrets);
  }
  if (typeof parsed.title === 'string') {
    out.title = redactAndTruncate(parsed.title, MAX_FIELD_LENGTH, secrets);
  }
  if (
    typeof parsed.status === 'number' &&
    Number.isInteger(parsed.status) &&
    parsed.status >= 100 &&
    parsed.status <= 599
  ) {
    out.status = parsed.status;
  }
  if (typeof parsed.detail === 'string') {
    out.detail = redactAndTruncate(parsed.detail, MAX_FIELD_LENGTH, secrets);
  }
  if (typeof parsed.instance === 'string') {
    out.instance = redactAndTruncate(parsed.instance, MAX_FIELD_LENGTH, secrets);
  }
  if (typeof parsed.code === 'string') {
    out.code = redactAndTruncate(parsed.code, MAX_FIELD_LENGTH, secrets);
  }
  if (typeof parsed.field === 'string') {
    out.field = redactAndTruncate(parsed.field, MAX_FIELD_LENGTH, secrets);
  } else if (parsed.field === null) {
    out.field = null;
  }
  if (typeof parsed.trace_id === 'string') {
    out.trace_id = redactAndTruncate(parsed.trace_id, MAX_FIELD_LENGTH, secrets);
  } else if (parsed.trace_id === null) {
    out.trace_id = null;
  }
  if (Array.isArray(parsed.errors)) {
    out.errors = normalizeProblemErrors(parsed.errors, secrets);
  } else if (parsed.errors === null) {
    out.errors = null;
  }

  if (Object.keys(out).length === 0) {
    return null;
  }

  return Object.freeze(out);
}

function formatProblemSummary(problem, fallbackStatus = 0) {
  const status =
    problem && typeof problem.status === 'number' ? problem.status : fallbackStatus;
  const code = (problem && problem.code) || mapHttpStatusToCode(status);
  const detail =
    (problem && (problem.detail || problem.title)) ||
    (status > 0 ? `Paymos API request failed with HTTP ${status}.` : 'Paymos API request failed.');

  let suffix = '';
  if (problem && typeof problem.field === 'string' && problem.field !== '') {
    suffix = ` [field: ${problem.field}]`;
  } else if (problem && Array.isArray(problem.errors) && problem.errors.length > 0) {
    const items = problem.errors
      .slice(0, 3)
      .map((item) => {
        const fieldPart = item.field ? `${item.field}: ` : '';
        return `${fieldPart}${item.code || item.message}`;
      })
      .join('; ');
    suffix = ` [${items}]`;
  }

  const prefix = status > 0 ? `HTTP ${status} (${code}): ` : `(${code}): `;
  return redactAndTruncate(`${prefix}${detail}${suffix}`, 240);
}

class PaymosError extends Error {
  constructor(message, options = {}) {
    const secrets = Array.isArray(options.secrets) ? options.secrets : [];
    const safeMessage = redactAndTruncate(
      typeof message === 'string' && message.length > 0 ? message : 'Paymos operation failed.',
      300,
      secrets
    );
    super(safeMessage);
    this.name = new.target.name;
    this.code =
      typeof options.code === 'string' && options.code.length > 0
        ? redactAndTruncate(options.code, 64, secrets)
        : 'paymos_error';
  }

  toJSON() {
    return {
      name: this.name,
      code: this.code,
      message: this.message,
    };
  }
}

Object.defineProperty(PaymosError.prototype, Symbol.for('nodejs.util.inspect.custom'), {
  value: function inspectPaymosError() {
    return this.toJSON();
  },
  configurable: true,
  writable: true,
});

class PaymosValidationError extends PaymosError {
  constructor(message, options = {}) {
    super(message, { ...options, code: options.code || 'validation' });
  }
}

class PaymosTransportError extends PaymosError {
  constructor(message, options = {}) {
    super(message, { ...options, code: options.code || 'transport_error' });
  }
}

class PaymosApiError extends PaymosError {
  constructor(status, rawBody, headers = {}, options = {}) {
    const secrets = Array.isArray(options.secrets) ? options.secrets : [];
    const problem = parseProblemDetails(rawBody, secrets);
    const code = (problem && problem.code) || mapHttpStatusToCode(status);
    const summary = formatProblemSummary(problem, status);
    super(`Paymos API error: ${summary}`, { code, secrets });
    this.status = status;
    this.problem = problem;
    this.headers = sanitizeHeaders(headers, secrets);
  }

  toJSON() {
    return {
      ...super.toJSON(),
      status: this.status,
      problem: this.problem,
    };
  }
}

module.exports = Object.freeze({
  DEFAULT_MAX_JSON_DEPTH,
  UnsafeJsonKeyError,
  JsonNestingDepthError,
  assertSafeJsonNestingDepth,
  safeJsonParse,
  hasUnsafeOwnKeys,
  mapHttpStatusToCode,
  parseProblemDetails,
  formatProblemSummary,
  PaymosError,
  PaymosValidationError,
  PaymosTransportError,
  PaymosApiError,
});
