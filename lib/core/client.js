'use strict';

const https = require('https');
const {
  API_BASE_URL,
  API_TIME_PATH,
  DEFAULT_REQUEST_TIMEOUT_MS,
  DEFAULT_TIME_MAX_RESPONSE_BYTES,
  MAX_REQUEST_TIMEOUT_MS,
  MAX_SERVER_TIME_SECONDS,
  MIN_REQUEST_TIMEOUT_MS,
  MIN_SERVER_TIME_SECONDS,
  USER_AGENT,
} = require('./catalog');
const { isWellFormedUtf8String, toAsciiLowerCase } = require('./redact');
const {
  PaymosApiError,
  PaymosTransportError,
  PaymosValidationError,
  hasUnsafeOwnKeys,
  safeJsonParse,
} = require('./problem');

const RAW_HTTPS_ORIGIN_RE = /^https:\/\/([a-z0-9.-]+)(?::(\d{1,5}))?\/?$/i;
const CANONICAL_INT_TOKEN_RE = /^(?:0|[1-9]\d{0,18})$/;
const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
]);
const BLOCKED_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.home.arpa',
  '.localdomain',
  '.lan',
  '.arpa',
];
const IPV4_STRICT_DECIMAL_RE =
  /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const PUBLIC_TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$/;
const fatalUtf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function isPrivateOrReservedIpv4(a, b, c, d) {
  if (a > 255 || b > 255 || c > 255 || d > 255) return true;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  return false;
}

function validateApiBaseUrl(rawUrl) {
  const candidate =
    rawUrl === undefined || rawUrl === null || rawUrl === '' ? API_BASE_URL : rawUrl;
  if (
    typeof candidate !== 'string' ||
    candidate.length === 0 ||
    candidate.length > 2048 ||
    !isWellFormedUtf8String(candidate) ||
    /[^\x21-\x7e]/.test(candidate)
  ) {
    throw new PaymosValidationError('API base URL must be a valid public https:// origin.');
  }

  const match = RAW_HTTPS_ORIGIN_RE.exec(candidate);
  if (!match) {
    throw new PaymosValidationError(
      'API base URL must be a public https:// root origin without paths, queries, fragments, or userinfo.'
    );
  }

  const host = toAsciiLowerCase(match[1]);
  const rawPort = match[2];

  if (host.startsWith('.') || host.endsWith('.') || host.includes('..')) {
    throw new PaymosValidationError('API base URL hostname is invalid.');
  }
  if (BLOCKED_HOSTNAMES.has(host) || BLOCKED_SUFFIXES.some((s) => host.endsWith(s))) {
    throw new PaymosValidationError('API base URL must not target local or internal hosts.');
  }

  const ipv4 = IPV4_STRICT_DECIMAL_RE.exec(host);
  if (ipv4) {
    if (
      isPrivateOrReservedIpv4(
        Number(ipv4[1]),
        Number(ipv4[2]),
        Number(ipv4[3]),
        Number(ipv4[4])
      )
    ) {
      throw new PaymosValidationError('API base URL must not target private or reserved IPv4 addresses.');
    }
  } else {
    const labels = host.split('.');
    if (labels.length < 2 || labels.some((label) => !DNS_LABEL_RE.test(label))) {
      throw new PaymosValidationError('API base URL hostname is not a valid public domain.');
    }
    const tld = labels[labels.length - 1];
    if (!PUBLIC_TLD_RE.test(tld)) {
      throw new PaymosValidationError('API base URL hostname must use a valid public TLD.');
    }
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new PaymosValidationError('API base URL could not be parsed.');
  }
  if (
    parsed.protocol !== 'https:' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== '' ||
    (parsed.pathname !== '' && parsed.pathname !== '/') ||
    toAsciiLowerCase(parsed.hostname) !== host
  ) {
    throw new PaymosValidationError('API base URL failed canonical HTTPS origin verification.');
  }

  let port;
  if (rawPort !== undefined) {
    if (!/^[1-9]\d{0,4}$/.test(rawPort)) {
      throw new PaymosValidationError('API base URL port is invalid.');
    }
    port = Number(rawPort);
    if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
      throw new PaymosValidationError('API base URL port must be between 1 and 65535.');
    }
  }

  return Object.freeze({
    hostname: host,
    port,
    origin: port && port !== 443 ? `https://${host}:${port}` : `https://${host}`,
  });
}

/**
 * Extracts the raw JSON value token for a top-level object property at nesting depth 1,
 * ignoring matching substrings inside string values or nested objects/arrays.
 */
function extractTopLevelRawToken(jsonText, targetKey) {
  let i = 0;
  const len = jsonText.length;

  function skipWhitespace() {
    while (i < len && (jsonText[i] === ' ' || jsonText[i] === '\t' || jsonText[i] === '\r' || jsonText[i] === '\n')) {
      i += 1;
    }
  }

  function readString() {
    if (jsonText[i] !== '"') return null;
    const start = i;
    i += 1;
    while (i < len) {
      const ch = jsonText[i];
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === '"') {
        i += 1;
        return jsonText.slice(start, i);
      }
      i += 1;
    }
    return null;
  }

  function skipValue() {
    skipWhitespace();
    if (i >= len) return null;
    const start = i;
    const ch = jsonText[i];
    if (ch === '"') {
      return readString();
    }
    if (ch === '{' || ch === '[') {
      let depth = 0;
      while (i < len) {
        if (jsonText[i] === '"') {
          readString();
          continue;
        }
        if (jsonText[i] === '{' || jsonText[i] === '[') {
          depth += 1;
        } else if (jsonText[i] === '}' || jsonText[i] === ']') {
          depth -= 1;
          if (depth === 0) {
            i += 1;
            return jsonText.slice(start, i);
          }
        }
        i += 1;
      }
      return null;
    }
    while (i < len && !',}] \t\r\n'.includes(jsonText[i])) {
      i += 1;
    }
    return jsonText.slice(start, i);
  }

  skipWhitespace();
  if (jsonText[i] !== '{') return null;
  i += 1;

  let found = null;
  while (i < len) {
    skipWhitespace();
    if (jsonText[i] === '}') break;
    const rawKey = readString();
    if (rawKey === null) return null;
    let decodedKey;
    try {
      decodedKey = JSON.parse(rawKey);
    } catch {
      return null;
    }
    skipWhitespace();
    if (jsonText[i] !== ':') return null;
    i += 1;
    const rawVal = skipValue();
    if (rawVal === null) return null;
    if (decodedKey === targetKey) {
      found = rawVal;
    }
    skipWhitespace();
    if (jsonText[i] === ',') {
      i += 1;
    } else if (jsonText[i] === '}') {
      break;
    } else {
      return null;
    }
  }
  return found;
}

/**
 * Strictly validates server_time from GET /v1/time JSON payload:
 *   - Must be an own property named "server_time"
 *   - Must be an exact unsigned integer token (no decimal fraction, no exponent, no string/boolean)
 *   - Must lie within strict positive Unix seconds int64 bounds [1, 253402300799]
 */
function parseServerTimePayload(rawJsonText) {
  let parsed;
  try {
    parsed = safeJsonParse(rawJsonText);
  } catch {
    throw new PaymosTransportError('Paymos /v1/time returned malformed or unsafe JSON.', {
      code: 'invalid_response',
    });
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new PaymosTransportError('Paymos /v1/time response must be a JSON object.', {
      code: 'invalid_response',
    });
  }

  if (hasUnsafeOwnKeys(parsed) || !Object.prototype.hasOwnProperty.call(parsed, 'server_time')) {
    throw new PaymosTransportError('Paymos /v1/time response is missing server_time.', {
      code: 'invalid_response',
    });
  }

  const rawToken = extractTopLevelRawToken(rawJsonText, 'server_time');
  if (rawToken === null || !CANONICAL_INT_TOKEN_RE.test(rawToken)) {
    throw new PaymosTransportError(
      'Paymos /v1/time server_time must be a canonical unsigned integer within int64 bounds.',
      { code: 'invalid_response' }
    );
  }

  const bigVal = BigInt(rawToken);
  if (bigVal < BigInt(MIN_SERVER_TIME_SECONDS) || bigVal > BigInt(MAX_SERVER_TIME_SECONDS)) {
    throw new PaymosTransportError(
      `Paymos /v1/time server_time is outside allowed Unix seconds bounds (${MIN_SERVER_TIME_SECONDS}..${MAX_SERVER_TIME_SECONDS}).`,
      { code: 'invalid_response' }
    );
  }

  const serverTime = parsed.server_time;
  if (
    typeof serverTime !== 'number' ||
    !Number.isSafeInteger(serverTime) ||
    BigInt(serverTime) !== bigVal
  ) {
    throw new PaymosTransportError('Paymos /v1/time server_time failed integer precision validation.', {
      code: 'invalid_response',
    });
  }

  return serverTime;
}

/**
 * Queries anonymous GET https://api.paymos.io/v1/time with ZERO authentication headers
 * (no Authorization, no X-Request-Timestamp), TLS 1.2+ enforcement, redirect refusal,
 * bounded response size, timeout enforcement, and strict server_time int64 bounds validation.
 */
function fetchServerTime(options = {}) {
  const {
    baseUrl = API_BASE_URL,
    timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
    maxResponseBytes = DEFAULT_TIME_MAX_RESPONSE_BYTES,
    httpsModule = https,
    clock = () => Date.now(),
    signal = null,
  } = options;

  let target;
  try {
    target = validateApiBaseUrl(baseUrl);
  } catch (err) {
    return Promise.reject(err);
  }

  if (
    typeof timeoutMs !== 'number' ||
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs < MIN_REQUEST_TIMEOUT_MS ||
    timeoutMs > MAX_REQUEST_TIMEOUT_MS
  ) {
    return Promise.reject(
      new PaymosValidationError(
        `timeoutMs must be an integer between ${MIN_REQUEST_TIMEOUT_MS} and ${MAX_REQUEST_TIMEOUT_MS}.`
      )
    );
  }

  if (
    typeof maxResponseBytes !== 'number' ||
    !Number.isSafeInteger(maxResponseBytes) ||
    maxResponseBytes < 32 ||
    maxResponseBytes > 1_048_576
  ) {
    return Promise.reject(
      new PaymosValidationError('maxResponseBytes must be an integer between 32 and 1048576.')
    );
  }

  if (signal && signal.aborted) {
    return Promise.reject(
      new PaymosTransportError('Paymos /v1/time request was cancelled.', { code: 'aborted' })
    );
  }

  const startedAtMs = clock();

  return new Promise((resolve, reject) => {
    let settled = false;
    let activeRes = null;
    let req = null;

    const onSignalAbort = () => {
      const abortErr = new PaymosTransportError('Paymos /v1/time request was cancelled.', {
        code: 'aborted',
      });
      if (activeRes && typeof activeRes.destroy === 'function') {
        activeRes.destroy();
      }
      if (req && typeof req.destroy === 'function') {
        req.destroy();
      }
      finish(abortErr);
    };

    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal && typeof signal.removeEventListener === 'function') {
        signal.removeEventListener('abort', onSignalAbort);
      }
      if (err) {
        reject(err);
      } else {
        resolve(value);
      }
    };

    if (signal && typeof signal.addEventListener === 'function') {
      signal.addEventListener('abort', onSignalAbort);
    }

    const timer = setTimeout(() => {
      const timeoutErr = new PaymosTransportError(
        `Paymos /v1/time request timed out after ${timeoutMs}ms.`,
        { code: 'timeout' }
      );
      if (activeRes && typeof activeRes.destroy === 'function') {
        activeRes.destroy();
      }
      if (req && typeof req.destroy === 'function') {
        req.destroy();
      }
      finish(timeoutErr);
    }, timeoutMs);

    if (typeof timer.unref === 'function') {
      timer.unref();
    }

    const requestHeaders = {
      Accept: 'application/json',
      'Accept-Encoding': 'identity',
      'User-Agent': USER_AGENT,
    };

    try {
      req = httpsModule.request(
        {
          protocol: 'https:',
          hostname: target.hostname,
          port: target.port,
          path: API_TIME_PATH,
          method: 'GET',
          headers: requestHeaders,
          minVersion: 'TLSv1.2',
          rejectUnauthorized: true,
        },
        (res) => {
          activeRes = res;
          const status = typeof res.statusCode === 'number' ? res.statusCode : 0;

          if (status >= 300 && status < 400) {
            if (typeof res.destroy === 'function') res.destroy();
            if (typeof req.destroy === 'function') req.destroy();
            finish(
              new PaymosTransportError(
                `Paymos /v1/time refused unexpected HTTP ${status} redirect.`,
                { code: 'redirect_refused' }
              )
            );
            return;
          }

          if (!Number.isInteger(status) || status < 200 || status > 599) {
            if (typeof res.destroy === 'function') res.destroy();
            finish(
              new PaymosTransportError('Paymos /v1/time returned an unsupported HTTP status.', {
                code: 'invalid_response',
              })
            );
            return;
          }

          const rawHeaders = res.headers || {};
          const declaredLen = rawHeaders['content-length'];
          if (typeof declaredLen === 'string' && /^\d+$/.test(declaredLen.trim())) {
            const declaredBytes = Number(declaredLen.trim());
            if (Number.isFinite(declaredBytes) && declaredBytes > maxResponseBytes) {
              if (typeof res.destroy === 'function') res.destroy();
              if (typeof req.destroy === 'function') req.destroy();
              finish(
                new PaymosTransportError(
                  `Paymos /v1/time response exceeded maximum allowed size (${maxResponseBytes} bytes).`,
                  { code: 'response_too_large' }
                )
              );
              return;
            }
          }

          const chunks = [];
          let totalBytes = 0;

          res.on('data', (chunk) => {
            if (settled) return;
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            totalBytes += buf.byteLength;
            if (totalBytes > maxResponseBytes) {
              if (typeof res.destroy === 'function') res.destroy();
              if (typeof req.destroy === 'function') req.destroy();
              finish(
                new PaymosTransportError(
                  `Paymos /v1/time response exceeded maximum allowed size (${maxResponseBytes} bytes).`,
                  { code: 'response_too_large' }
                )
              );
              return;
            }
            chunks.push(buf);
          });

          res.on('end', () => {
            if (settled) return;
            let text;
            try {
              text = fatalUtf8Decoder.decode(Buffer.concat(chunks, totalBytes));
            } catch {
              finish(
                new PaymosTransportError('Paymos /v1/time response contained invalid UTF-8.', {
                  code: 'invalid_response',
                })
              );
              return;
            }

            if (status !== 200) {
              finish(new PaymosApiError(status, text, rawHeaders));
              return;
            }

            try {
              const serverTime = parseServerTimePayload(text);
              const finishedAtMs = clock();
              const localTime = Math.floor(finishedAtMs / 1000);
              const offsetSeconds = localTime - serverTime;
              const skewSeconds = Math.abs(offsetSeconds);
              finish(
                null,
                Object.freeze({
                  url: `${target.origin}${API_TIME_PATH}`,
                  serverTime,
                  serverIso: new Date(serverTime * 1000).toISOString(),
                  localTime,
                  offsetSeconds,
                  skewSeconds,
                  latencyMs: Math.max(0, finishedAtMs - startedAtMs),
                })
              );
            } catch (err) {
              finish(err);
            }
          });

          res.on('error', () => {
            finish(
              new PaymosTransportError('Paymos /v1/time response stream failed.', {
                code: 'network_error',
              })
            );
          });

          res.on('aborted', () => {
            finish(
              new PaymosTransportError('Paymos /v1/time response was aborted prematurely.', {
                code: 'network_error',
              })
            );
          });

          res.on('close', () => {
            if (!settled && res.complete === false) {
              finish(
                new PaymosTransportError('Paymos /v1/time response ended prematurely.', {
                  code: 'network_error',
                })
              );
            }
          });
        }
      );

      req.on('error', () => {
        finish(
          new PaymosTransportError('Unable to reach https://api.paymos.io/v1/time.', {
            code: 'network_error',
          })
        );
      });

      req.end();
    } catch {
      finish(
        new PaymosTransportError('Failed to initialize HTTPS request to /v1/time.', {
          code: 'network_error',
        })
      );
    }
  });
}

module.exports = Object.freeze({
  validateApiBaseUrl,
  parseServerTimePayload,
  fetchServerTime,
});
