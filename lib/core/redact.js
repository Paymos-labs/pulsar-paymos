'use strict';

const REDACTED = '[REDACTED]';
const MAX_DECODE_PASSES = 6;
const DEFAULT_TRUNCATE_LENGTH = 240;

const SECRET_TOKEN_RE =
  /(?:(?:pk|rk|sk)_(?:live|test)_[A-Za-z0-9_+/=-]{3,}|whsec_[A-Za-z0-9_+/=-]{3,})/gi;
const AUTH_HEADER_TOKEN_RE = /(HMAC-SHA256\s+)([^\s,"'}\\;]+)/gi;
const WEBHOOK_SIG_VALUE_RE = /\bv1=[0-9a-f]{64}\b/gi;
const SENSITIVE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-webhook-signature|x-.*(?:secret|token|key))$/i;
const CONTROL_AND_LINE_SEP_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g;

function isWellFormedUtf8String(value) {
  if (typeof value !== 'string') return false;
  if (typeof value.isWellFormed === 'function') {
    return value.isWellFormed();
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) return false;
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return false;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function toAsciiLowerCase(input) {
  if (typeof input !== 'string' || input.length === 0) return '';
  let out = '';
  let last = 0;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x41 && code <= 0x5a) {
      if (i > last) out += input.slice(last, i);
      out += String.fromCharCode(code + 0x20);
      last = i + 1;
    }
  }
  if (last === 0) return input;
  if (last < input.length) out += input.slice(last);
  return out;
}

function isHexDigit(code) {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

function isAsciiWordChar(code) {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f
  );
}

function isPrintableAsciiCodePoint(cp) {
  return cp >= 0x20 && cp <= 0x7e;
}

function isControlCodePoint(cp) {
  return (cp >= 0x00 && cp <= 0x1f) || (cp >= 0x7f && cp <= 0x9f);
}

function parseHexSlice(str, start, len) {
  if (start < 0 || start + len > str.length) return -1;
  for (let i = 0; i < len; i += 1) {
    if (!isHexDigit(str.charCodeAt(start + i))) return -1;
  }
  return Number.parseInt(str.slice(start, start + len), 16);
}

function isSecretStartBoundary(str, idx) {
  if (idx <= 0) return true;
  const prevCode = str.charCodeAt(idx - 1);
  if (!isAsciiWordChar(prevCode)) return true;

  if (
    idx >= 2 &&
    str.charCodeAt(idx - 2) === 0x5c &&
    (prevCode === 0x6e ||
      prevCode === 0x72 ||
      prevCode === 0x74 ||
      prevCode === 0x62 ||
      prevCode === 0x66)
  ) {
    return true;
  }

  if (idx >= 3 && str.charCodeAt(idx - 3) === 0x25) {
    const cp = parseHexSlice(str, idx - 2, 2);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }

  if (idx >= 4 && str.charCodeAt(idx - 4) === 0x5c && str.charCodeAt(idx - 3) === 0x78) {
    const cp = parseHexSlice(str, idx - 2, 2);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }

  if (idx >= 6 && str.charCodeAt(idx - 6) === 0x5c && str.charCodeAt(idx - 5) === 0x75) {
    const cp = parseHexSlice(str, idx - 4, 4);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }

  return false;
}

function isSecretEndBoundary(str, endIdx) {
  if (endIdx >= str.length) return true;
  const ch = str.charCodeAt(endIdx);
  return !(
    isAsciiWordChar(ch) ||
    ch === 0x2b ||
    ch === 0x2f ||
    ch === 0x3d ||
    ch === 0x2d
  );
}

function decodeOnePass(state) {
  const { text, starts, ends } = state;
  const len = text.length;
  const outChars = [];
  const outStarts = [];
  const outEnds = [];
  let changed = false;
  let i = 0;

  while (i < len) {
    const ch = text.charCodeAt(i);

    if (ch === 0x5c) {
      let j = i;
      while (j < len && text.charCodeAt(j) === 0x5c) {
        j += 1;
      }

      if (j < len) {
        const nextCh = text.charCodeAt(j);

        if (nextCh === 0x2f) {
          outChars.push('/');
          outStarts.push(starts[i]);
          outEnds.push(ends[j]);
          changed = true;
          i = j + 1;
          continue;
        }

        if (nextCh === 0x78 && j + 2 < len) {
          const cp = parseHexSlice(text, j + 1, 2);
          if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
            outChars.push(String.fromCharCode(cp));
            outStarts.push(starts[i]);
            outEnds.push(ends[j + 2]);
            changed = true;
            i = j + 3;
            continue;
          }
        }

        if (nextCh === 0x75 && j + 2 < len && text.charCodeAt(j + 1) === 0x7b) {
          let closeIdx = -1;
          const maxClose = Math.min(len - 1, j + 8);
          for (let k = j + 2; k <= maxClose; k += 1) {
            if (text.charCodeAt(k) === 0x7d) {
              closeIdx = k;
              break;
            }
          }
          const hexLen = closeIdx - (j + 2);
          if (closeIdx !== -1 && hexLen >= 1 && hexLen <= 6) {
            const cp = parseHexSlice(text, j + 2, hexLen);
            if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
              outChars.push(String.fromCharCode(cp));
              outStarts.push(starts[i]);
              outEnds.push(ends[closeIdx]);
              changed = true;
              i = closeIdx + 1;
              continue;
            }
          }
        }

        if (nextCh === 0x75 && j + 4 < len) {
          const cp = parseHexSlice(text, j + 1, 4);
          if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
            outChars.push(String.fromCharCode(cp));
            outStarts.push(starts[i]);
            outEnds.push(ends[j + 4]);
            changed = true;
            i = j + 5;
            continue;
          }
        }
      }

      for (let k = i; k < j; k += 1) {
        outChars.push('\\');
        outStarts.push(starts[k]);
        outEnds.push(ends[k]);
      }
      i = j;
      continue;
    }

    if (ch === 0x25 && i + 2 < len) {
      const cp = parseHexSlice(text, i + 1, 2);
      if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
        outChars.push(String.fromCharCode(cp));
        outStarts.push(starts[i]);
        outEnds.push(ends[i + 2]);
        changed = true;
        i += 3;
        continue;
      }
    }

    outChars.push(text[i]);
    outStarts.push(starts[i]);
    outEnds.push(ends[i]);
    i += 1;
  }

  return {
    state: {
      text: outChars.join(''),
      starts: outStarts,
      ends: outEnds,
    },
    changed,
  };
}

function buildDecodedStates(input) {
  const len = input.length;
  const starts = new Array(len);
  const ends = new Array(len);
  for (let i = 0; i < len; i += 1) {
    starts[i] = i;
    ends[i] = i + 1;
  }

  const initial = { text: input, starts, ends };
  const states = [initial];

  if (!input.includes('\\') && !input.includes('%')) {
    return states;
  }

  let current = initial;
  for (let pass = 0; pass < MAX_DECODE_PASSES; pass += 1) {
    const result = decodeOnePass(current);
    if (!result.changed) break;
    current = result.state;
    states.push(current);
  }
  return states;
}

function sortUniqueSecrets(secrets) {
  if (!Array.isArray(secrets) || secrets.length === 0) return [];
  const unique = new Set();
  for (const secret of secrets) {
    if (typeof secret === 'string' && secret.length > 0) {
      unique.add(secret);
    }
  }
  return [...unique].sort((a, b) => b.length - a.length);
}

function safeEncodeURIComponent(value) {
  if (!isWellFormedUtf8String(value)) return null;
  try {
    return encodeURIComponent(value);
  } catch {
    return null;
  }
}

function safeRfc3986EncodeSecret(value) {
  const encoded = safeEncodeURIComponent(value);
  if (encoded === null) return null;
  return encoded.replace(
    /[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

function collectSubstringSpans(haystack, needle, caseInsensitive, starts, ends, spans) {
  if (needle.length === 0 || needle.length > haystack.length) return;
  const searchHaystack = caseInsensitive ? toAsciiLowerCase(haystack) : haystack;
  const searchNeedle = caseInsensitive ? toAsciiLowerCase(needle) : needle;
  let pos = 0;
  while (pos <= searchHaystack.length - searchNeedle.length) {
    const idx = searchHaystack.indexOf(searchNeedle, pos);
    if (idx === -1) break;
    const endIdx = idx + searchNeedle.length - 1;
    if (idx >= 0 && endIdx >= idx && endIdx < starts.length && endIdx < ends.length) {
      const start = starts[idx];
      const end = ends[endIdx];
      if (
        typeof start === 'number' &&
        typeof end === 'number' &&
        Number.isFinite(start) &&
        Number.isFinite(end) &&
        end > start
      ) {
        spans.push({ start, end });
      }
    }
    pos = idx + searchNeedle.length;
  }
}

function collectMatchSpansOnState(state, sortedSecrets, spans) {
  const { text, starts, ends } = state;

  for (const secret of sortedSecrets) {
    collectSubstringSpans(text, secret, false, starts, ends, spans);
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped !== secret) {
      collectSubstringSpans(text, jsonEscaped, false, starts, ends, spans);
      if (jsonEscaped.includes('/')) {
        collectSubstringSpans(text, jsonEscaped.split('/').join('\\/'), false, starts, ends, spans);
      }
    }
    if (secret.includes('/')) {
      collectSubstringSpans(text, secret.split('/').join('\\/'), false, starts, ends, spans);
    }
    const urlEncoded = safeEncodeURIComponent(secret);
    if (urlEncoded !== null && urlEncoded !== secret) {
      collectSubstringSpans(text, urlEncoded, true, starts, ends, spans);
    }
    const rfc3986 = safeRfc3986EncodeSecret(secret);
    if (rfc3986 !== null && rfc3986 !== urlEncoded && rfc3986 !== secret) {
      collectSubstringSpans(text, rfc3986, true, starts, ends, spans);
    }
  }

  AUTH_HEADER_TOKEN_RE.lastIndex = 0;
  for (
    let match = AUTH_HEADER_TOKEN_RE.exec(text);
    match !== null;
    match = AUTH_HEADER_TOKEN_RE.exec(text)
  ) {
    const prefixLen = match[1].length;
    const tokenLen = match[2].length;
    if (tokenLen > 0) {
      const tokenStart = match.index + prefixLen;
      const tokenEnd = tokenStart + tokenLen - 1;
      spans.push({ start: starts[tokenStart], end: ends[tokenEnd] });
    }
  }

  WEBHOOK_SIG_VALUE_RE.lastIndex = 0;
  for (
    let match = WEBHOOK_SIG_VALUE_RE.exec(text);
    match !== null;
    match = WEBHOOK_SIG_VALUE_RE.exec(text)
  ) {
    const valueStart = match.index + 3; // after "v1="
    const valueEnd = match.index + match[0].length - 1;
    spans.push({ start: starts[valueStart], end: ends[valueEnd] });
  }

  SECRET_TOKEN_RE.lastIndex = 0;
  for (
    let match = SECRET_TOKEN_RE.exec(text);
    match !== null;
    match = SECRET_TOKEN_RE.exec(text)
  ) {
    const matchStart = match.index;
    const matchEndExclusive = matchStart + match[0].length;
    if (isSecretStartBoundary(text, matchStart) && isSecretEndBoundary(text, matchEndExclusive)) {
      spans.push({ start: starts[matchStart], end: ends[matchEndExclusive - 1] });
    }
  }
}

function mergeSpans(spans) {
  const valid = [];
  for (const s of spans) {
    if (
      typeof s.start === 'number' &&
      typeof s.end === 'number' &&
      Number.isFinite(s.start) &&
      Number.isFinite(s.end) &&
      s.start >= 0 &&
      s.end > s.start
    ) {
      valid.push({ start: s.start, end: s.end });
    }
  }
  if (valid.length <= 1) return valid;
  valid.sort((a, b) => (a.start !== b.start ? a.start - b.start : b.end - a.end));
  const merged = [valid[0]];
  for (let i = 1; i < valid.length; i += 1) {
    const current = valid[i];
    const last = merged[merged.length - 1];
    if (current.start <= last.end) {
      if (current.end > last.end) {
        last.end = current.end;
      }
    } else {
      merged.push({ start: current.start, end: current.end });
    }
  }
  return merged;
}

/**
 * Scrubs C0 (0x00..0x1f), DEL (0x7f), C1 (0x80..0x9f), and Unicode line/paragraph
 * separators (\u2028, \u2029) to prevent log, header, and notification injection.
 */
function scrubControlChars(input) {
  if (typeof input !== 'string' || input.length === 0) return '';
  return input.replace(CONTROL_AND_LINE_SEP_RE, ' ').trim();
}

/**
 * Linear-time O(N) redactor for explicit secrets and Paymos credential tokens
 * (pk_*, rk_*, sk_*, whsec_*, HMAC-SHA256 tokens, and v1=64-hex digests) across raw,
 * JSON-escaped, \uXXXX, \u{...}, \xXX, multi-level escaped, and percent-encoded forms.
 */
function redactSecrets(input, secrets = []) {
  if (typeof input !== 'string' || input.length === 0) return '';

  const sortedSecrets = sortUniqueSecrets(secrets);
  const states = buildDecodedStates(input);
  const spans = [];

  for (const state of states) {
    collectMatchSpansOnState(state, sortedSecrets, spans);
  }

  if (spans.length === 0) {
    return input;
  }

  const merged = mergeSpans(spans);
  if (merged.length === 0) {
    return input;
  }

  let out = '';
  let cursor = 0;
  for (const span of merged) {
    if (span.start > cursor) {
      out += input.slice(cursor, span.start);
    }
    out += REDACTED;
    cursor = span.end;
  }
  if (cursor < input.length) {
    out += input.slice(cursor);
  }
  return out;
}

/**
 * ALWAYS redacts secrets and scrubs control characters BEFORE applying truncation,
 * guaranteeing that secrets straddling a truncation boundary are never partially exposed,
 * [REDACTED] markers are never cut in half, and UTF-16 surrogate pairs are never split.
 */
function redactAndTruncate(input, maxLength = DEFAULT_TRUNCATE_LENGTH, secrets = []) {
  if (typeof input !== 'string' || input.length === 0) return '';
  const limit =
    typeof maxLength === 'number' && Number.isSafeInteger(maxLength) && maxLength >= 4
      ? maxLength
      : DEFAULT_TRUNCATE_LENGTH;
  const cleaned = scrubControlChars(redactSecrets(input, secrets));
  if (cleaned.length <= limit) {
    return cleaned;
  }

  let cut = limit - 3;

  // Never split a [REDACTED] marker across the truncation boundary.
  let searchPos = 0;
  while (searchPos < cut) {
    const idx = cleaned.indexOf(REDACTED, searchPos);
    if (idx === -1 || idx >= cut) break;
    if (idx < cut && cut < idx + REDACTED.length) {
      cut = idx;
      break;
    }
    searchPos = idx + REDACTED.length;
  }

  // Never split a UTF-16 surrogate pair across the truncation boundary.
  if (
    cut > 0 &&
    cut < cleaned.length &&
    cleaned.charCodeAt(cut - 1) >= 0xd800 &&
    cleaned.charCodeAt(cut - 1) <= 0xdbff &&
    cleaned.charCodeAt(cut) >= 0xdc00 &&
    cleaned.charCodeAt(cut) <= 0xdfff
  ) {
    cut -= 1;
  }

  if (cut <= 0) {
    return '...';
  }
  return `${cleaned.slice(0, cut)}...`;
}

function sanitizeHeaders(headers, secrets = []) {
  const safe = Object.create(null);
  if (!headers || typeof headers !== 'object') {
    return safe;
  }

  if (typeof headers.forEach === 'function') {
    headers.forEach((value, key) => {
      const k = String(key);
      safe[k] = SENSITIVE_HEADER_RE.test(k)
        ? REDACTED
        : redactAndTruncate(String(value), 512, secrets);
    });
    return safe;
  }

  for (const [key, rawValue] of Object.entries(headers)) {
    if (SENSITIVE_HEADER_RE.test(key)) {
      safe[key] = REDACTED;
    } else if (Array.isArray(rawValue)) {
      safe[key] = rawValue.map((item) => redactAndTruncate(String(item), 512, secrets));
    } else if (rawValue !== undefined && rawValue !== null) {
      safe[key] = redactAndTruncate(String(rawValue), 512, secrets);
    }
  }
  return safe;
}

module.exports = Object.freeze({
  REDACTED,
  DEFAULT_TRUNCATE_LENGTH,
  isWellFormedUtf8String,
  toAsciiLowerCase,
  scrubControlChars,
  redactSecrets,
  redactAndTruncate,
  sanitizeHeaders,
});
