# Security Policy — `paymos-tools`

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io** (or **support@paymos.io**). Do not open public GitHub issues for undisclosed vulnerabilities.

Reference documentation: [Paymos Developer Overview](https://paymos.io/docs/overview) · [Webhook Verification](https://paymos.io/docs/webhooks/verify) · [Error Codes](https://paymos.io/docs/errors/codes)

## Security Architecture & Controls

### 1. Zero Secret Persistence & Transient Memory Handling
- `atom.config` (`configSchema` / `config`) stores **only non-secret preferences** (`replayToleranceSeconds`, `requestTimeoutMs`, `clockSkewWarningSeconds`).
- Webhook signing secrets (`whsec_*`) are prompted transiently via a password-masked modal (`<input type="password" autocomplete="off" spellcheck="false">`), held in memory only for the synchronous offline verification call, and wiped immediately on submit, cancel, Escape, or package `deactivate()`.
- `serialize()` returns `{}` so Pulsar never writes transient inputs or secrets to disk.

### 2. Offline Constant-Time Webhook Verification
- Strictly parses canonical `X-Webhook-Signature` (`t=<unix>,v1=<64-lower-hex>[,v1=...]`) only; non-canonical alias header names are rejected fail-closed.
- Uses Node's built-in `crypto.timingSafeEqual` across every `(secret, candidateSignature)` pair without short-circuiting, supporting multi-`v1=` secret rotation and configurable replay tolerance (`0..86400s`, default `300s`).
- Enforces strict UTF-8 decoding, a 1 MiB body size limit, O(N) JSON nesting-depth caps (`64`), and prototype-pollution key rejection (`__proto__`, `constructor`, `prototype`).

### 3. Strict Hosted Checkout URL Allowlist
- Accepts only canonical `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` URLs.
- Rejects cleartext `http://`, query strings (`?`), fragments (`#`), percent-encoding (`%`), path traversal (`..`), explicit ports (including `:443`), trailing hostname dots, userinfo (`@`), backslashes, whitespace/control characters, and any unknown host.

### 4. Unauthenticated `/v1/time` Transport Hardening
- Probes `GET https://api.paymos.io/v1/time` over Node `https.request` with `minVersion: "TLSv1.2"` and `rejectUnauthorized: true`.
- Sends **zero** `Authorization` or `X-Request-Timestamp` headers.
- Refuses all `3xx` redirects fail-closed, bounds response size (64 KiB) and request timeout (`1000..60000ms`), parses RFC 9457 `ProblemDetails` on error responses, and enforces strict `server_time` unsigned int64 Unix seconds bounds.

### 5. Redaction Before Truncation & DOM Safety
- All notification messages, error details, and parsed `ProblemDetails` fields pass through linear-time `redactSecrets()` and `scrubControlChars()` **before** truncation so tokens straddling truncation boundaries are never partially exposed.
- Modal DOM elements are constructed with `document.createElement` and `textContent` only (zero `innerHTML`).
- Zero external runtime or development dependencies.
