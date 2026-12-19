# Paymos Developer Tools for Pulsar Editor (`paymos-tools`)

Official [Paymos](https://paymos.io) developer package for **Pulsar Editor** (`paymos-tools`) built with pure Node.js CommonJS and **zero external runtime dependencies**. Verify `X-Webhook-Signature` deliveries offline, validate Paymos Hosted Checkout URLs against the strict allowlist, probe anonymous `GET /v1/time` clock skew for HMAC-SHA256 request signing, and expand canonical Paymos API snippets right inside Pulsar.

- **Platform:** [Paymos](https://paymos.io)
- **Developer Overview:** [Paymos API Documentation](https://paymos.io/docs/overview)
- **Webhook Verification Spec:** [Verify Webhook Signatures](https://paymos.io/docs/webhooks/verify)
- **Webhook Events Reference:** [Paymos Webhooks](https://paymos.io/docs/webhooks)
- **Server SDKs:** [Official Paymos Server SDKs](https://paymos.io/docs/server-sdks)
- **Supported Assets & Currencies:** [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- **Sandbox Testing Guide:** [Paymos Testing & Sandbox](https://paymos.io/docs/testing)
- **Error Codes (RFC 9457):** [Paymos Error Codes](https://paymos.io/docs/errors/codes)
- **MCP Integration:** [Paymos Merchant MCP](https://paymos.io/docs/mcp)
- **Pricing & Legal:** [Pricing](https://paymos.io/pricing) · [Privacy Policy](https://paymos.io/privacy) · [Terms of Service](https://paymos.io/terms)
- **Source & Issues:** [Paymos-labs/pulsar-paymos](https://github.com/Paymos-labs/pulsar-paymos)

## Features

| Feature | Command / Prefix | What It Does |
|---|---|---|
| **Verify Webhook Selection (Offline)** | `paymos-tools:verify-webhook-selection` | Opens a password-masked modal to verify `X-Webhook-Signature` (`t=<unix>,v1=<64-lower-hex>`) against the selected text (or active buffer) 100% offline with constant-time `crypto.timingSafeEqual`, multi-`v1=` secret rotation, and configurable replay tolerance (`0..86400s`, default `300s`). Secrets stay in memory only and are wiped immediately. |
| **Check API Server Time** | `paymos-tools:check-api-time` | Sends an unauthenticated `GET https://api.paymos.io/v1/time` request (zero `Authorization` or `X-Request-Timestamp` headers), validates `server_time` bounds, and reports API reachability and local clock skew for HMAC signing. |
| **Validate Hosted Checkout URL** | `paymos-tools:validate-checkout-url` | Validates the selected URL (or active line) strictly against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` — rejecting `?`, `#`, `%`, `..`, explicit ports (`:443`), trailing dots, userinfo (`@`), cleartext `http://`, and unknown hosts. |
| **Insert Webhook Verification Snippet** | `paymos-tools:insert-webhook-snippet` | Inserts a standalone, constant-time Node.js `X-Webhook-Signature` verifier function at the active editor cursor. |
| **CSON Code Snippets** | `paymos-sign`, `paymos-verify-webhook`, `paymos-create-invoice` | Tab-expandable JavaScript/TypeScript snippets (`snippets/paymos-tools.cson`) using canonical `https://api.paymos.io`, `Authorization: HMAC-SHA256`, `X-Request-Timestamp`, empty-string body hashes, and `X-Webhook-Signature`. |

## Installation

### From the Pulsar Package Registry

1. Open **Pulsar Editor** and go to **Settings → Install** (or run from your terminal):
   ```bash
   ppm install paymos-tools
   ```
2. Access commands from **Packages → Paymos Tools**, the editor right-click context menu, or the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`).

### From Source

```bash
git clone https://github.com/Paymos-labs/pulsar-paymos.git
cd pulsar-paymos
ppm link .
```

## Configuration (`Settings → Packages → paymos-tools`)

`paymos-tools` stores **only non-secret preferences** in `atom.config`. Signing secrets are never persisted to disk, config files, or serialized workspace state.

| Setting | Default | Range | Description |
|---|---|---|---|
| `replayToleranceSeconds` | `300` | `0..86400` | Maximum allowed clock skew in seconds between `X-Webhook-Signature` (`t=`) and local time. |
| `requestTimeoutMs` | `10000` | `1000..60000` | Request timeout in milliseconds for anonymous `GET https://api.paymos.io/v1/time` checks. |
| `clockSkewWarningSeconds` | `30` | `1..300` | Local clock skew threshold (seconds) above which `/v1/time` reports a warning notification. |

## Paymos Protocol & Product Reference

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger), self-serve onboarding with no KYC or KYB documents gating Sandbox or Production at sign-up, a standard **1.0%** incoming processing fee per settled transfer (configurable `0–100%` payer pass-through; high-volume merchants may qualify for a reduced rate of **0.3%** on request — see [Pricing](https://paymos.io/pricing)), and no Paymos withdrawal commission (disclosed subsidised network fee only).

- **Single Canonical API Host (Production & Sandbox):** `https://api.paymos.io`
  - Environment is selected by key prefix (`pk_live_*` / `rk_live_*` for Production; `pk_test_*` / `rk_test_*` for Sandbox) and Sandbox simulation routes (`/v1/sandbox/...` — see [Testing](https://paymos.io/docs/testing)).
- **Request Signing (`Authorization` + `X-Request-Timestamp`):**
  - `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}`
  - `X-Request-Timestamp: {unix_seconds}`
  - Canonical string: `{timestamp}\n{UPPER_METHOD}\n{path}\n{rfc3986_sorted_query}\n{body_hash}` where `body_hash` is lowercase hex SHA-256 of exact UTF-8 body bytes, or the empty string `""` for body-less requests.
- **Webhook Verification (`X-Webhook-Signature`):**
  - Header format: `t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]` signed over `{t}.{raw_utf8_body}` ([Webhook Verification Docs](https://paymos.io/docs/webhooks/verify)).
  - Covers all **18 canonical webhook event types** across invoices (9), withdrawals/refunds (6), and Payment Channel deposits (3) ([Webhooks Reference](https://paymos.io/docs/webhooks)).
- **Hosted Checkout URL Allowlist:**
  - `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`.
- **5 Supported Crypto Assets ([Supported Currencies](https://paymos.io/docs/supported-currencies)):**
  - **4 stablecoins:** `USDT`, `USDC`, `USD1`, `DAI` (2 invoice decimal places)
  - **1 gold-backed asset:** `XAUT` (6 invoice decimal places — tracked separately from stablecoins)
- **13 Mainnet Deposit Networks / 11 Mainnet Withdrawal Networks:**
  - Deposits (13): `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BNB Smart Chain), `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`
  - Withdrawals (11): all deposit networks except `NEAR` and `SUI` (deposit-only).
- **45 ISO 4217 Fiat Invoicing Currencies:**
  - `0` decimals: `JPY`, `KRW`, `VND`, `CLP`
  - `3` decimals: `BHD`, `KWD`
  - `2` decimals: `USD`, `EUR`, `GBP`, `CHF`, `CAD`, `AUD`, `NZD`, `PLN`, `CZK`, `DKK`, `SEK`, `NOK`, `HUF`, `RUB`, `UAH`, `GEL`, `CNY`, `HKD`, `INR`, `IDR`, `MYR`, `PHP`, `THB`, `PKR`, `SGD`, `BRL`, `MXN`, `ARS`, `TRY`, `AED`, `ILS`, `NGN`, `ZAR`, `BDT`, `BMD`, `LKR`, `MMK`, `SAR`, `TWD`
- **9 Canonical `InvoiceStatus` Values:**
  - `awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`.
- **Error Handling:**
  - Parses RFC 9457 `ProblemDetails` envelopes ([Error Codes](https://paymos.io/docs/errors/codes)) and redacts secrets before truncation across every notification and error path.

## Programmatic Core Modules (`lib/core/`)

The zero-dependency CommonJS modules powering the Pulsar commands are also exported on `require('./lib/main').core`:

- `lib/core/catalog.js` — Canonical Paymos assets, networks, fiat precisions, statuses, and webhook events.
- `lib/core/signer.js` — Canonical HMAC-SHA256 request signing and RFC 3986 query builder.
- `lib/core/webhook.js` — Strict constant-time `X-Webhook-Signature` parser, verifier, and envelope inspector.
- `lib/core/checkout.js` — Strict Paymos Hosted Checkout URL allowlist validator.
- `lib/core/problem.js` — Safe JSON parser (nesting-depth cap + prototype-pollution guard) and RFC 9457 `ProblemDetails` parser.
- `lib/core/redact.js` — Linear-time multi-encoding secret redaction before truncation and control-character scrubbing.
- `lib/core/client.js` — Unauthenticated `GET https://api.paymos.io/v1/time` probe with TLS 1.2+, redirect refusal, and strict `server_time` int64 bounds validation.

Looking for backend integrations? See the [Paymos Server SDKs](https://paymos.io/docs/server-sdks) for TypeScript, Python, Go, PHP, .NET, Java, Ruby, and Rust.

## Running Tests

Requires Node.js 20+ and **zero** `npm install` step (uses Node's built-in `node:test` runner):

```bash
npm test
# or directly:
node --test
```

The test suite verifies all **20/20** Paymos cross-SDK conformance vectors (`tests/fixtures/contract.json`), catalog integrity, checkout URL allowlist edge cases, RFC 9457 parsing, redaction-before-truncation guarantees, anonymous `/v1/time` transport behavior, package metadata/CSON snippets, and mocked Pulsar `atom` workspace/modal/notification lifecycles.

## Security & License

- Security architecture and vulnerability disclosure: [SECURITY.md](SECURITY.md) (`security@paymos.io` / `support@paymos.io`)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Privacy & Legal: [Paymos Privacy Policy](https://paymos.io/privacy) · [Paymos Terms of Service](https://paymos.io/terms)
- License: [MIT](LICENSE) — Copyright (c) 2026 Paymos Labs
