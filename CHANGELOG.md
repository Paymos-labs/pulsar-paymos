# Changelog

All notable changes to `paymos-tools` for Pulsar Editor are documented in this file.

## [1.0.0] - 2026-12-19

### Added
- Initial release of `paymos-tools` for Pulsar Editor (`engines.atom: ">=1.0.0 <2.0.0"`) with zero external runtime or development dependencies.
- Core CommonJS library (`lib/core/`):
  - Canonical HMAC-SHA256 request signing (`Authorization: HMAC-SHA256 {api_key}:{base64}`, `X-Request-Timestamp`, RFC 3986 sorted query strings, empty-string `""` body hash for body-less requests).
  - Constant-time offline `X-Webhook-Signature` verification (`t=<unix>,v1=<64-lower-hex>`) with multi-`v1=` rotation, `0..86400s` replay tolerance (default `300s`), and strict rejection of non-canonical header aliases.
  - Strict Paymos Hosted Checkout URL allowlist validator (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` only).
  - Anonymous `GET https://api.paymos.io/v1/time` reachability and local clock-skew probe with strict `server_time` int64 bounds validation and TLS 1.2+ enforcement.
  - Canonical Paymos catalog (4 stablecoins `USDT, USDC, USD1, DAI` at 2dp, gold-backed `XAUT` at 6dp, 13 deposit / 11 withdrawal networks with `NEAR` and `SUI` deposit-only, 45 ISO 4217 fiats, 9 `InvoiceStatus` values, 18 webhook event types).
  - RFC 9457 `ProblemDetails` parser and linear-time redaction-before-truncation utility.
- Pulsar Editor commands (`lib/main.js`, `menus/paymos-tools.json`):
  - `paymos-tools:verify-webhook-selection` (offline verification with password-masked modal and zero secret persistence).
  - `paymos-tools:check-api-time` (anonymous `/v1/time` reachability and clock-skew notification).
  - `paymos-tools:validate-checkout-url` (strict Hosted Checkout URL validation).
  - `paymos-tools:insert-webhook-snippet` (canonical Node.js webhook verification snippet insertion).
- CSON code snippets (`snippets/paymos-tools.cson`): `paymos-sign`, `paymos-verify-webhook`, and `paymos-create-invoice`.
- Full `node:test` test suite pinning all 20/20 Paymos cross-SDK conformance vectors (`tests/fixtures/contract.json`).
