'use strict';

const PACKAGE_NAME = 'paymos-tools';
const PACKAGE_VERSION = '1.0.0';
const USER_AGENT = `paymos-pulsar/${PACKAGE_VERSION}`;

const API_BASE_URL = 'https://api.paymos.io';
const API_TIME_PATH = '/v1/time';
const AUTH_SCHEME = 'HMAC-SHA256';
const REQUEST_TIMESTAMP_HEADER = 'X-Request-Timestamp';
const WEBHOOK_SIGNATURE_HEADER = 'X-Webhook-Signature';

const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;
const DEFAULT_WEBHOOK_MAX_BODY_BYTES = 1_048_576; // 1 MiB

const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;
const MIN_REQUEST_TIMEOUT_MS = 1_000;
const MAX_REQUEST_TIMEOUT_MS = 60_000;
const DEFAULT_TIME_MAX_RESPONSE_BYTES = 65_536; // 64 KiB
const DEFAULT_CLOCK_SKEW_WARNING_SECONDS = 30;
const MIN_CLOCK_SKEW_WARNING_SECONDS = 1;
const MAX_CLOCK_SKEW_WARNING_SECONDS = 300;

/**
 * Valid Unix timestamp bounds in seconds (1970-01-01T00:00:01Z to 9999-12-31T23:59:59Z).
 * Fits safely inside IEEE 754 safe integers, signed int64, and ISO 8601 Date formatting,
 * while rejecting zero, negative values, millisecond epochs, and int64 overflow.
 */
const MIN_SERVER_TIME_SECONDS = 1;
const MAX_SERVER_TIME_SECONDS = 253_402_300_799;
const MAX_SAFE_UNIX_SECONDS = 8_640_000_000_000;

/**
 * Supported Paymos stablecoins (4, 2 invoice decimal places).
 * Gold-backed XAUT is tracked separately in GOLD_BACKED_ASSETS.
 */
const STABLECOINS = Object.freeze(['USDT', 'USDC', 'USD1', 'DAI']);

/**
 * Supported Paymos gold-backed asset (1, 6 invoice decimal places).
 * XAUT is gold-backed and is never classified as a stablecoin.
 */
const GOLD_BACKED_ASSETS = Object.freeze(['XAUT']);

/**
 * All 5 supported crypto assets: 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT.
 */
const CRYPTO_ASSETS = Object.freeze(['USDT', 'USDC', 'USD1', 'DAI', 'XAUT']);

/** Invoice decimal precision for each supported crypto asset. */
const CRYPTO_ASSET_DECIMALS = Object.freeze({
  USDT: 2,
  USDC: 2,
  USD1: 2,
  DAI: 2,
  XAUT: 6,
});

/**
 * All 13 mainnet deposit networks supported for Paymos invoices.
 * Payment Channels provision the 11 networks supported by the Payment Channel rail
 * (excluding deposit-only invoice networks NEAR and SUI).
 */
const DEPOSIT_NETWORKS = Object.freeze([
  'TRC20',
  'ERC20',
  'BEP20',
  'POLYGON',
  'ARBITRUM',
  'OPTIMISM',
  'BASE',
  'TON',
  'AVAX',
  'SOL',
  'NEAR',
  'SUI',
  'PLASMA',
]);

/**
 * All 11 mainnet networks supported for outgoing withdrawals.
 * NEAR and SUI are deposit-only and cannot be used for withdrawals.
 */
const WITHDRAWAL_NETWORKS = Object.freeze([
  'TRC20',
  'ERC20',
  'BEP20',
  'POLYGON',
  'ARBITRUM',
  'OPTIMISM',
  'BASE',
  'TON',
  'AVAX',
  'SOL',
  'PLASMA',
]);

/** Deposit-only networks excluded from withdrawal routes. */
const DEPOSIT_ONLY_NETWORKS = Object.freeze(['NEAR', 'SUI']);

/**
 * Exact 45 ISO 4217 fiat currencies supported for Paymos invoice pricing,
 * mapped to their minor unit decimal precision (0, 2, or 3 decimal places).
 */
const FIAT_CURRENCIES = Object.freeze({
  USD: 2,
  EUR: 2,
  GBP: 2,
  CHF: 2,
  CAD: 2,
  AUD: 2,
  NZD: 2,
  JPY: 0,
  PLN: 2,
  CZK: 2,
  DKK: 2,
  SEK: 2,
  NOK: 2,
  HUF: 2,
  RUB: 2,
  UAH: 2,
  GEL: 2,
  CNY: 2,
  HKD: 2,
  KRW: 0,
  INR: 2,
  IDR: 2,
  MYR: 2,
  PHP: 2,
  THB: 2,
  VND: 0,
  PKR: 2,
  SGD: 2,
  BRL: 2,
  MXN: 2,
  ARS: 2,
  CLP: 0,
  TRY: 2,
  AED: 2,
  ILS: 2,
  NGN: 2,
  ZAR: 2,
  BDT: 2,
  BHD: 3,
  BMD: 2,
  KWD: 3,
  LKR: 2,
  MMK: 2,
  SAR: 2,
  TWD: 2,
});

const FIAT_CURRENCY_CODES = Object.freeze(Object.keys(FIAT_CURRENCIES));
const SUPPORTED_CURRENCIES = Object.freeze([...FIAT_CURRENCY_CODES, ...CRYPTO_ASSETS]);

/** Canonical Paymos InvoiceStatus values (9). */
const INVOICE_STATUSES = Object.freeze([
  'awaiting_client',
  'awaiting_payment',
  'confirming',
  'underpaid_waiting',
  'paid',
  'paid_over',
  'underpaid',
  'expired',
  'cancelled',
]);

const FINAL_INVOICE_STATUSES = Object.freeze([
  'paid',
  'paid_over',
  'underpaid',
  'expired',
  'cancelled',
]);

/** Invoice webhook event types (9). */
const INVOICE_WEBHOOK_EVENTS = Object.freeze([
  'invoice.awaiting_payment',
  'invoice.confirming',
  'invoice.underpaid_waiting',
  'invoice.paid',
  'invoice.paid_over',
  'invoice.underpaid',
  'invoice.expired',
  'invoice.cancelled',
  'invoice.paid_late',
]);

/** Withdrawal webhook event types (6 — also emitted for invoice refunds with data.type === "refund"). */
const WITHDRAWAL_WEBHOOK_EVENTS = Object.freeze([
  'withdrawal.created',
  'withdrawal.processing',
  'withdrawal.completed',
  'withdrawal.failed',
  'withdrawal.cancelled',
  'withdrawal.completion_rewound',
]);

/** Payment channel deposit webhook event types (3). */
const PAYMENT_CHANNEL_WEBHOOK_EVENTS = Object.freeze([
  'payment_channel.deposit.confirming',
  'payment_channel.deposit.reorged',
  'payment_channel.deposit.confirmed',
]);

/** All 18 canonical Paymos webhook event types. */
const WEBHOOK_EVENTS = Object.freeze([
  ...INVOICE_WEBHOOK_EVENTS,
  ...WITHDRAWAL_WEBHOOK_EVENTS,
  ...PAYMENT_CHANNEL_WEBHOOK_EVENTS,
]);

/** Allowed Paymos Hosted Checkout hostnames. */
const CHECKOUT_HOSTS = Object.freeze(['checkout.paymos.io', 'pay.paymos.io']);

/** Canonical Paymos HTTP status to error category mapping from contract.json. */
const HTTP_ERROR_CODES = Object.freeze({
  400: 'validation',
  401: 'authentication',
  403: 'permission',
  404: 'not_found',
  409: 'conflict',
  410: 'gone',
  429: 'rate_limit',
  500: 'server',
  503: 'unavailable',
});

const STABLECOIN_SET = new Set(STABLECOINS);
const GOLD_BACKED_SET = new Set(GOLD_BACKED_ASSETS);
const CRYPTO_ASSET_SET = new Set(CRYPTO_ASSETS);
const DEPOSIT_NETWORK_SET = new Set(DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET = new Set(WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_NETWORK_SET = new Set(DEPOSIT_ONLY_NETWORKS);
const FIAT_CURRENCY_SET = new Set(FIAT_CURRENCY_CODES);
const SUPPORTED_CURRENCY_SET = new Set(SUPPORTED_CURRENCIES);
const INVOICE_STATUS_SET = new Set(INVOICE_STATUSES);
const FINAL_INVOICE_STATUS_SET = new Set(FINAL_INVOICE_STATUSES);
const WEBHOOK_EVENT_SET = new Set(WEBHOOK_EVENTS);

function isStablecoin(value) {
  return typeof value === 'string' && STABLECOIN_SET.has(value);
}

function isGoldBackedAsset(value) {
  return typeof value === 'string' && GOLD_BACKED_SET.has(value);
}

function isCryptoAsset(value) {
  return typeof value === 'string' && CRYPTO_ASSET_SET.has(value);
}

function isFiatCurrency(value) {
  return typeof value === 'string' && FIAT_CURRENCY_SET.has(value);
}

function isSupportedCurrency(value) {
  return typeof value === 'string' && SUPPORTED_CURRENCY_SET.has(value);
}

function getCurrencyDecimals(value) {
  if (typeof value !== 'string') return null;
  if (Object.prototype.hasOwnProperty.call(FIAT_CURRENCIES, value)) {
    return FIAT_CURRENCIES[value];
  }
  if (Object.prototype.hasOwnProperty.call(CRYPTO_ASSET_DECIMALS, value)) {
    return CRYPTO_ASSET_DECIMALS[value];
  }
  return null;
}

function isDepositNetwork(value) {
  return typeof value === 'string' && DEPOSIT_NETWORK_SET.has(value);
}

function isWithdrawalNetwork(value) {
  return typeof value === 'string' && WITHDRAWAL_NETWORK_SET.has(value);
}

function isDepositOnlyNetwork(value) {
  return typeof value === 'string' && DEPOSIT_ONLY_NETWORK_SET.has(value);
}

function isInvoiceStatus(value) {
  return typeof value === 'string' && INVOICE_STATUS_SET.has(value);
}

function isFinalInvoiceStatus(value) {
  return typeof value === 'string' && FINAL_INVOICE_STATUS_SET.has(value);
}

function isWebhookEvent(value) {
  return typeof value === 'string' && WEBHOOK_EVENT_SET.has(value);
}

module.exports = Object.freeze({
  PACKAGE_NAME,
  PACKAGE_VERSION,
  USER_AGENT,
  API_BASE_URL,
  API_TIME_PATH,
  AUTH_SCHEME,
  REQUEST_TIMESTAMP_HEADER,
  WEBHOOK_SIGNATURE_HEADER,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  DEFAULT_REQUEST_TIMEOUT_MS,
  MIN_REQUEST_TIMEOUT_MS,
  MAX_REQUEST_TIMEOUT_MS,
  DEFAULT_TIME_MAX_RESPONSE_BYTES,
  DEFAULT_CLOCK_SKEW_WARNING_SECONDS,
  MIN_CLOCK_SKEW_WARNING_SECONDS,
  MAX_CLOCK_SKEW_WARNING_SECONDS,
  MIN_SERVER_TIME_SECONDS,
  MAX_SERVER_TIME_SECONDS,
  MAX_SAFE_UNIX_SECONDS,
  STABLECOINS,
  GOLD_BACKED_ASSETS,
  CRYPTO_ASSETS,
  CRYPTO_ASSET_DECIMALS,
  DEPOSIT_NETWORKS,
  WITHDRAWAL_NETWORKS,
  DEPOSIT_ONLY_NETWORKS,
  FIAT_CURRENCIES,
  FIAT_CURRENCY_CODES,
  SUPPORTED_CURRENCIES,
  INVOICE_STATUSES,
  FINAL_INVOICE_STATUSES,
  INVOICE_WEBHOOK_EVENTS,
  WITHDRAWAL_WEBHOOK_EVENTS,
  PAYMENT_CHANNEL_WEBHOOK_EVENTS,
  WEBHOOK_EVENTS,
  CHECKOUT_HOSTS,
  HTTP_ERROR_CODES,
  isStablecoin,
  isGoldBackedAsset,
  isCryptoAsset,
  isFiatCurrency,
  isSupportedCurrency,
  getCurrencyDecimals,
  isDepositNetwork,
  isWithdrawalNetwork,
  isDepositOnlyNetwork,
  isInvoiceStatus,
  isFinalInvoiceStatus,
  isWebhookEvent,
});
