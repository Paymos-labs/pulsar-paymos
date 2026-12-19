import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { describe, it } from 'node:test';

const require = createRequire(import.meta.url);
const { core } = require('../lib/main.js');
const { catalog, checkout, problem } = core;

describe('Canonical Paymos Catalog', () => {
  it('separates 4 stablecoins (2dp) from gold-backed XAUT (6dp)', () => {
    assert.deepEqual([...catalog.STABLECOINS], ['USDT', 'USDC', 'USD1', 'DAI']);
    assert.deepEqual([...catalog.GOLD_BACKED_ASSETS], ['XAUT']);
    assert.deepEqual([...catalog.CRYPTO_ASSETS], ['USDT', 'USDC', 'USD1', 'DAI', 'XAUT']);

    for (const coin of catalog.STABLECOINS) {
      assert.equal(catalog.isStablecoin(coin), true);
      assert.equal(catalog.isGoldBackedAsset(coin), false);
      assert.equal(catalog.isCryptoAsset(coin), true);
      assert.equal(catalog.getCurrencyDecimals(coin), 2);
    }

    const goldAsset = catalog.GOLD_BACKED_ASSETS[0];
    assert.equal(goldAsset, 'XAUT');
    assert.equal(catalog.isStablecoin(goldAsset), false); // XAUT is never a stablecoin
    assert.equal(catalog.isGoldBackedAsset(goldAsset), true);
    assert.equal(catalog.isCryptoAsset(goldAsset), true);
    assert.equal(catalog.getCurrencyDecimals(goldAsset), 6);
  });

  it('enforces 13 deposit networks and 11 withdrawal networks with NEAR and SUI deposit-only', () => {
    assert.equal(catalog.DEPOSIT_NETWORKS.length, 13);
    assert.equal(catalog.WITHDRAWAL_NETWORKS.length, 11);
    assert.deepEqual([...catalog.DEPOSIT_ONLY_NETWORKS], ['NEAR', 'SUI']);

    for (const net of catalog.DEPOSIT_ONLY_NETWORKS) {
      assert.equal(catalog.isDepositNetwork(net), true);
      assert.equal(catalog.isWithdrawalNetwork(net), false);
      assert.equal(catalog.isDepositOnlyNetwork(net), true);
    }

    for (const net of catalog.WITHDRAWAL_NETWORKS) {
      assert.equal(catalog.isDepositNetwork(net), true);
      assert.equal(catalog.isWithdrawalNetwork(net), true);
      assert.equal(catalog.isDepositOnlyNetwork(net), false);
    }

    assert.equal(catalog.isDepositNetwork('TRON'), false);
    assert.equal(catalog.isDepositNetwork('TRC20'), true);
    assert.equal(catalog.isDepositNetwork('PLASMA'), true);
  });

  it('enforces exact 45 ISO 4217 fiats with 0dp, 2dp, and 3dp precision', () => {
    assert.equal(catalog.FIAT_CURRENCY_CODES.length, 45);
    assert.equal(catalog.SUPPORTED_CURRENCIES.length, 50);

    const zeroDp = catalog.FIAT_CURRENCY_CODES.filter((c) => catalog.FIAT_CURRENCIES[c] === 0);
    const threeDp = catalog.FIAT_CURRENCY_CODES.filter((c) => catalog.FIAT_CURRENCIES[c] === 3);
    const twoDp = catalog.FIAT_CURRENCY_CODES.filter((c) => catalog.FIAT_CURRENCIES[c] === 2);

    assert.deepEqual(zeroDp.sort(), ['CLP', 'JPY', 'KRW', 'VND']);
    assert.deepEqual(threeDp.sort(), ['BHD', 'KWD']);
    assert.equal(twoDp.length, 39);
    assert.equal(catalog.getCurrencyDecimals('USD'), 2);
    assert.equal(catalog.getCurrencyDecimals('JPY'), 0);
    assert.equal(catalog.getCurrencyDecimals('KWD'), 3);
    assert.equal(catalog.getCurrencyDecimals('UNKNOWN'), null);
    assert.equal(catalog.isFiatCurrency('USD'), true);
    assert.equal(catalog.isFiatCurrency('USDT'), false);
    assert.equal(catalog.isSupportedCurrency('XAUT'), true);
  });

  it('enforces exact 9 InvoiceStatus values and 18 webhook events', () => {
    assert.deepEqual([...catalog.INVOICE_STATUSES], [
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
    assert.equal(catalog.isInvoiceStatus('paid'), true);
    assert.equal(catalog.isFinalInvoiceStatus('paid'), true);
    assert.equal(catalog.isFinalInvoiceStatus('confirming'), false);
    assert.equal(catalog.isInvoiceStatus('pending'), false);

    assert.equal(catalog.INVOICE_WEBHOOK_EVENTS.length, 9);
    assert.equal(catalog.WITHDRAWAL_WEBHOOK_EVENTS.length, 6);
    assert.equal(catalog.PAYMENT_CHANNEL_WEBHOOK_EVENTS.length, 3);
    assert.equal(catalog.WEBHOOK_EVENTS.length, 18);
    assert.equal(catalog.isWebhookEvent('invoice.paid_late'), true);
    assert.equal(catalog.isWebhookEvent('withdrawal.completion_rewound'), true);
    assert.equal(catalog.isWebhookEvent('payment_channel.deposit.reorged'), true);
    assert.equal(catalog.isWebhookEvent('invoice.unknown'), false);
  });
});

describe('Strict Paymos Hosted Checkout URL Allowlist', () => {
  it('accepts canonical checkout.paymos.io/invoice/{id} and pay.paymos.io/i/{id}', () => {
    const canonical = checkout.validateCheckoutUrl(
      'https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX'
    );
    assert.equal(canonical.valid, true);
    assert.equal(canonical.host, 'checkout.paymos.io');
    assert.equal(canonical.kind, 'canonical');
    assert.equal(canonical.invoiceId, 'inv_74BPZFhr9qy9Uz2fbRkdJX');
    assert.equal(
      canonical.canonicalUrl,
      'https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX'
    );

    const shortForm = checkout.validateCheckoutUrl('https://pay.paymos.io/i/inv_prod_1');
    assert.equal(shortForm.valid, true);
    assert.equal(shortForm.host, 'pay.paymos.io');
    assert.equal(shortForm.kind, 'short');
    assert.equal(shortForm.invoiceId, 'inv_prod_1');
    assert.equal(shortForm.canonicalUrl, 'https://checkout.paymos.io/invoice/inv_prod_1');

    const uuidId = checkout.assertCheckoutUrl(
      'https://checkout.paymos.io/invoice/550e8400-e29b-41d4-a716-446655440000'
    );
    assert.equal(uuidId.invoiceId, '550e8400-e29b-41d4-a716-446655440000');
  });

  it('rejects ?, #, %, .., :443, trailing dot, userinfo, wrong paths, and unknown hosts', () => {
    const apexShort = `${'https://'}${'paymos.io'}/i/inv_1`;
    const cases = [
      ['https://checkout.paymos.io/invoice/inv_1?utm=1', 'forbidden_query'],
      ['https://pay.paymos.io/i/inv_1#frag', 'forbidden_fragment'],
      ['https://checkout.paymos.io/invoice/inv_%31', 'forbidden_percent_encoding'],
      ['https://checkout.paymos.io/invoice/../admin', 'forbidden_traversal'],
      ['https://pay.paymos.io/i/inv_1/..', 'forbidden_traversal'],
      ['https://checkout.paymos.io:443/invoice/inv_1', 'forbidden_port'],
      ['https://pay.paymos.io:443/i/inv_1', 'forbidden_port'],
      ['https://checkout.paymos.io:8443/invoice/inv_1', 'forbidden_port'],
      ['https://checkout.paymos.io./invoice/inv_1', 'forbidden_trailing_dot'],
      ['https://pay.paymos.io./i/inv_1', 'forbidden_trailing_dot'],
      ['https://user@checkout.paymos.io/invoice/inv_1', 'forbidden_userinfo'],
      ['https://user:pass@pay.paymos.io/i/inv_1', 'forbidden_userinfo'],
      ['https://evil.example/invoice/inv_1', 'unknown_host'],
      ['https://checkout.paymos.io.evil.example/invoice/inv_1', 'unknown_host'],
      ['https://api.paymos.io/v1/invoices/inv_1', 'unknown_host'],
      ['https://app.paymos.io/invoice/inv_1', 'unknown_host'],
      [apexShort, 'unknown_host'],
      ['https://checkout.paymos.io/i/inv_1', 'invalid_path'],
      ['https://pay.paymos.io/invoice/inv_1', 'invalid_path'],
      ['https://checkout.paymos.io/invoice/inv_1/extra', 'invalid_path'],
      ['https://pay.paymos.io/i/inv_1/', 'invalid_path'],
      ['https://checkout.paymos.io/invoice/', 'invalid_path'],
      ['http://checkout.paymos.io/invoice/inv_1', 'invalid_scheme'],
      ['HTTPS://checkout.paymos.io/invoice/inv_1', 'invalid_scheme'],
      ['javascript:alert(1)', 'invalid_scheme'],
      ['https://checkout.paymos.io\\invoice\\inv_1', 'forbidden_backslash'],
      ['https://checkout.paymos.io/invoice/inv_1 ', 'invalid_characters'],
      [' https://pay.paymos.io/i/inv_1', 'invalid_characters'],
      ['', 'empty_url'],
      [null, 'empty_url'],
    ];

    for (const [candidate, expectedReason] of cases) {
      const result = checkout.validateCheckoutUrl(candidate);
      assert.equal(result.valid, false, `Expected invalid for ${String(candidate)}`);
      assert.equal(result.reason, expectedReason, `Unexpected reason for ${String(candidate)}`);
    }

    assert.throws(
      () => checkout.assertCheckoutUrl('https://evil.example/invoice/inv_1'),
      problem.PaymosValidationError
    );
  });
});
