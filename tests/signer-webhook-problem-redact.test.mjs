import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { describe, it } from 'node:test';
import util from 'node:util';

const require = createRequire(import.meta.url);
const { core } = require('../lib/main.js');
const { signer, webhook, problem, redact } = core;

describe('Canonical HMAC-SHA256 Signer', () => {
  it('encodes RFC 3986 special characters and sorts URLSearchParams keys and repeated values', () => {
    const usp = new URLSearchParams();
    usp.append('z', "a'b(c)*!");
    usp.append('a', '2');
    usp.append('a', '1');
    assert.equal(signer.buildCanonicalQuery(usp), '?a=1&a=2&z=a%27b%28c%29%2A%21');
  });

  it('uses empty string body hash for undefined, empty string, and 0-byte Buffer/Uint8Array', () => {
    assert.equal(signer.computeBodyHash(undefined), '');
    assert.equal(signer.computeBodyHash(''), '');
    assert.equal(signer.computeBodyHash(Buffer.alloc(0)), '');
    assert.equal(signer.computeBodyHash(new Uint8Array(0)), '');
  });

  it('rejects invalid keys, traversal paths, and non-canonical timestamps', () => {
    assert.throws(
      () =>
        signer.signRequest({
          apiKey: 'pk_test:bad',
          apiSecret: 'sk_test_secret',
          timestamp: 1700000000,
          method: 'GET',
          path: '/v1/invoices',
        }),
      problem.PaymosValidationError
    );
    assert.throws(
      () =>
        signer.signRequest({
          apiKey: 'pk_test_key',
          apiSecret: 'sk_test_secret',
          timestamp: '01700000000',
          method: 'GET',
          path: '/v1/invoices',
        }),
      problem.PaymosValidationError
    );
    assert.throws(
      () =>
        signer.signRequest({
          apiKey: 'pk_test_key',
          apiSecret: 'sk_test_secret',
          timestamp: 1700000000,
          method: 'GET',
          path: '/v1/../admin',
        }),
      problem.PaymosValidationError
    );
    assert.throws(
      () =>
        signer.signRequest({
          apiKey: 'pk_test_key',
          apiSecret: 'sk_test_secret',
          timestamp: 1700000000,
          method: 'GET',
          path: '/v1/invoices%2f..',
        }),
      problem.PaymosValidationError
    );
  });

  it('produces an executable Node.js webhook verification snippet', () => {
    const snippet = signer.getWebhookVerificationSnippet();
    assert.match(snippet, /X-Webhook-Signature/);
    assert.match(snippet, /timingSafeEqual/);

    const factory = new Function('require', `${snippet}\nreturn verifyPaymosWebhook;`);
    const verifyFn = factory(require);
    const body = '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
    const now = Math.floor(Date.now() / 1000);
    const signed = webhook.signWebhook({ secret: 'whsec_snip_test', timestamp: now, rawBody: body });

    assert.equal(verifyFn(body, signed.header, 'whsec_snip_test', 300), true);
    assert.equal(verifyFn(body, signed.header, 'whsec_wrong', 300), false);
  });
});

describe('Strict Offline Webhook Verifier', () => {
  const sampleBody =
    '{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';

  it('supports dual-v1 header rotation and multi-secret rotation arrays', () => {
    const signed = webhook.signWebhook({
      secret: 'whsec_old_1',
      secondarySecret: 'whsec_new_2',
      timestamp: 1700000000,
      rawBody: sampleBody,
    });

    const res = webhook.verifyWebhookSignature({
      secret: ['whsec_unrelated', 'whsec_new_2'],
      headers: { 'x-webhook-signature': signed.header },
      rawBody: sampleBody,
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
    });

    assert.equal(res.valid, true);
    assert.equal(res.matchedSecretIndex, 1);
    assert.equal(res.matchedSignatureIndex, 1);
    assert.equal(res.signatureCount, 2);
  });

  it('rejects non-canonical alias header names fail-closed', () => {
    const signed = webhook.signWebhook({
      secret: 'whsec_alias_test',
      timestamp: 1700000000,
      rawBody: sampleBody,
    });
    const nonCanonicalHeaderName = ['X', 'Paymos', 'Signature'].join('-');

    const res = webhook.verifyWebhookSignature({
      secret: 'whsec_alias_test',
      headers: { [nonCanonicalHeaderName]: signed.header },
      rawBody: sampleBody,
      nowSeconds: 1700000000,
    });

    assert.equal(res.valid, false);
    assert.equal(res.reason, 'missing_signature');
  });

  it('rejects duplicate headers, uppercase hex, whitespace, unknown keys, and bad tolerance bounds', () => {
    const signed = webhook.signWebhook({
      secret: 'whsec_strict',
      timestamp: 1700000000,
      rawBody: sampleBody,
    });

    // Duplicate case-variant header keys
    assert.equal(
      webhook.verifyWebhookSignature({
        secret: 'whsec_strict',
        headers: {
          'X-Webhook-Signature': signed.header,
          'x-webhook-signature': signed.header,
        },
        rawBody: sampleBody,
        nowSeconds: 1700000000,
      }).reason,
      'malformed_header'
    );

    // Uppercase hex in v1=
    assert.equal(
      webhook.parseWebhookSignatureHeader(`t=1700000000,v1=${signed.signature.toUpperCase()}`),
      null
    );

    // Whitespace around comma
    assert.equal(
      webhook.parseWebhookSignatureHeader(`t=1700000000, v1=${signed.signature}`),
      null
    );

    // Unknown key v2=
    assert.equal(
      webhook.parseWebhookSignatureHeader(`t=1700000000,v1=${signed.signature},v2=${signed.signature}`),
      null
    );

    // Leading zero timestamp
    assert.equal(
      webhook.parseWebhookSignatureHeader(`t=01700000000,v1=${signed.signature}`),
      null
    );

    // Tolerance bounds: 0 allows exact match only; -1 and 86401 rejected
    assert.equal(
      webhook.verifyWebhookSignature({
        secret: 'whsec_strict',
        signatureHeader: signed.header,
        rawBody: sampleBody,
        nowSeconds: 1700000000,
        toleranceSeconds: 0,
      }).valid,
      true
    );
    assert.equal(
      webhook.verifyWebhookSignature({
        secret: 'whsec_strict',
        signatureHeader: signed.header,
        rawBody: sampleBody,
        nowSeconds: 1700000001,
        toleranceSeconds: 0,
      }).reason,
      'timestamp_skew'
    );
    assert.equal(
      webhook.verifyWebhookSignature({
        secret: 'whsec_strict',
        signatureHeader: signed.header,
        rawBody: sampleBody,
        nowSeconds: 1700000000,
        toleranceSeconds: 86401,
      }).reason,
      'invalid_tolerance'
    );
    assert.equal(
      webhook.verifyWebhookSignature({
        secret: 'whsec_strict',
        signatureHeader: signed.header,
        rawBody: sampleBody,
        nowSeconds: 1700000000,
        toleranceSeconds: -1,
      }).reason,
      'invalid_tolerance'
    );

    // Empty secret
    assert.equal(
      webhook.verifyWebhookSignature({
        secret: '',
        signatureHeader: signed.header,
        rawBody: sampleBody,
        nowSeconds: 1700000000,
      }).reason,
      'empty_secret'
    );

    // Oversized body
    assert.equal(
      webhook.verifyWebhookSignature({
        secret: 'whsec_strict',
        signatureHeader: signed.header,
        rawBody: sampleBody,
        nowSeconds: 1700000000,
        maxBodyBytes: 16,
      }).reason,
      'payload_too_large'
    );
  });

  it('rejects prototype-polluting keys and deeply nested JSON payloads during inspection', () => {
    const pollutedBody =
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"__proto__":{"polluted":true}}}';
    const signedPolluted = webhook.signWebhook({
      secret: 'whsec_proto',
      timestamp: 1700000000,
      rawBody: pollutedBody,
    });
    const protoRes = webhook.verifyAndInspectWebhook({
      secret: 'whsec_proto',
      signatureHeader: signedPolluted.header,
      rawBody: pollutedBody,
      nowSeconds: 1700000000,
    });
    assert.equal(protoRes.ok, false);
    assert.equal(protoRes.stage, 'payload');
    assert.equal(protoRes.reason, 'unsafe_json_payload');

    const deepBody = `${'{"a":'.repeat(70)}1${'}'.repeat(70)}`;
    const signedDeep = webhook.signWebhook({
      secret: 'whsec_deep',
      timestamp: 1700000000,
      rawBody: deepBody,
    });
    const deepRes = webhook.verifyAndInspectWebhook({
      secret: 'whsec_deep',
      signatureHeader: signedDeep.header,
      rawBody: deepBody,
      nowSeconds: 1700000000,
    });
    assert.equal(deepRes.ok, false);
    assert.equal(deepRes.stage, 'payload');
    assert.equal(deepRes.reason, 'invalid_json');

    // Whitespace-only and control-character event_id / event_type are rejected
    const badEnvelopes = [
      '{"event_id":"   ","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
      '{"event_id":"evt_1","event_type":"\\t\\n","version":1,"occurred_at":1700000000,"data":{}}',
      '{"event_id":"evt_1\\ninjected","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
      '{"event_id":"evt_1","event_type":"invoice.paid\\u0000","version":1,"occurred_at":1700000000,"data":{}}',
    ];
    for (const badBody of badEnvelopes) {
      const signedBad = webhook.signWebhook({
        secret: 'whsec_ctrl',
        timestamp: 1700000000,
        rawBody: badBody,
      });
      const res = webhook.verifyAndInspectWebhook({
        secret: 'whsec_ctrl',
        signatureHeader: signedBad.header,
        rawBody: badBody,
        nowSeconds: 1700000000,
      });
      assert.equal(res.ok, false);
      assert.equal(res.stage, 'payload');
      assert.equal(res.reason, 'validation_error');
    }
  });
});

describe('Redaction Before Truncation & ProblemDetails', () => {
  it('redacts secrets BEFORE truncating without splitting [REDACTED] or UTF-16 surrogate pairs', () => {
    const syntheticToken = ['whsec', 'boundary99'].join('_');
    const prefix = 'A'.repeat(32);
    const input = `${prefix} ${syntheticToken} trailing text`;
    const result = redact.redactAndTruncate(input, 40, [syntheticToken]);

    assert.equal(result.length <= 40, true);
    assert.equal(result.includes('boundary'), false);
    assert.equal(result.includes('whsec_'), false);
    assert.equal(result.includes('[RED'), false);
    assert.equal(result, `${prefix} ...`);
    assert.equal(result.isWellFormed(), true);

    // When [REDACTED] begins at index 0 and does not fit inside limit, never emit partial "[RED..."
    const leadingSecret = redact.redactAndTruncate(`${syntheticToken} trailing`, 8, [syntheticToken]);
    assert.equal(leadingSecret, '...');
    assert.equal(leadingSecret.includes('[RED'), false);
    assert.equal(leadingSecret.isWellFormed(), true);

    // When [REDACTED] fits completely before the truncation cut, keep it intact
    const intact = redact.redactAndTruncate(`ok ${syntheticToken} trailing text`, 16, [syntheticToken]);
    assert.equal(intact, 'ok [REDACTED]...');
    assert.equal(intact.isWellFormed(), true);

    // UTF-16 surrogate pair boundary (emoji at cut boundary must back off and remain well-formed)
    const emojiText = `${'A'.repeat(10)}🔒${'B'.repeat(10)}`;
    const emojiTruncated = redact.redactAndTruncate(emojiText, 14);
    assert.equal(emojiTruncated.length <= 14, true);
    assert.equal(emojiTruncated.isWellFormed(), true);
    assert.equal(emojiTruncated, `${'A'.repeat(10)}...`);

    const leadingEmoji = redact.redactAndTruncate(`😀${'B'.repeat(10)}`, 4);
    assert.equal(leadingEmoji, '...');
    assert.equal(leadingEmoji.isWellFormed(), true);
  });

  it('redacts raw, Unicode-escaped, percent-encoded, Authorization, and v1= tokens safely', () => {
    const shortSk = ['sk', 'live', 'demo1'].join('_');
    const shortPk = ['pk', 'test', 'demo1'].join('_');
    const escaped = `\\u0073k_live_demo1`;
    const pct = encodeURIComponent('whsec_tok/123');
    const auth = `Authorization: HMAC-SHA256 ${shortPk}:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=`;
    const sig = `t=1700000000,v1=${'a'.repeat(64)}`;
    const text = `İ ${shortSk} | ${escaped} | ${pct} | ${auth} | ${sig}\r\ninjected`;

    const cleaned = redact.scrubControlChars(redact.redactSecrets(text, ['whsec_tok/123']));
    assert.equal(cleaned.includes('demo1'), false);
    assert.equal(cleaned.includes('tok'), false);
    assert.equal(cleaned.includes('AS+pbf8'), false);
    assert.equal(cleaned.includes('a'.repeat(32)), false);
    assert.equal(/[\r\n]/.test(cleaned), false);
    assert.equal(cleaned.includes('[REDACTED]'), true);
  });

  it('redacts secrets inside ProblemDetails and PaymosApiError inspect/toJSON output', () => {
    const leaked = ['sk', 'test', 'leak9'].join('_');
    const err = new problem.PaymosApiError(
      401,
      JSON.stringify({
        type: 'https://paymos.io/docs/errors/codes#authentication',
        title: 'Unauthorized',
        status: 401,
        detail: `Rejected credential ${leaked} in header`,
        code: 'authentication',
      }),
      { Authorization: `HMAC-SHA256 pk_test_1:sig`, 'X-Request-Id': 'req_1' },
      { secrets: [leaked] }
    );

    assert.equal(err.message.includes('leak9'), false);
    assert.equal(err.problem.detail.includes('leak9'), false);
    assert.equal(err.headers.Authorization, '[REDACTED]');
    assert.equal(err.headers['X-Request-Id'], 'req_1');
    assert.equal(JSON.stringify(err.toJSON()).includes('leak9'), false);
    assert.equal(util.inspect(err).includes('leak9'), false);

    // Out-of-range HTTP statuses are ignored while valid 100..599 statuses are preserved
    const outOfRange = problem.parseProblemDetails(
      JSON.stringify({ status: 99, detail: 'Too low', code: 'bad' })
    );
    assert.equal(outOfRange.status, undefined);
    const tooHigh = problem.parseProblemDetails(
      JSON.stringify({ status: 600, detail: 'Too high', code: 'bad' })
    );
    assert.equal(tooHigh.status, undefined);
    const validBoundaryLow = problem.parseProblemDetails(
      JSON.stringify({ status: 100, detail: 'Continue' })
    );
    assert.equal(validBoundaryLow.status, 100);
    const validBoundaryHigh = problem.parseProblemDetails(
      JSON.stringify({ status: 599, detail: 'Edge' })
    );
    assert.equal(validBoundaryHigh.status, 599);
  });
});
