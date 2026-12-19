import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const { core } = require('../lib/main.js');
const { signer, webhook, problem } = core;

const contract = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'fixtures', 'contract.json'), 'utf8')
);

function getNestedValue(obj, segments) {
  return segments.reduce((acc, key) => (acc == null ? undefined : acc[key]), obj);
}

describe('Paymos Cross-SDK Conformance Vectors (20/20)', () => {
  it('vector 1/20: post_signing matches contract.json exactly', () => {
    const vec = contract.vectors.post_signing;
    const res = signer.signRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });

    assert.equal(res.bodyHash, vec.body_sha256);
    assert.equal(res.signature, 'AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=');
    assert.equal(res.signature, vec.signature);
    assert.equal(res.authorization, vec.authorization);
    assert.equal(
      res.headers.Authorization,
      'HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak='
    );
    assert.equal(res.headers['X-Request-Timestamp'], '1700000000');
  });

  it('vector 2/20: post_empty_body_signing uses empty string body_hash', () => {
    const vec = contract.vectors.post_empty_body_signing;
    const res = signer.signRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: vec.query,
      body: vec.body,
    });

    assert.equal(res.bodyHash, '');
    assert.equal(res.bodyHash, vec.body_sha256);
    assert.equal(res.signature, '3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=');
    assert.equal(res.signature, vec.signature);
    assert.equal(res.authorization, vec.authorization);
  });

  it('vector 3/20: get_query_signing builds RFC 3986 sorted query and matches signature', () => {
    const vec = contract.vectors.get_query_signing;
    const builtQuery = signer.buildCanonicalQuery({
      status: ['paid_over', 'paid'],
      project_id: 'prj/a',
      limit: 50,
    });
    assert.equal(builtQuery, vec.query);

    const res = signer.signRequest({
      apiKey: vec.api_key,
      apiSecret: vec.api_secret,
      timestamp: vec.timestamp,
      method: vec.method,
      path: vec.path,
      query: builtQuery,
      body: vec.body,
    });

    assert.equal(res.bodyHash, '');
    assert.equal(res.signature, 'O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=');
    assert.equal(res.signature, vec.signature);
  });

  it('vector 4/20: webhook dual-v1 rotation and replay window boundary checks', () => {
    const vec = contract.vectors.webhook;
    const computedHex = webhook.computeWebhookSignatureHex(
      vec.secret,
      vec.timestamp,
      vec.raw_body
    );
    assert.equal(
      computedHex,
      '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b'
    );
    assert.equal(computedHex, vec.signature);

    const inspected = webhook.verifyAndInspectWebhook({
      secret: vec.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body,
      nowSeconds: vec.now,
      toleranceSeconds: vec.tolerance_seconds,
    });
    assert.equal(inspected.ok, true);
    assert.equal(inspected.verification.timestamp, vec.timestamp);
    assert.equal(inspected.verification.matchedSecretIndex, 0);
    assert.equal(inspected.verification.matchedSignatureIndex, 1);
    assert.equal(inspected.verification.signatureCount, 2);
    assert.equal(inspected.eventId, 'evt_123');
    assert.equal(inspected.eventType, 'invoice.paid');
    assert.equal(inspected.knownEventType, true);

    assert.equal(
      webhook.verifyWebhookSignature({
        secret: vec.secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        nowSeconds: vec.now + 300,
        toleranceSeconds: 300,
      }).valid,
      true
    );
    assert.equal(
      webhook.verifyWebhookSignature({
        secret: vec.secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        nowSeconds: vec.now - 300,
        toleranceSeconds: 300,
      }).valid,
      true
    );
    assert.equal(
      webhook.verifyWebhookSignature({
        secret: vec.secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        nowSeconds: vec.now + 301,
        toleranceSeconds: 300,
      }).reason,
      'timestamp_skew'
    );
    assert.equal(
      webhook.verifyWebhookSignature({
        secret: vec.secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        nowSeconds: vec.now - 301,
        toleranceSeconds: 300,
      }).reason,
      'timestamp_skew'
    );
    assert.equal(
      webhook.verifyWebhookSignature({
        secret: vec.secret,
        signatureHeader: vec.header,
        rawBody: `${vec.raw_body} `,
        nowSeconds: vec.now,
        toleranceSeconds: 300,
      }).reason,
      'signature_mismatch'
    );
    assert.equal(
      webhook.verifyWebhookSignature({
        secret: 'whsec_wrong_secret',
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        nowSeconds: vec.now,
        toleranceSeconds: 300,
      }).reason,
      'signature_mismatch'
    );
  });

  describe('vectors 5-20/20: all 16 TON webhook conformance vectors', () => {
    const tonSuite = contract.vectors.ton_webhooks;

    it('contains exactly 16 TON webhook vectors (20 total with request + base webhook)', () => {
      assert.equal(tonSuite.vectors.length, 16);
    });

    for (const vec of tonSuite.vectors) {
      it(`verifies TON vector "${vec.name}" (${vec.event_type} v${vec.version})`, () => {
        const res = webhook.verifyAndInspectWebhook({
          secret: tonSuite.secret,
          signatureHeader: vec.header,
          rawBody: vec.raw_body,
          nowSeconds: tonSuite.now,
          toleranceSeconds: 300,
        });

        assert.equal(res.ok, true);
        assert.equal(res.eventId, vec.event_id);
        assert.equal(res.eventType, vec.event_type);
        assert.equal(res.knownEventType, true);
        assert.equal(res.version, vec.version);

        for (const assertion of vec.expect) {
          assert.deepEqual(getNestedValue(res.data, assertion.path), assertion.value);
        }
      });
    }
  });

  describe('RFC 9457 ProblemDetails vectors from contract.json', () => {
    it('parses flat conflict ProblemDetails accurately', () => {
      const flat = problem.parseProblemDetails(JSON.stringify(contract.vectors.problem_details.flat));
      assert.equal(flat.status, 409);
      assert.equal(flat.code, 'conflict');
      assert.equal(flat.field, 'client_request_id');
      assert.equal(flat.detail, 'Conflict.');
      assert.match(problem.formatProblemSummary(flat), /HTTP 409 \(conflict\).*client_request_id/);
    });

    it('parses multi-error validation ProblemDetails accurately', () => {
      const multi = problem.parseProblemDetails(
        JSON.stringify(contract.vectors.problem_details.multi)
      );
      assert.equal(multi.status, 400);
      assert.equal(multi.code, 'validation_failed');
      assert.equal(multi.errors.length, 1);
      assert.deepEqual(multi.errors[0], {
        code: 'field_required',
        field: 'address',
        message: 'Required.',
      });
      assert.match(
        problem.formatProblemSummary(multi),
        /HTTP 400 \(validation_failed\).*address: field_required/
      );
    });
  });
});
