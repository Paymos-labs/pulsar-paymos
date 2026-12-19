import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { createRequire } from 'node:module';
import { describe, it } from 'node:test';

const require = createRequire(import.meta.url);
const { core } = require('../lib/main.js');
const { client, problem } = core;

function createMockHttps(handler) {
  const captured = [];
  const httpsModule = {
    request(options, callback) {
      captured.push(options);
      const req = new EventEmitter();
      req.destroyed = false;
      req.destroy = () => {
        req.destroyed = true;
      };
      req.end = () => {
        queueMicrotask(() => handler(req, callback, options));
      };
      return req;
    },
  };
  return { httpsModule, captured };
}

function createMockResponse({ statusCode = 200, headers = {}, chunks = [] }) {
  const res = new EventEmitter();
  res.statusCode = statusCode;
  res.headers = headers;
  res.complete = false;
  res.destroyed = false;
  res.destroy = () => {
    res.destroyed = true;
  };
  res.emitChunks = () => {
    for (const chunk of chunks) {
      if (res.destroyed) return;
      res.emit('data', Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8'));
    }
    if (!res.destroyed) {
      res.complete = true;
      res.emit('end');
      res.emit('close');
    }
  };
  return res;
}

describe('Unauthenticated GET /v1/time Client', () => {
  it('calls https://api.paymos.io/v1/time with TLS 1.2+ and ZERO auth/timestamp headers', async () => {
    const { httpsModule, captured } = createMockHttps((_req, cb) => {
      const res = createMockResponse({
        statusCode: 200,
        headers: { 'content-type': 'application/json' },
        chunks: ['{"server_time":1700000010}'],
      });
      cb(res);
      res.emitChunks();
    });

    let ticks = 0;
    const result = await client.fetchServerTime({
      httpsModule,
      clock: () => (ticks++ === 0 ? 1_700_000_000_000 : 1_700_000_000_025),
    });

    assert.equal(captured.length, 1);
    const reqOpts = captured[0];
    assert.equal(reqOpts.protocol, 'https:');
    assert.equal(reqOpts.hostname, 'api.paymos.io');
    assert.equal(reqOpts.path, '/v1/time');
    assert.equal(reqOpts.method, 'GET');
    assert.equal(reqOpts.minVersion, 'TLSv1.2');
    assert.equal(reqOpts.rejectUnauthorized, true);

    const lowerHeaderKeys = Object.keys(reqOpts.headers).map((k) => k.toLowerCase());
    assert.equal(lowerHeaderKeys.includes('authorization'), false);
    assert.equal(lowerHeaderKeys.includes('x-request-timestamp'), false);
    assert.match(reqOpts.headers['User-Agent'], /^paymos-/);

    assert.equal(result.url, 'https://api.paymos.io/v1/time');
    assert.equal(result.serverTime, 1700000010);
    assert.equal(result.localTime, 1700000000);
    assert.equal(result.offsetSeconds, -10);
    assert.equal(result.skewSeconds, 10);
    assert.equal(result.latencyMs, 25);
    assert.equal(result.serverIso, '2023-11-14T22:13:30.000Z');
  });

  it('enforces strict server_time int64 bounds and canonical unsigned integer JSON tokens', () => {
    assert.equal(client.parseServerTimePayload('{"server_time":1}'), 1);
    assert.equal(client.parseServerTimePayload('{"server_time":1700000000}'), 1700000000);
    assert.equal(client.parseServerTimePayload('{"server_time":253402300799}'), 253402300799);
    assert.equal(
      client.parseServerTimePayload('{"note":"\\"server_time\\": 99999999999999","server_time":1700000000}'),
      1700000000
    );

    const invalidPayloads = [
      '{"server_time":0}',
      '{"server_time":-1}',
      '{"server_time":-9223372036854775808}',
      '{"server_time":1700000000.5}',
      '{"server_time":1700000000.0}',
      '{"server_time":1.7e9}',
      '{"server_time":"1700000000"}',
      '{"server_time":1700000000000}',
      '{"server_time":253402300800}',
      '{"server_time":9007199254740992}',
      '{"server_time":9223372036854775808}',
      '{"server_time":null}',
      '{"server_time":true}',
      '{"unix_time":1700000000}',
      '{"server_time":1700000000,"__proto__":{"x":1}}',
      '[]',
      'not-json',
    ];

    for (const bad of invalidPayloads) {
      assert.throws(
        () => client.parseServerTimePayload(bad),
        problem.PaymosTransportError,
        `Expected rejection for ${bad}`
      );
    }
  });

  it('refuses 3xx redirects, enforces byte limits, handles RFC 9457 errors, and times out', async () => {
    // 302 redirect refused
    const redirectMock = createMockHttps((_req, cb) => {
      const res = createMockResponse({
        statusCode: 302,
        headers: { location: 'https://evil.example/v1/time' },
      });
      cb(res);
    });
    await assert.rejects(
      () => client.fetchServerTime({ httpsModule: redirectMock.httpsModule }),
      (err) => err instanceof problem.PaymosTransportError && err.code === 'redirect_refused'
    );

    // Oversized body refused during streaming
    const bigMock = createMockHttps((_req, cb) => {
      const res = createMockResponse({
        statusCode: 200,
        chunks: ['x'.repeat(200)],
      });
      cb(res);
      res.emitChunks();
    });
    await assert.rejects(
      () =>
        client.fetchServerTime({
          httpsModule: bigMock.httpsModule,
          maxResponseBytes: 64,
        }),
      (err) => err instanceof problem.PaymosTransportError && err.code === 'response_too_large'
    );

    // HTTP 503 RFC 9457 ProblemDetails
    const errorMock = createMockHttps((_req, cb) => {
      const res = createMockResponse({
        statusCode: 503,
        headers: { 'content-type': 'application/problem+json' },
        chunks: [
          JSON.stringify({
            type: 'https://paymos.io/docs/errors/codes#unavailable',
            title: 'Service Unavailable',
            status: 503,
            detail: 'Temporarily unavailable.',
            code: 'unavailable',
          }),
        ],
      });
      cb(res);
      res.emitChunks();
    });
    await assert.rejects(
      () => client.fetchServerTime({ httpsModule: errorMock.httpsModule }),
      (err) =>
        err instanceof problem.PaymosApiError &&
        err.status === 503 &&
        err.code === 'unavailable' &&
        err.problem.detail === 'Temporarily unavailable.'
    );

    // Timeout (keep mock event loop alive while unref'd request timer fires on Node 20/22)
    const hangMock = createMockHttps(() => {
      // Never responds
    });
    const keepAlive = setTimeout(() => {}, 2500);
    try {
      await assert.rejects(
        () =>
          client.fetchServerTime({
            httpsModule: hangMock.httpsModule,
            timeoutMs: 1000,
          }),
        (err) => err instanceof problem.PaymosTransportError && err.code === 'timeout'
      );
    } finally {
      clearTimeout(keepAlive);
    }

    // Premature response abort event
    const abortedMock = createMockHttps((_req, cb) => {
      const res = createMockResponse({ statusCode: 200 });
      cb(res);
      res.emit('data', Buffer.from('{"server_time":170', 'utf8'));
      res.emit('aborted');
    });
    await assert.rejects(
      () => client.fetchServerTime({ httpsModule: abortedMock.httpsModule }),
      (err) => err instanceof problem.PaymosTransportError && err.code === 'network_error'
    );

    // Premature response close with complete === false (no 'end')
    const prematureCloseMock = createMockHttps((_req, cb) => {
      const res = createMockResponse({ statusCode: 200 });
      cb(res);
      res.emit('data', Buffer.from('{"server_time":170', 'utf8'));
      res.complete = false;
      res.emit('close');
    });
    await assert.rejects(
      () => client.fetchServerTime({ httpsModule: prematureCloseMock.httpsModule }),
      (err) => err instanceof problem.PaymosTransportError && err.code === 'network_error'
    );

    // Cancellation via signal
    let destroyedReq = null;
    const cancelListeners = new Set();
    const cancelSignal = {
      aborted: false,
      addEventListener(type, fn) {
        if (type === 'abort') cancelListeners.add(fn);
      },
      removeEventListener(type, fn) {
        if (type === 'abort') cancelListeners.delete(fn);
      },
      abort() {
        this.aborted = true;
        for (const fn of [...cancelListeners]) fn();
      },
    };
    const cancelMock = createMockHttps((req) => {
      destroyedReq = req;
      cancelSignal.abort();
    });
    await assert.rejects(
      () => client.fetchServerTime({ httpsModule: cancelMock.httpsModule, signal: cancelSignal }),
      (err) => err instanceof problem.PaymosTransportError && err.code === 'aborted'
    );
    assert.equal(destroyedReq.destroyed, true);
  });

  it('rejects non-HTTPS, loopback, private IP, octal/hex IPv4, userinfo, and path base URLs', () => {
    assert.equal(client.validateApiBaseUrl('https://api.paymos.io').origin, 'https://api.paymos.io');

    const badOrigins = [
      'http://api.paymos.io',
      'https://localhost',
      'https://127.0.0.1',
      'https://10.0.0.1',
      'https://169.254.169.254',
      'https://012.0.0.1',
      'https://172.037.0.1',
      'https://198.022.0.1',
      'https://0177.0.0.1',
      'https://010.010.010.010',
      'https://0x7f.0.0.1',
      'https://2130706433',
      'https://127.1',
      'https://user@api.paymos.io',
      'https://api.paymos.io/v1',
      'https://api.paymos.io/?a=1',
      'https://api.paymos.io/#frag',
      'https://api.paymos.io.',
      'https://metadata.google.internal',
    ];
    for (const bad of badOrigins) {
      assert.throws(() => client.validateApiBaseUrl(bad), problem.PaymosValidationError, bad);
    }
  });
});
