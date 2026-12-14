// Every signature algorithm iya-sts can put on a Security Event Token, from the interop vectors in
// test/fixtures/sig-interop (made by iya-sts's signer; see the README there). Each valid vector must
// verify and each invalid one must be refused, both through verifyCompactJws and through the
// receiver's own poll against a stub transmitter that serves the vector's keys. Every algorithm on
// SUPPORTED_JWS_ALGS must have a passing vector.

import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import { SamlError, SignalsReceiver } from '../src/index.ts';
import { compositeMessage, SUPPORTED_JWS_ALGS, verifyCompactJws, type Jwk } from '../src/ssf/jws.ts';

interface Vector {
  file: string;
  alg: string;
  variant: string | null;
  token: string;
  jwks: { keys: Jwk[] };
  payload: Record<string, unknown>;
  expect: 'valid' | 'invalid';
  composite?: { message_representative_hex: string };
}

const dir = new URL('./fixtures/sig-interop/', import.meta.url);
const index = JSON.parse(readFileSync(new URL('index.json', dir), 'utf8')) as { vectors: { file: string; kind: string }[] };
const vectors: Vector[] = index.vectors
  .filter((entry) => entry.kind === 'jws')
  .map((entry) => ({ ...JSON.parse(readFileSync(new URL(entry.file, dir), 'utf8')), file: entry.file }) as Vector);
const HMAC = /^HS(256|384|512)$/;
const signed = vectors.filter((v) => !HMAC.test(v.alg));

const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');

/** A token under one of the RFC 9864 names iya-sts never emits in JOSE: signed here, for `Ed25519`. */
function localEd25519(): { token: string; keys: Jwk[] } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const input = `${b64({ alg: 'Ed25519', kid: 'local-ed25519', typ: 'secevent+jwt' })}.${b64({ a: 1 })}`;
  return {
    token: `${input}.${sign(null, Buffer.from(input), privateKey).toString('base64url')}`,
    keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'local-ed25519', use: 'sig' } as Jwk],
  };
}

describe('iya-sts signature interop vectors (JWS)', () => {
  it('has vectors for both forms of every ECDSA composite and both EdDSA curves', () => {
    assert.ok(vectors.length >= 140, `${vectors.length} JWS vectors`);
    for (const name of ['EdDSA-ed25519.json', 'EdDSA-ed448.json', 'ML-DSA-65-ES384-draft03.json', 'ML-DSA-65-ES384-draft07.json']) {
      assert.ok(vectors.some((v) => v.file.endsWith(`/${name}`)), name);
    }
  });

  for (const v of signed) {
    it(`${v.file}: ${v.expect}`, () => {
      if (v.expect === 'valid') {
        assert.deepEqual(verifyCompactJws(v.token, v.jwks.keys).payload, v.payload);
      } else {
        assert.throws(() => verifyCompactJws(v.token, v.jwks.keys), (err: unknown) => err instanceof SamlError && err.code === 'signature');
      }
    });
  }

  it('builds the composite message representative M\' iya-sts signed', () => {
    const composites = vectors.filter((v) => v.expect === 'valid' && v.composite);
    assert.equal(composites.length, 11);
    for (const v of composites) {
      const [h, p] = v.token.split('.');
      assert.equal(compositeMessage(v.alg, Buffer.from(`${h}.${p}`, 'ascii')).toString('hex'), v.composite!.message_representative_hex.toLowerCase(), v.file);
    }
  });

  it('refuses the HMAC algorithms: a transmitter signs with its private key', () => {
    for (const v of vectors.filter((x) => HMAC.test(x.alg))) {
      assert.throws(() => verifyCompactJws(v.token, v.jwks.keys), /does not verify/);
    }
  });

  it('runs the curve the key names for EdDSA, and only that curve', () => {
    const ed448 = vectors.find((v) => v.file.endsWith('/EdDSA-ed448.json'))!;
    const ed25519 = vectors.find((v) => v.file.endsWith('/EdDSA-ed25519.json'))!;
    // The Ed448 token against an Ed25519 key under its kid, and the other way round.
    const kid448 = ed448.jwks.keys[0]!.kid;
    const kid25519 = ed25519.jwks.keys[0]!.kid;
    assert.throws(() => verifyCompactJws(ed448.token, [{ ...ed25519.jwks.keys[0]!, kid: kid448 }]), /does not verify/);
    assert.throws(() => verifyCompactJws(ed25519.token, [{ ...ed448.jwks.keys[0]!, kid: kid25519 }]), /does not verify/);
    // A key whose crv is not an EdDSA curve is not a candidate.
    assert.throws(() => verifyCompactJws(ed25519.token, [{ ...ed25519.jwks.keys[0]!, crv: 'X25519' }]), /no OKP signing key/);
    // `Ed25519` (RFC 9864) names one curve: an Ed448 key is not used for it.
    const local = localEd25519();
    assert.deepEqual(verifyCompactJws(local.token, local.keys).payload, { a: 1 });
    const [h, p, s] = local.token.split('.');
    const header = b64({ alg: 'Ed25519', kid: kid448, typ: 'secevent+jwt' });
    assert.throws(() => verifyCompactJws(`${header}.${p}.${s}`, ed448.jwks.keys), /no OKP signing key/);
    assert.ok(h);
  });

  it('refuses an AKP key bound to another algorithm, and an EC key on another curve', () => {
    const ml = vectors.find((v) => v.file.endsWith('/ML-DSA-44.json'))!;
    assert.throws(() => verifyCompactJws(ml.token, ml.jwks.keys.map((k) => ({ ...k, alg: 'ML-DSA-65' }))), /no AKP signing key/);
    const { alg: _alg, ...unbound } = ml.jwks.keys[0]!;
    assert.throws(() => verifyCompactJws(ml.token, [unbound as Jwk]), /no AKP signing key/);
    const k1 = vectors.find((v) => v.file.endsWith('/ES256K.json'))!;
    assert.throws(() => verifyCompactJws(k1.token, k1.jwks.keys.map((k) => ({ ...k, crv: 'P-256' }))), /no EC signing key/);
  });

  it('refuses non-canonical base64url in the signature', () => {
    const v = vectors.find((x) => x.file.endsWith('/EdDSA-ed25519.json'))!;
    // 64 octets end in 2 unused bits: a different last character with the same decoded octets.
    const [h, p, s] = v.token.split('.') as [string, string, string];
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const last = alphabet.indexOf(s.at(-1)!);
    const twisted = `${s.slice(0, -1)}${alphabet[last ^ 1]}`;
    assert.throws(() => verifyCompactJws(`${h}.${p}.${twisted}`, v.jwks.keys), /not canonical base64url/);
    assert.throws(() => verifyCompactJws(`${h}.${p}.${s}=`, v.jwks.keys), /not base64url/);
  });

  it('lists no algorithm the vectors do not prove', () => {
    const proven = new Set<string>();
    for (const v of signed.filter((x) => x.expect === 'valid')) {
      try {
        verifyCompactJws(v.token, v.jwks.keys);
        proven.add(v.alg);
      } catch { /* reported by the per-vector test */ }
    }
    const local = localEd25519();
    if (verifyCompactJws(local.token, local.keys)) proven.add('Ed25519');
    assert.deepEqual(SUPPORTED_JWS_ALGS.filter((alg) => !proven.has(alg)), []);
    // And every asymmetric algorithm iya-sts signs a SET with is on the list (the engines floor, Node.js 24.22.1, has them all).
    assert.deepEqual([...new Set(signed.map((v) => v.alg))].filter((alg) => !SUPPORTED_JWS_ALGS.includes(alg)), []);
  });
});

describe('iya-sts signature interop vectors through the SET receiver', { concurrency: 1 }, () => {
  const issuer = 'https://sts.example.test/realms/interop';
  const audience = 'https://receiver.example.test/ssf';
  let keys: Jwk[] = [];
  let pending: Record<string, string> = {};
  const acked: string[] = [];
  const errs: Record<string, { err: string; description: string }> = {};
  let server: http.Server;
  let base = '';

  before(async () => {
    server = http.createServer((req, res) => {
      let text = '';
      req.on('data', (chunk) => { text += chunk; });
      req.on('end', () => {
        const out = (status: number, body?: unknown) => {
          res.writeHead(status, { 'content-type': 'application/json' });
          res.end(body === undefined ? '' : JSON.stringify(body));
        };
        const path = new URL(req.url ?? '/', base).pathname;
        if (path === '/.well-known/ssf-configuration') {
          return out(200, { issuer, jwks_uri: `${base}/jwks`, configuration_endpoint: `${base}/stream`, delivery_methods_supported: ['urn:ietf:rfc:8936'] });
        }
        if (path === '/jwks') return out(200, { keys });
        if (path === '/stream' && req.method === 'GET') return out(200, []);
        if (path === '/stream') {
          const body = JSON.parse(text) as { events_requested: string[] };
          return out(201, { stream_id: 's1', iss: issuer, aud: audience, delivery: { method: 'urn:ietf:rfc:8936', endpoint_url: `${base}/poll` }, events_requested: body.events_requested, events_delivered: body.events_requested });
        }
        if (path === '/poll') {
          const body = JSON.parse(text || '{}') as { ack?: string[]; setErrs?: typeof errs };
          acked.push(...(body.ack ?? []));
          Object.assign(errs, body.setErrs ?? {});
          const sets = pending;
          pending = {};
          return out(200, { sets, moreAvailable: false });
        }
        return out(404, {});
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  after(async () => { await new Promise((resolve) => server.close(resolve)); });

  it('accepts every valid vector and refuses every invalid one with invalid_key', async () => {
    for (const [n, v] of signed.entries()) {
      // A receiver of its own for each vector: one that still held another vector's keys under the
      // same kid would verify a --wrong-key token with them.
      keys = v.jwks.keys;
      const receiver = new SignalsReceiver({
        transmitter: base,
        onEndSessions: () => {},
        pollIntervalMs: 60_000,
        log: { info() {}, warn() {}, error() {} },
      });
      await receiver.start();
      receiver.stop();
      const jti = String(v.payload.jti ?? `n${n}`);
      delete errs[jti];
      acked.splice(0);
      pending = { [jti]: v.token };
      await receiver.pollOnce();
      await receiver.pollOnce();
      receiver.stop();
      if (v.expect === 'valid') assert.ok(acked.includes(jti), `${v.file} was not acknowledged: ${errs[jti]?.description}`);
      else assert.equal(errs[jti]?.err, 'invalid_key', `${v.file}: ${JSON.stringify(errs[jti])}`);
    }
  });
});
