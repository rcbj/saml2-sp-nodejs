// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The iya JOSE provider: this library's own node:crypto signature checks, moved here unchanged from
// src/ssf/jws.ts, for the JWS algorithms no released jose supports (src/crypto/algorithms.ts): ES256K
// (RFC 8812), EdDSA on Ed448 (RFC 8037), ML-DSA-44/65/87 (FIPS 204; jose verifies it through Node's
// WebCrypto ML-DSA, which Node still marks experimental), SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s (FIPS 205), and the
// composite ML-DSA algorithms of draft-ietf-jose-pq-composite-sigs (-07, and the two -03 kept:
// ML-DSA-65-Ed25519 and ML-DSA-87-Ed448), in both the -07 (0x04 point, DER signature) and -03 (x || y,
// r || s) ECDSA forms. The key has already been chosen and judged fit by src/ssf/jws.ts.

import { createPublicKey, verify, type KeyObject } from 'node:crypto';
import type { Jwk, Pq, Spec, Trad } from '../ssf/jws.ts';
import { b64url } from '../ssf/base64url.ts';
import type { JoseProvider, JwsCheck } from './providers.ts';

// DER, enough to wrap a raw public key in a SubjectPublicKeyInfo.
function derLength(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag: number, body: Buffer): Buffer => Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
function derOid(dotted: string): Buffer {
  const arcs = dotted.split('.').map(Number);
  const out: number[] = [arcs[0]! * 40 + arcs[1]!];
  for (const arc of arcs.slice(2)) {
    const chunk: number[] = [arc & 0x7f];
    for (let v = Math.floor(arc / 128); v > 0; v = Math.floor(v / 128)) chunk.unshift(0x80 | (v & 0x7f));
    out.push(...chunk);
  }
  return tlv(0x06, Buffer.from(out));
}

/** A raw FIPS 204 / FIPS 205 public key as a key object (SPKI, parameters absent: RFC 9881, RFC 9909). */
function pqKey(pq: Pq, raw: Buffer): KeyObject {
  const spki = tlv(0x30, Buffer.concat([tlv(0x30, derOid(pq.oid)), tlv(0x03, Buffer.concat([Buffer.from([0]), raw]))]));
  const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== pq.type) throw new Error(`the key is ${key.asymmetricKeyType}, not ${pq.type}`);
  return key;
}

function jwkKey(jwk: Record<string, unknown>): KeyObject {
  return createPublicKey({ key: jwk as never, format: 'jwk' });
}

/** The traditional half of a composite key: -07 `0x04 || x || y` or -03 `x || y` for ECDSA, RFC 8032 for EdDSA. */
function tradKey(trad: Trad, raw: Buffer): KeyObject {
  if (trad.kind === 'ed') return jwkKey({ kty: 'OKP', crv: trad.crv, x: raw.toString('base64url') });
  const point = raw.length === 2 * trad.size + 1 && raw[0] === 0x04 ? raw.subarray(1) : raw;
  return jwkKey({
    kty: 'EC',
    crv: trad.crv,
    x: point.subarray(0, trad.size).toString('base64url'),
    y: point.subarray(trad.size).toString('base64url'),
  });
}

/** Verifies `sig` over `data` with one key. False on a wrong signature; throws when the key is unusable. */
function verifyWith(spec: Spec, jwk: Jwk, data: Buffer, sig: Buffer): boolean {
  switch (spec.family) {
    case 'rsa':
      // No RSA algorithm is routed here (jose verifies them all).
      throw new Error('RSA is not verified by this provider');
    case 'ec': {
      if (sig.length !== 2 * spec.size) return false;
      return verify(spec.hash, data, { key: jwkKey(jwk), dsaEncoding: 'ieee-p1363' }, sig);
    }
    case 'eddsa': {
      // The key's crv decides the curve (RFC 8037): PureEdDSA, Ed448 with an empty context.
      const key = jwkKey(jwk);
      const crv = String(jwk.crv);
      if (key.asymmetricKeyType !== crv.toLowerCase()) throw new Error(`the key is ${key.asymmetricKeyType}, not ${crv}`);
      if (sig.length !== (crv === 'Ed448' ? 114 : 64)) return false;
      return verify(null, data, key, sig);
    }
    case 'pq': {
      const pub = b64url(String(jwk.pub), 'key');
      if (pub.length !== spec.pub) throw new Error(`the public key is ${pub.length} octets, not ${spec.pub}`);
      if (sig.length !== spec.sig) return false;
      // Pure ML-DSA / SLH-DSA with an empty context.
      return verify(null, data, pqKey(spec, pub), sig);
    }
    case 'composite': return verifyComposite(spec, jwk, data, sig);
  }
}

const COMPOSITE_PREFIX = Buffer.from('CompositeAlgorithmSignatures2025', 'ascii');

/** M' = Prefix || Label || len(ctx) = 0x00 || PH(M) (draft-ietf-jose-pq-composite-sigs, RFC 10073). */
export function compositeMessageFor(spec: Extract<Spec, { family: 'composite' }>, message: Buffer): Buffer {
  return Buffer.concat([COMPOSITE_PREFIX, Buffer.from(spec.label, 'ascii'), Buffer.from([0]), spec.prehash(message)]);
}

function verifyComposite(spec: Extract<Spec, { family: 'composite' }>, jwk: Jwk, data: Buffer, sig: Buffer): boolean {
  const pub = b64url(String(jwk.pub), 'key');
  const { ml, trad } = spec;
  const tradPub = pub.length - ml.pub;
  const pubOk = trad.kind === 'ed' ? tradPub === trad.pub : tradPub === 2 * trad.size || (tradPub === 2 * trad.size + 1 && pub[ml.pub] === 0x04);
  if (!pubOk) throw new Error(`the composite public key is ${pub.length} octets, which does not fit ${ml.type} and ${trad.crv}`);
  const tradSig = sig.length - ml.sig;
  if (trad.kind === 'ed' ? tradSig !== trad.sig : tradSig < 8 || tradSig > 2 * trad.size + 8) return false;
  const label = Buffer.from(spec.label, 'ascii');
  const message = compositeMessageFor(spec, data);
  // The ML-DSA half: pure ML-DSA over M' with the Label as the FIPS 204 context string.
  const mlOk = verify(null, message, { key: pqKey(ml, pub.subarray(0, ml.pub)), context: label } as never, sig.subarray(0, ml.sig));
  const key = tradKey(trad, pub.subarray(ml.pub));
  const second = sig.subarray(ml.sig);
  let tradOk: boolean;
  if (trad.kind === 'ed') {
    tradOk = verify(null, message, key, second);
  } else {
    // -07: DER Ecdsa-Sig-Value; -03: r || s of exactly twice the field size.
    tradOk = derVerify(trad.hash, message, key, second) || (second.length === 2 * trad.size && verify(trad.hash, message, { key, dsaEncoding: 'ieee-p1363' }, second));
  }
  // Both halves must verify.
  return mlOk && tradOk;
}

function derVerify(hash: string, message: Buffer, key: KeyObject, sig: Buffer): boolean {
  if (sig[0] !== 0x30) return false;
  try {
    return verify(hash, message, { key, dsaEncoding: 'der' }, sig);
  } catch {
    return false;
  }
}

export const iyaJose: JoseProvider = Object.freeze({
  verify: async (check: JwsCheck): Promise<boolean> => verifyWith(check.spec, check.jwk, check.data, check.signature),
});

