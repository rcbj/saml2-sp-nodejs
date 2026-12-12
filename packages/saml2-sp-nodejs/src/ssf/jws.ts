// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Verifying a Security Event Token (RFC 8417, a JWT) against the transmitter's published keys, with
// node:crypto alone (OpenSSL 3.5 in Node 24.7 and later). The key is chosen by `kid` from the JWKS,
// never from the token, and the key's type must fit the algorithm: an EC key on another curve, an
// OKP key whose crv the algorithm does not use, or an AKP key bound to another algorithm is not a
// candidate. `none` and the HMAC algorithms are refused: a transmitter signs with its private key.
//
// Algorithms: RSA PKCS#1 v1.5 and PSS (RFC 7518), ECDSA on P-256/P-384/P-521 and secp256k1 (RFC 7518,
// RFC 8812), EdDSA on Ed25519 and Ed448 with the curve taken from the key (RFC 8037), ML-DSA (FIPS 204,
// RFC 9964 AKP keys), SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s (FIPS 205), and the composite ML-DSA
// algorithms of draft-ietf-jose-pq-composite-sigs (-07, and the two -03 kept: ML-DSA-65-Ed25519 and
// ML-DSA-87-Ed448), in both the -07 (0x04 point, DER signature) and -03 (x || y, r || s) ECDSA forms.

import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { SamlError } from '../errors.ts';

export interface Jwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  [member: string]: unknown;
}

const fail = (message: string, cause?: unknown): SamlError => new SamlError('signature', message, cause === undefined ? undefined : { cause });

type Spec =
  | { family: 'rsa'; hash: string; pss: boolean }
  | { family: 'ec'; hash: string; crv: string; size: number }
  | { family: 'eddsa'; curves: readonly string[] }
  | { family: 'pq'; type: string; oid: string; pub: number; sig: number }
  | { family: 'composite'; ml: Pq; label: string; prehash: (m: Buffer) => Buffer; trad: Trad };

interface Pq { type: string; oid: string; pub: number; sig: number }
type Trad = { kind: 'ec'; crv: string; hash: string; size: number } | { kind: 'ed'; crv: 'Ed25519' | 'Ed448'; pub: number; sig: number };

const ML_DSA_44: Pq = { type: 'ml-dsa-44', oid: '2.16.840.1.101.3.4.3.17', pub: 1312, sig: 2420 };
const ML_DSA_65: Pq = { type: 'ml-dsa-65', oid: '2.16.840.1.101.3.4.3.18', pub: 1952, sig: 3309 };
const ML_DSA_87: Pq = { type: 'ml-dsa-87', oid: '2.16.840.1.101.3.4.3.19', pub: 2592, sig: 4627 };
const SLH_SHA2: Pq = { type: 'slh-dsa-sha2-128s', oid: '2.16.840.1.101.3.4.3.20', pub: 32, sig: 7856 };
const SLH_SHAKE: Pq = { type: 'slh-dsa-shake-128s', oid: '2.16.840.1.101.3.4.3.26', pub: 32, sig: 7856 };

const P256: Trad = { kind: 'ec', crv: 'P-256', hash: 'sha256', size: 32 };
const P384: Trad = { kind: 'ec', crv: 'P-384', hash: 'sha384', size: 48 };
const ED25519: Trad = { kind: 'ed', crv: 'Ed25519', pub: 32, sig: 64 };
const ED448: Trad = { kind: 'ed', crv: 'Ed448', pub: 57, sig: 114 };

const sha256 = (m: Buffer) => createHash('sha256').update(m).digest();
const sha512 = (m: Buffer) => createHash('sha512').update(m).digest();
const shake256x64 = (m: Buffer) => createHash('shake256', { outputLength: 64 }).update(m).digest();

const composite = (ml: Pq, trad: Trad, label: string, prehash: (m: Buffer) => Buffer): Spec => ({ family: 'composite', ml, trad, label, prehash });

const ALGS: Record<string, Spec> = {
  RS256: { family: 'rsa', hash: 'sha256', pss: false },
  RS384: { family: 'rsa', hash: 'sha384', pss: false },
  RS512: { family: 'rsa', hash: 'sha512', pss: false },
  PS256: { family: 'rsa', hash: 'sha256', pss: true },
  PS384: { family: 'rsa', hash: 'sha384', pss: true },
  PS512: { family: 'rsa', hash: 'sha512', pss: true },
  ES256: { family: 'ec', hash: 'sha256', crv: 'P-256', size: 32 },
  ES384: { family: 'ec', hash: 'sha384', crv: 'P-384', size: 48 },
  ES512: { family: 'ec', hash: 'sha512', crv: 'P-521', size: 66 },
  ES256K: { family: 'ec', hash: 'sha256', crv: 'secp256k1', size: 32 },
  EdDSA: { family: 'eddsa', curves: ['Ed25519', 'Ed448'] },
  Ed25519: { family: 'eddsa', curves: ['Ed25519'] },
  'ML-DSA-44': { family: 'pq', ...ML_DSA_44 },
  'ML-DSA-65': { family: 'pq', ...ML_DSA_65 },
  'ML-DSA-87': { family: 'pq', ...ML_DSA_87 },
  'SLH-DSA-SHA2-128s': { family: 'pq', ...SLH_SHA2 },
  'SLH-DSA-SHAKE-128s': { family: 'pq', ...SLH_SHAKE },
  'ML-DSA-44-ES256': composite(ML_DSA_44, P256, 'COMPSIG-MLDSA44-ECDSA-P256-SHA256', sha256),
  'ML-DSA-65-ES256': composite(ML_DSA_65, P256, 'COMPSIG-MLDSA65-ECDSA-P256-SHA512', sha512),
  'ML-DSA-65-ES384': composite(ML_DSA_65, P384, 'COMPSIG-MLDSA65-ECDSA-P384-SHA512', sha512),
  'ML-DSA-87-ES384': composite(ML_DSA_87, P384, 'COMPSIG-MLDSA87-ECDSA-P384-SHA512', sha512),
  'ML-DSA-44-Ed25519': composite(ML_DSA_44, ED25519, 'COMPSIG-MLDSA44-Ed25519-SHA512', sha512),
  'ML-DSA-65-Ed25519': composite(ML_DSA_65, ED25519, 'COMPSIG-MLDSA65-Ed25519-SHA512', sha512),
  'ML-DSA-87-Ed448': composite(ML_DSA_87, ED448, 'COMPSIG-MLDSA87-Ed448-SHAKE256', shake256x64),
};


/** The `kty` an algorithm's key has. */
function ktyOf(spec: Spec): string {
  switch (spec.family) {
    case 'rsa': return 'RSA';
    case 'ec': return 'EC';
    case 'eddsa': return 'OKP';
    default: return 'AKP';
  }
}

/** Strict base64url (RFC 7515 section 2): no padding, nothing outside the alphabet, no stray trailing bits. */
const b64url = (value: string, what: string): Buffer => {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw fail(`the JWS ${what} is not base64url`);
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value) throw fail(`the JWS ${what} is not canonical base64url`);
  return bytes;
};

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

/** Whether the key could be one for this algorithm, before any cryptography. */
function fits(jwk: Jwk, alg: string, spec: Spec): boolean {
  if (jwk.kty !== ktyOf(spec)) return false;
  if (jwk.use && jwk.use !== 'sig') return false;
  if (jwk.alg && jwk.alg !== alg) return false;
  switch (spec.family) {
    case 'ec': return jwk.crv === spec.crv;
    case 'eddsa': return typeof jwk.crv === 'string' && spec.curves.includes(jwk.crv);
    // An AKP key is bound to one algorithm (RFC 9964 section 3): alg is required.
    case 'pq':
    case 'composite': return jwk.alg === alg && typeof jwk.pub === 'string';
    default: return true;
  }
}

/** Verifies `sig` over `data` with one key. False on a wrong signature; throws when the key is unusable. */
function verifyWith(spec: Spec, jwk: Jwk, data: Buffer, sig: Buffer): boolean {
  switch (spec.family) {
    case 'rsa': {
      const key = jwkKey(jwk);
      const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
      if (bits < 2048) throw new Error(`the RSA key is ${bits} bits; at least 2048 are required`);
      return verify(spec.hash, data, spec.pss ? { key, padding: 6 /* RSA_PKCS1_PSS_PADDING */, saltLength: -1 /* RSA_PSS_SALTLEN_DIGEST */ } : key, sig);
    }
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
export function compositeMessage(alg: string, message: Buffer): Buffer {
  const spec = ALGS[alg];
  if (!spec || spec.family !== 'composite') throw fail(`${alg} is not a composite algorithm`);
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
  const message = Buffer.concat([COMPOSITE_PREFIX, label, Buffer.from([0]), spec.prehash(data)]);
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

/**
 * Whether this Node.js reads the key type: ML-DSA and SLH-DSA need OpenSSL 3.5 (Node 24.7 and later).
 * An algorithm the runtime cannot verify is left off the list rather than failing at the first token.
 */
function runtimeHas(pq: Pq): boolean {
  try {
    pqKey(pq, Buffer.alloc(pq.pub));
    return true;
  } catch {
    return false;
  }
}

for (const [alg, spec] of Object.entries(ALGS)) {
  const pq = spec.family === 'pq' ? spec : spec.family === 'composite' ? spec.ml : undefined;
  if (pq && !runtimeHas(pq)) delete ALGS[alg];
}

/** The JWS algorithms this module verifies (in this runtime). HMAC and `none` are not among them. */
export const SUPPORTED_JWS_ALGS: readonly string[] = Object.freeze(Object.keys(ALGS));

export interface VerifiedJws {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
}

/** Verifies a compact JWS against the keys of a JWKS and returns its header and payload. */
export function verifyCompactJws(token: string, keys: readonly Jwk[]): VerifiedJws {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) throw fail('the SET is not a compact JWS');
  const h = parts[0];
  const p = parts[1];
  const s = parts[2];
  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(b64url(h, 'header').toString('utf8')) as Record<string, unknown>;
    payload = JSON.parse(b64url(p, 'payload').toString('utf8')) as Record<string, unknown>;
  } catch (err) {
    if (err instanceof SamlError) throw err;
    throw fail('the SET\'s header or payload is not JSON', err);
  }
  if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') {
    throw fail('the SET\'s header or payload is not a JSON object');
  }
  const alg = String(header.alg ?? '');
  const spec = Object.hasOwn(ALGS, alg) ? ALGS[alg] : undefined;
  if (!spec) throw fail(`the SET is signed with ${alg || '(no alg)'}, which this receiver does not verify (${SUPPORTED_JWS_ALGS.join(', ')})`);
  if (header.crit !== undefined) throw fail('the SET\'s header has a crit member this receiver does not understand');
  const kid = typeof header.kid === 'string' ? header.kid : undefined;
  const candidates = keys.filter((k) => (kid ? k.kid === kid : true) && fits(k, alg, spec));
  if (!candidates.length) throw fail(`the transmitter publishes no ${ktyOf(spec)} signing key${kid ? ` with kid ${kid}` : ''} for ${alg}`);
  const data = Buffer.from(`${h}.${p}`, 'ascii');
  const sig = b64url(s, 'signature');
  let unusable: unknown;
  for (const jwk of candidates) {
    try {
      if (verifyWith(spec, jwk, data, sig)) return { header, payload };
    } catch (err) {
      if (err instanceof SamlError) throw err;
      unusable = err;
    }
  }
  if (unusable && candidates.length === 1) {
    throw fail(`the key ${candidates[0]!.kid ?? ''} cannot be used for ${alg}: ${(unusable as Error).message}; the SET's signature does not verify`, unusable);
  }
  throw fail('the SET\'s signature does not verify against the transmitter\'s keys');
}
