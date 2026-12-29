// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Verifying a Security Event Token (RFC 8417, a JWT) against the transmitter's published keys. The
// cryptography is a provider's (src/crypto/algorithms.ts routes each algorithm): jose for RSA, PSS, the
// NIST curves, Ed25519 and ML-DSA, this library's own node:crypto code (src/crypto/iya-jose.ts) for the
// rest. Everything else here is policy, above both providers. The key is chosen by `kid` from the JWKS,
// never from the token, and the key's type must fit the algorithm: an EC key on another curve, an
// OKP key whose crv the algorithm does not use, or an AKP key bound to another algorithm is not a
// candidate. `none` and the HMAC algorithms are refused: a transmitter signs with its private key.
//
// Algorithms: RSA PKCS#1 v1.5 and PSS (RFC 7518), ECDSA on P-256/P-384/P-521 and secp256k1 (RFC 7518,
// RFC 8812), EdDSA on Ed25519 and Ed448 with the curve taken from the key (RFC 8037), ML-DSA (FIPS 204,
// RFC 9964 AKP keys), SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s (FIPS 205), and the composite ML-DSA
// algorithms of draft-ietf-jose-pq-composite-sigs (-07, and the two -03 kept: ML-DSA-65-Ed25519 and
// ML-DSA-87-Ed448), in both the -07 (0x04 point, DER signature) and -03 (x || y, r || s) ECDSA forms.

import { createHash } from 'node:crypto';
import { SamlError } from '../errors.ts';
import { providerOf } from '../crypto/algorithms.ts';
import { compositeMessageFor, iyaJose } from '../crypto/iya-jose.ts';
import type { JoseProvider } from '../crypto/providers.ts';
import { standardJose } from '../crypto/standard-jose.ts';
import { b64url, fail } from './base64url.ts';

export interface Jwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  [member: string]: unknown;
}

export type Spec =
  | { family: 'rsa'; hash: string; pss: boolean }
  | { family: 'ec'; hash: string; crv: string; size: number }
  | { family: 'eddsa'; curves: readonly string[] }
  | { family: 'pq'; type: string; oid: string; pub: number; sig: number }
  | { family: 'composite'; ml: Pq; label: string; prehash: (m: Buffer) => Buffer; trad: Trad };

export interface Pq { type: string; oid: string; pub: number; sig: number }
export type Trad = { kind: 'ec'; crv: string; hash: string; size: number } | { kind: 'ed'; crv: 'Ed25519' | 'Ed448'; pub: number; sig: number };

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

const PROVIDERS: Readonly<Record<'standard' | 'iya', JoseProvider>> = Object.freeze({ standard: standardJose, iya: iyaJose });

/** The algorithm table's row for an algorithm and a key: EdDSA is routed by the key's curve. */
export function jwsRow(alg: string, jwk: Jwk): string {
  return alg === 'EdDSA' ? `EdDSA/${String(jwk.crv)}` : alg;
}

/** The bit length of an RSA JWK's modulus, from `n` (a malformed `n` is the provider's to refuse). */
function rsaBits(jwk: Jwk): number {
  const n = Buffer.from(String(jwk.n ?? ''), 'base64url');
  let i = 0;
  while (i < n.length && n[i] === 0) i++;
  if (i === n.length) return 0;
  return (n.length - i - 1) * 8 + (32 - Math.clz32(n[i]!));
}

/** The base64url members of a public JWK of each kty (RFC 7518 section 6, RFC 8037, RFC 9964). */
const KEY_MEMBERS: Readonly<Record<string, readonly string[]>> = Object.freeze({ RSA: ['n', 'e'], EC: ['x', 'y'], OKP: ['x'], AKP: ['pub'] });

/**
 * The policy that holds whichever provider verifies: every base64url member of the key decoded strictly
 * (the same rule as the token's segments), and RSA keys of 2048 bits or more. Throws when the key is unusable.
 */
function keyPolicy(spec: Spec, jwk: Jwk): void {
  for (const member of KEY_MEMBERS[jwk.kty] ?? []) {
    const value = jwk[member];
    if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value) || Buffer.from(value, 'base64url').toString('base64url') !== value) {
      throw new Error(`the key's ${member} is not canonical base64url`);
    }
  }
  if (spec.family !== 'rsa') return;
  const bits = rsaBits(jwk);
  if (bits < 2048) throw new Error(`the RSA key is ${bits} bits; at least 2048 are required`);
}

/** M' = Prefix || Label || len(ctx) = 0x00 || PH(M) (draft-ietf-jose-pq-composite-sigs, RFC 10073). */
export function compositeMessage(alg: string, message: Buffer): Buffer {
  const spec = ALGS[alg];
  if (!spec || spec.family !== 'composite') throw fail(`${alg} is not a composite algorithm`);
  return compositeMessageFor(spec, message);
}

/** The JWS algorithms this module verifies. HMAC and `none` are not among them. */
export const SUPPORTED_JWS_ALGS: readonly string[] = Object.freeze(Object.keys(ALGS));

export interface VerifiedJws {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
}

/** Verifies a compact JWS against the keys of a JWKS and returns its header and payload. */
export async function verifyCompactJws(token: string, keys: readonly Jwk[]): Promise<VerifiedJws> {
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
      keyPolicy(spec, jwk);
      const provider = PROVIDERS[providerOf('jws', jwsRow(alg, jwk))];
      if (await provider.verify({ token, alg, spec, jwk, data, signature: sig })) return { header, payload };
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
