// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The XML Signature methods this library verifies, registered on each xml-crypto SignedXml in place of
// xml-crypto's own. Every method checks that the configured certificate's key is of its kind before any
// cryptography, so an RSA method is never run with an EC key and the other way round.
//
// - rsa-sha256/384/512 (RFC 9231): RSASSA-PKCS1-v1_5, an RSA key of 2048 bits or more.
// - ecdsa-sha256/384 (RFC 9231, XML Signature 1.1 section 6.4.3): SignatureValue is the raw r || s, each
//   half the field width; a DER Ecdsa-Sig-Value is read too. P-256, P-384 or P-521; nothing weaker.
// - ml-dsa-44/65/87 and slh-dsa-sha2-128s (draft-eastlake-rfc9231bis-xmlsec-uris-11, an individual draft
//   whose URIs may still change): pure ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) with an empty context over
//   the canonical SignedInfo, the key from an X.509 certificate whose subjectPublicKeyInfo is the
//   signing key (RFC 9881, RFC 9909). Needs Node.js 24.7 or later (OpenSSL 3.5).
//
// Node.js's own node:crypto does all of it; no other dependency.

import { createHash, createPublicKey, KeyObject, verify, X509Certificate, type KeyLike } from 'node:crypto';

type Kind =
  | { kind: 'rsa'; hash: string }
  | { kind: 'ecdsa'; hash: string }
  | { kind: 'pq'; type: string; size: number };

const MORE = 'http://www.w3.org/2001/04/xmldsig-more#';
const PQ = 'http://www.w3.org/2026/08/xmldsig-more#';

const METHODS: Record<string, Kind> = {
  [`${MORE}rsa-sha256`]: { kind: 'rsa', hash: 'sha256' },
  [`${MORE}rsa-sha384`]: { kind: 'rsa', hash: 'sha384' },
  [`${MORE}rsa-sha512`]: { kind: 'rsa', hash: 'sha512' },
  [`${MORE}ecdsa-sha256`]: { kind: 'ecdsa', hash: 'sha256' },
  [`${MORE}ecdsa-sha384`]: { kind: 'ecdsa', hash: 'sha384' },
  [`${PQ}ml-dsa-44`]: { kind: 'pq', type: 'ml-dsa-44', size: 2420 },
  [`${PQ}ml-dsa-65`]: { kind: 'pq', type: 'ml-dsa-65', size: 3309 },
  [`${PQ}ml-dsa-87`]: { kind: 'pq', type: 'ml-dsa-87', size: 4627 },
  [`${PQ}slh-dsa-sha2-128s`]: { kind: 'pq', type: 'slh-dsa-sha2-128s', size: 7856 },
};

/** The digest methods accepted for a Reference. SHA-1 is not among them. */
export const DIGEST_METHODS: Record<string, string> = {
  'http://www.w3.org/2001/04/xmlenc#sha256': 'sha256',
  'http://www.w3.org/2001/04/xmldsig-more#sha384': 'sha384',
  'http://www.w3.org/2001/04/xmlenc#sha512': 'sha512',
};

const EC_FIELD: Record<string, number> = { prime256v1: 32, secp384r1: 48, secp521r1: 66 };

/** Whether this Node.js reads the post-quantum key type (OpenSSL 3.5, Node.js 24.7 and later). */
function runtimeHas(type: string): boolean {
  // A key of that type whose octets are all zero: only the type matters here.
  const raw: Record<string, [string, number]> = {
    'ml-dsa-44': ['0609608648016503040311', 1312],
    'ml-dsa-65': ['0609608648016503040312', 1952],
    'ml-dsa-87': ['0609608648016503040313', 2592],
    'slh-dsa-sha2-128s': ['0609608648016503040314', 32],
  };
  const [oid, size] = raw[type]!;
  const bitString = Buffer.concat([Buffer.from([0x03]), derLength(size + 1), Buffer.from([0]), Buffer.alloc(size)]);
  const algorithm = Buffer.concat([Buffer.from([0x30, oid.length / 2]), Buffer.from(oid, 'hex')]);
  const body = Buffer.concat([algorithm, bitString]);
  try {
    return createPublicKey({ key: Buffer.concat([Buffer.from([0x30]), derLength(body.length), body]), format: 'der', type: 'spki' }).asymmetricKeyType === type;
  } catch {
    return false;
  }
}

function derLength(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

for (const [uri, method] of Object.entries(METHODS)) {
  if (method.kind === 'pq' && !runtimeHas(method.type)) delete METHODS[uri];
}

/** The SignatureMethod URIs this library verifies, in this runtime. */
export const SIGNATURE_METHODS: readonly string[] = Object.freeze(Object.keys(METHODS));

/** The key xml-crypto hands over: the configured certificate's PEM, or a key. */
function publicKeyOf(key: KeyLike): KeyObject {
  if (key instanceof KeyObject) return key.type === 'public' ? key : createPublicKey(key);
  const text = typeof key === 'string' ? key : Buffer.isBuffer(key) ? key.toString('latin1') : '';
  if (text.includes('-----BEGIN CERTIFICATE-----')) return new X509Certificate(text).publicKey;
  return createPublicKey(key as never);
}

/** Verifies one SignatureValue (base64) over the canonical SignedInfo with the method's rules. */
export function verifySignatureValue(uri: string, material: string | Buffer, key: KeyLike, signatureValue: string): boolean {
  const method = METHODS[uri];
  if (!method) throw new Error(`the signature method ${uri} is not supported`);
  const keyObject = publicKeyOf(key);
  const data = Buffer.isBuffer(material) ? material : Buffer.from(material, 'utf8');
  const signature = Buffer.from(signatureValue.replace(/\s+/g, ''), 'base64');
  const type = keyObject.asymmetricKeyType;
  switch (method.kind) {
    case 'rsa': {
      if (type !== 'rsa') throw new Error(`the certificate's key is ${type}, and the signature method is RSA`);
      const bits = keyObject.asymmetricKeyDetails?.modulusLength ?? 0;
      if (bits < 2048) throw new Error(`the certificate's RSA key is ${bits} bits; at least 2048 are required`);
      return verify(method.hash, data, keyObject, signature);
    }
    case 'ecdsa': {
      if (type !== 'ec') throw new Error(`the certificate's key is ${type}, and the signature method is ECDSA`);
      const curve = keyObject.asymmetricKeyDetails?.namedCurve ?? '';
      const field = EC_FIELD[curve];
      if (!field) throw new Error(`the certificate's key is on ${curve || 'an unnamed curve'}; P-256, P-384 or P-521 is required`);
      // Raw r || s is what XML Signature 1.1 specifies; a DER value is read as well.
      if (signature.length === 2 * field) return verify(method.hash, data, { key: keyObject, dsaEncoding: 'ieee-p1363' }, signature);
      if (signature[0] !== 0x30) return false;
      try {
        return verify(method.hash, data, { key: keyObject, dsaEncoding: 'der' }, signature);
      } catch {
        return false;
      }
    }
    case 'pq': {
      if (type !== method.type) throw new Error(`the certificate's key is ${type}, and the signature method is ${method.type}`);
      if (signature.length !== method.size) return false;
      // Pure ML-DSA / SLH-DSA, empty context: no SignatureContext element is read.
      return verify(null, data, keyObject, signature);
    }
  }
}

/** A verify-only xml-crypto signature algorithm for one method URI. */
class VerifyOnly {
  readonly #uri: string;
  constructor(uri: string) { this.#uri = uri; }
  getAlgorithmName = (): string => this.#uri;
  getSignature = (): never => { throw new Error(`${this.#uri} is for verification only`); };
  verifySignature = (material: string | Buffer, key: KeyLike, signatureValue: string): boolean => verifySignatureValue(this.#uri, material, key, signatureValue);
}

class Digest {
  readonly #uri: string;
  readonly #hash: string;
  constructor(uri: string, hash: string) {
    this.#uri = uri;
    this.#hash = hash;
  }
  getAlgorithmName = (): string => this.#uri;
  getHash = (xml: string): string => createHash(this.#hash).update(xml, 'utf8').digest('base64');
}

interface Registry {
  SignatureAlgorithms: Record<string, unknown>;
  HashAlgorithms: Record<string, unknown>;
}

/**
 * Replaces an xml-crypto SignedXml's verification methods with exactly this module's: no SHA-1, no
 * HMAC, and every method checking the key's kind. Used on a SignedXml that verifies, never one that signs.
 */
export function useVerificationAlgorithms(sig: object): void {
  const registry = sig as unknown as Registry;
  registry.SignatureAlgorithms = Object.fromEntries(SIGNATURE_METHODS.map((uri) => [uri, class { constructor() { return new VerifyOnly(uri); } }]));
  registry.HashAlgorithms = Object.fromEntries(Object.entries(DIGEST_METHODS).map(([uri, hash]) => [uri, class { constructor() { return new Digest(uri, hash); } }]));
}
