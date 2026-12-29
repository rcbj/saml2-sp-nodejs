// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The XML Signature methods this library verifies and signs with, registered on each xml-crypto SignedXml
// in place of xml-crypto's own list. Every method checks that the configured certificate's key is of its
// kind before any cryptography, so an RSA method is never run with an EC key and the other way round.
// That check, and the lists of what is accepted, are this file's; the cryptography is a provider's, by
// the algorithm table (src/crypto/algorithms.ts): xml-crypto's own RsaSha256, RsaSha512, Sha256 and
// Sha512 (src/crypto/standard-xmldsig.ts), and this library's node:crypto code for the rest
// (src/crypto/iya-xmldsig.ts).
//
// - rsa-sha256/384/512 (RFC 9231): RSASSA-PKCS1-v1_5, an RSA key of 2048 bits or more.
// - ecdsa-sha256/384/512 (RFC 9231, XML Signature 1.1 section 6.4.3): SignatureValue is the raw r || s, each
//   half the field width; a DER Ecdsa-Sig-Value is read too. P-256, P-384 or P-521; nothing weaker.
// - ml-dsa-44/65/87, slh-dsa-sha2-128s and slh-dsa-shake-128s (draft-eastlake-rfc9231bis-xmlsec-uris-11, an individual draft
//   whose URIs may still change): pure ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) with an empty context over
//   the canonical SignedInfo, the key from an X.509 certificate whose subjectPublicKeyInfo is the
//   signing key (RFC 9881, RFC 9909). Needs Node.js 24.8 or later (OpenSSL 3.5).
//
// The registries handed to xml-crypto are built once, when this module loads, and never change.

import { createPrivateKey, createPublicKey, KeyObject, X509Certificate, type KeyLike } from 'node:crypto';
import { providerOf } from './crypto/algorithms.ts';
import { iyaXmlSignature } from './crypto/iya-xmldsig.ts';
import type { XmlSignatureProvider } from './crypto/providers.ts';
import { standardXmlSignature } from './crypto/standard-xmldsig.ts';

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
  [`${MORE}ecdsa-sha512`]: { kind: 'ecdsa', hash: 'sha512' },
  [`${PQ}ml-dsa-44`]: { kind: 'pq', type: 'ml-dsa-44', size: 2420 },
  [`${PQ}ml-dsa-65`]: { kind: 'pq', type: 'ml-dsa-65', size: 3309 },
  [`${PQ}ml-dsa-87`]: { kind: 'pq', type: 'ml-dsa-87', size: 4627 },
  [`${PQ}slh-dsa-sha2-128s`]: { kind: 'pq', type: 'slh-dsa-sha2-128s', size: 7856 },
  [`${PQ}slh-dsa-shake-128s`]: { kind: 'pq', type: 'slh-dsa-shake-128s', size: 7856 },
};

/** The digest methods accepted for a Reference. SHA-1 is not among them. */
export const DIGEST_METHODS: Record<string, string> = {
  'http://www.w3.org/2001/04/xmlenc#sha256': 'sha256',
  'http://www.w3.org/2001/04/xmldsig-more#sha384': 'sha384',
  'http://www.w3.org/2001/04/xmlenc#sha512': 'sha512',
};

const EC_FIELD: Record<string, number> = { prime256v1: 32, secp384r1: 48, secp521r1: 66 };

const PROVIDERS: Readonly<Record<'standard' | 'iya', XmlSignatureProvider>> = Object.freeze({ standard: standardXmlSignature, iya: iyaXmlSignature });
const signer = (uri: string): XmlSignatureProvider => PROVIDERS[providerOf('xmldsig', uri)];
const digester = (uri: string): XmlSignatureProvider => PROVIDERS[providerOf('xmldsig-digest', uri)];

/** The SignatureMethod URIs this library verifies. */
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
  const type = keyObject.asymmetricKeyType;
  switch (method.kind) {
    case 'rsa': {
      if (type !== 'rsa') throw new Error(`the certificate's key is ${type}, and the signature method is RSA`);
      const bits = keyObject.asymmetricKeyDetails?.modulusLength ?? 0;
      if (bits < 2048) throw new Error(`the certificate's RSA key is ${bits} bits; at least 2048 are required`);
      break;
    }
    case 'ecdsa': {
      if (type !== 'ec') throw new Error(`the certificate's key is ${type}, and the signature method is ECDSA`);
      const curve = keyObject.asymmetricKeyDetails?.namedCurve ?? '';
      if (!EC_FIELD[curve]) throw new Error(`the certificate's key is on ${curve || 'an unnamed curve'}; P-256, P-384 or P-521 is required`);
      break;
    }
    case 'pq':
      if (type !== method.type) throw new Error(`the certificate's key is ${type}, and the signature method is ${method.type}`);
      break;
  }
  return signer(uri).verify(uri, data, keyObject, signatureValue);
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
  constructor(uri: string) { this.#uri = uri; }
  getAlgorithmName = (): string => this.#uri;
  getHash = (xml: string): string => digester(this.#uri).digest(this.#uri, xml);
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
  registry.SignatureAlgorithms = VERIFY_METHODS;
  registry.HashAlgorithms = DIGEST_REGISTRY;
}

/**
 * The SignatureMethod this service provider signs with, by its key: RSA rsa-sha256 (or rsa-sha384 /
 * rsa-sha512 when named), EC P-256 / P-384 / P-521 ecdsa-sha256 / -sha384 / -sha512 (the curve's own
 * hash; another may be named), ML-DSA-44/65/87 and SLH-DSA-SHA2-128s / SHAKE-128s their own URI.
 * `named` is a URI or its last segment (`rsa-sha384`, `ml-dsa-65`); it must fit the key.
 */
export function signatureMethodFor(key: KeyObject, named?: string): string {
  const type = key.asymmetricKeyType ?? '';
  const curve = key.asymmetricKeyDetails?.namedCurve ?? '';
  const fits = (uri: string): boolean => {
    const m = METHODS[uri];
    if (!m) return false;
    if (m.kind === 'rsa') return type === 'rsa';
    if (m.kind === 'ecdsa') return type === 'ec' && Object.hasOwn(EC_FIELD, curve);
    return m.type === type;
  };
  if (named !== undefined) {
    const uri = named.includes('#') ? named : SIGNATURE_METHODS.find((u) => u.endsWith(`#${named}`)) ?? named;
    if (!METHODS[uri]) throw new Error(`the signature method ${named} is not one this library signs with (${SIGNATURE_METHODS.map((u) => u.split('#')[1]).join(', ')})`);
    if (!fits(uri)) throw new Error(`the signature method ${named} does not fit the private key (${type}${curve ? ` ${curve}` : ''})`);
    return uri;
  }
  if (type === 'rsa') return `${MORE}rsa-sha256`;
  if (type === 'ec') {
    const byCurve: Record<string, string> = { prime256v1: 'ecdsa-sha256', secp384r1: 'ecdsa-sha384', secp521r1: 'ecdsa-sha512' };
    if (!byCurve[curve]) throw new Error(`the EC key is on ${curve || 'an unnamed curve'}; P-256, P-384 or P-521 is required`);
    return `${MORE}${byCurve[curve]}`;
  }
  const own = `${PQ}${type}`;
  if (METHODS[own]) return own;
  throw new Error(`the private key is ${type || 'of an unknown type'}; an RSA, EC (P-256/384/521), ML-DSA or SLH-DSA (SHA2-128s, SHAKE-128s) key is required to sign`);
}

/**
 * The Reference DigestMethod used with a signature method: SHA-256, except SHA-384 for rsa-sha384,
 * ecdsa-sha384 and ML-DSA-65, and SHA-512 for rsa-sha512, ecdsa-sha512 and ML-DSA-87.
 */
export function digestMethodFor(signatureMethod: string): string {
  const name = signatureMethod.split('#')[1] ?? '';
  if (/sha384$|^ml-dsa-65$/.test(name)) return 'http://www.w3.org/2001/04/xmldsig-more#sha384';
  if (/sha512$|^ml-dsa-87$/.test(name)) return 'http://www.w3.org/2001/04/xmlenc#sha512';
  return 'http://www.w3.org/2001/04/xmlenc#sha256';
}

/** Signs `data` with the method's rules: RSASSA-PKCS1-v1_5, ECDSA raw r || s, pure ML-DSA / SLH-DSA (empty context). Base64. */
export function signatureValue(uri: string, data: Buffer, key: KeyObject): string {
  const method = METHODS[uri];
  if (!method) throw new Error(`the signature method ${uri} is not supported`);
  return signer(uri).sign(uri, data, key);
}

/** A sign-and-verify xml-crypto signature algorithm for one method URI, with this module's rules. */
class SignWith {
  readonly #uri: string;
  constructor(uri: string) { this.#uri = uri; }
  getAlgorithmName = (): string => this.#uri;
  getSignature = (signedInfo: string | Buffer, key: KeyLike): string => signatureValue(this.#uri, Buffer.isBuffer(signedInfo) ? signedInfo : Buffer.from(signedInfo, 'utf8'), key instanceof KeyObject ? key : createPrivateKey(key as never));
  verifySignature = (material: string | Buffer, key: KeyLike, signatureValue: string): boolean => verifySignatureValue(this.#uri, material, key, signatureValue);
}

/** Gives an xml-crypto SignedXml that signs exactly this module's methods and digests. */
export function useSigningAlgorithms(sig: object): void {
  const registry = sig as unknown as Registry;
  registry.SignatureAlgorithms = SIGN_METHODS;
  registry.HashAlgorithms = DIGEST_REGISTRY;
}

// The registries, built once. xml-crypto only reads them (`new registry[uri]()`), so every SignedXml of
// every request shares the same frozen objects.
const VERIFY_METHODS = Object.freeze(Object.fromEntries(SIGNATURE_METHODS.map((uri) => [uri, class { constructor() { return new VerifyOnly(uri); } }])));
const SIGN_METHODS = Object.freeze(Object.fromEntries(SIGNATURE_METHODS.map((uri) => [uri, class { constructor() { return new SignWith(uri); } }])));
const DIGEST_REGISTRY = Object.freeze(Object.fromEntries(Object.keys(DIGEST_METHODS).map((uri) => [uri, class { constructor() { return new Digest(uri); } }])));
