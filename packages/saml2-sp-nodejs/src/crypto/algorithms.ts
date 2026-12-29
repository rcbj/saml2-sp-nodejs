// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// THE ALGORITHM TABLE: the one place a provider is chosen for an algorithm.
//
//   standard  a maintained library does the cryptography: jose (JWS on a Security Event Token),
//             xml-crypto (XML Signature methods and digests it ships), xml-encryption (RSA-OAEP key
//             transport and AES-128/256-GCM content).
//   iya       this library's own node:crypto code (src/crypto/iya-*.ts), kept for what no released
//             version of those libraries supports yet: post-quantum and composite signatures, the draft
//             ML-KEM key transport, and a few classic gaps.
//
// The policy above both providers (which algorithms are accepted at all, key sizes and curves, key
// selection, the refusals, the one decryption error, the anti-wrapping checks) is in the callers
// (src/ssf/jws.ts, src/xml-algorithms.ts, src/encryption.ts, src/signature.ts) and does not depend on
// this table. Moving a row to `standard` when a library release adds it is a one-line change here;
// `awaiting` says what that release is, and test/crypto-providers.test.ts lists every iya row with it.
//
// The table is frozen at load and never changes, so concurrent requests all read the same routes.

export type Provider = 'standard' | 'iya';

export type Family =
  | 'jws' // a JWS `alg`; EdDSA is split by the key's crv
  | 'xmldsig' // an XML Signature SignatureMethod URI
  | 'xmldsig-digest' // a Reference DigestMethod URI
  | 'xmlenc-key' // an EncryptedKey's EncryptionMethod URI (key transport, key wrap or KEM)
  | 'xmlenc-oaep-digest' // the DigestMethod of RSA-OAEP key transport
  | 'xmlenc-content'; // an EncryptedData's EncryptionMethod URI

export interface AlgorithmRow {
  readonly family: Family;
  readonly id: string;
  readonly provider: Provider;
  /** For `standard`: the library that does it. For `iya`: the library it moves to. */
  readonly library: 'jose' | 'xml-crypto' | 'xml-encryption';
  /** For `iya`: the library release expected to add it, so moving the row is a checklist item. */
  readonly awaiting?: string;
}

const MORE = 'http://www.w3.org/2001/04/xmldsig-more#';
const PQ = 'http://www.w3.org/2026/08/xmldsig-more#';
const XENC = 'http://www.w3.org/2001/04/xmlenc#';
const XENC11 = 'http://www.w3.org/2009/xmlenc11#';

const JOSE_NO_ES256K = 'a jose release supporting ES256K (RFC 8812); none is announced, WebCrypto has no secp256k1';
const JOSE_NO_ED448 = 'a jose release supporting EdDSA on Ed448 (RFC 8037); jose 6 dropped it, none is announced';
const JOSE_ML_DSA = 'jose already verifies it; it moves when Node marks WebCrypto ML-DSA stable (today it is experimental)';
const JOSE_SLH = 'a jose release supporting SLH-DSA (draft-ietf-cose-sphincs-plus); none is announced';
const JOSE_COMPOSITE = 'a jose release supporting draft-ietf-jose-pq-composite-sigs, after it is an RFC';
const XC_RSA384 = 'an xml-crypto release (after 6.4.0) shipping rsa-sha384 (RFC 9231)';
const XC_ECDSA = 'an xml-crypto release (after 6.4.0) shipping ecdsa-sha256/384/512 (RFC 9231)';
const XC_PQ = 'an xml-crypto release shipping the ML-DSA / SLH-DSA URIs, after draft-eastlake-rfc9231bis-xmlsec-uris is final';
const XC_SHA384 = 'an xml-crypto release (after 6.4.0) shipping the sha384 DigestMethod (RFC 9231)';
const XE_ECDH = 'an xml-encryption release (after 6.0.2) supporting xmlenc11 ECDH-ES, ConcatKDF and AES key wrap';
const XE_MLKEM = 'an xml-encryption release supporting the ML-KEM URIs and HKDF, after draft-eastlake-rfc9231bis-xmlsec-uris is final';
const XE_SHA384 = 'an xml-encryption release (after 6.0.2) reading the sha384 OAEP DigestMethod';
const XE_AES192 = 'an xml-encryption release (after 6.0.2) supporting AES-192';
const XE_CBC = 'an xml-encryption release (after 6.0.2) that decrypts AES-CBC with its insecure-algorithm refusal still on (today one switch also admits RSA PKCS#1 v1.5)';

const row = (family: Family, id: string, library: AlgorithmRow['library'], awaiting?: string): AlgorithmRow =>
  Object.freeze(awaiting === undefined ? { family, id, provider: 'standard', library } : { family, id, provider: 'iya', library, awaiting });

export const ALGORITHMS: readonly AlgorithmRow[] = Object.freeze([
  // JWS (Security Event Tokens).
  row('jws', 'RS256', 'jose'),
  row('jws', 'RS384', 'jose'),
  row('jws', 'RS512', 'jose'),
  row('jws', 'PS256', 'jose'),
  row('jws', 'PS384', 'jose'),
  row('jws', 'PS512', 'jose'),
  row('jws', 'ES256', 'jose'),
  row('jws', 'ES384', 'jose'),
  row('jws', 'ES512', 'jose'),
  row('jws', 'ES256K', 'jose', JOSE_NO_ES256K),
  row('jws', 'EdDSA/Ed25519', 'jose'),
  row('jws', 'EdDSA/Ed448', 'jose', JOSE_NO_ED448),
  row('jws', 'Ed25519', 'jose'),
  row('jws', 'ML-DSA-44', 'jose', JOSE_ML_DSA),
  row('jws', 'ML-DSA-65', 'jose', JOSE_ML_DSA),
  row('jws', 'ML-DSA-87', 'jose', JOSE_ML_DSA),
  row('jws', 'SLH-DSA-SHA2-128s', 'jose', JOSE_SLH),
  row('jws', 'SLH-DSA-SHAKE-128s', 'jose', JOSE_SLH),
  row('jws', 'ML-DSA-44-ES256', 'jose', JOSE_COMPOSITE),
  row('jws', 'ML-DSA-65-ES256', 'jose', JOSE_COMPOSITE),
  row('jws', 'ML-DSA-65-ES384', 'jose', JOSE_COMPOSITE),
  row('jws', 'ML-DSA-87-ES384', 'jose', JOSE_COMPOSITE),
  row('jws', 'ML-DSA-44-Ed25519', 'jose', JOSE_COMPOSITE),
  row('jws', 'ML-DSA-65-Ed25519', 'jose', JOSE_COMPOSITE),
  row('jws', 'ML-DSA-87-Ed448', 'jose', JOSE_COMPOSITE),

  // XML Signature methods (verified and signed).
  row('xmldsig', `${MORE}rsa-sha256`, 'xml-crypto'),
  row('xmldsig', `${MORE}rsa-sha384`, 'xml-crypto', XC_RSA384),
  row('xmldsig', `${MORE}rsa-sha512`, 'xml-crypto'),
  row('xmldsig', `${MORE}ecdsa-sha256`, 'xml-crypto', XC_ECDSA),
  row('xmldsig', `${MORE}ecdsa-sha384`, 'xml-crypto', XC_ECDSA),
  row('xmldsig', `${MORE}ecdsa-sha512`, 'xml-crypto', XC_ECDSA),
  row('xmldsig', `${PQ}ml-dsa-44`, 'xml-crypto', XC_PQ),
  row('xmldsig', `${PQ}ml-dsa-65`, 'xml-crypto', XC_PQ),
  row('xmldsig', `${PQ}ml-dsa-87`, 'xml-crypto', XC_PQ),
  row('xmldsig', `${PQ}slh-dsa-sha2-128s`, 'xml-crypto', XC_PQ),
  row('xmldsig', `${PQ}slh-dsa-shake-128s`, 'xml-crypto', XC_PQ),

  // Reference digests.
  row('xmldsig-digest', `${XENC}sha256`, 'xml-crypto'),
  row('xmldsig-digest', `${MORE}sha384`, 'xml-crypto', XC_SHA384),
  row('xmldsig-digest', `${XENC}sha512`, 'xml-crypto'),

  // XML Encryption: how the content key arrives.
  row('xmlenc-key', `${XENC}rsa-oaep-mgf1p`, 'xml-encryption'),
  row('xmlenc-key', `${XENC11}rsa-oaep`, 'xml-encryption'),
  row('xmlenc-key', `${XENC}kw-aes128`, 'xml-encryption', XE_ECDH),
  row('xmlenc-key', `${XENC}kw-aes192`, 'xml-encryption', XE_ECDH),
  row('xmlenc-key', `${XENC}kw-aes256`, 'xml-encryption', XE_ECDH),
  row('xmlenc-key', `${PQ}ml-kem-512`, 'xml-encryption', XE_MLKEM),
  row('xmlenc-key', `${PQ}ml-kem-768`, 'xml-encryption', XE_MLKEM),
  row('xmlenc-key', `${PQ}ml-kem-1024`, 'xml-encryption', XE_MLKEM),
  // RSA-OAEP's message digest (its MGF1 hash, SHA-1/256/384/512, xml-encryption reads in full).
  row('xmlenc-oaep-digest', 'http://www.w3.org/2000/09/xmldsig#sha1', 'xml-encryption'),
  row('xmlenc-oaep-digest', `${XENC}sha256`, 'xml-encryption'),
  row('xmlenc-oaep-digest', `${MORE}sha384`, 'xml-encryption', XE_SHA384),
  row('xmlenc-oaep-digest', `${XENC}sha512`, 'xml-encryption'),
  // Content ciphers (AES-CBC only with allowCbc).
  row('xmlenc-content', `${XENC11}aes128-gcm`, 'xml-encryption'),
  row('xmlenc-content', `${XENC11}aes192-gcm`, 'xml-encryption', XE_AES192),
  row('xmlenc-content', `${XENC11}aes256-gcm`, 'xml-encryption'),
  row('xmlenc-content', `${XENC}aes128-cbc`, 'xml-encryption', XE_CBC),
  row('xmlenc-content', `${XENC}aes192-cbc`, 'xml-encryption', XE_AES192),
  row('xmlenc-content', `${XENC}aes256-cbc`, 'xml-encryption', XE_CBC),
]);

const ROUTES: ReadonlyMap<string, Provider> = new Map(ALGORITHMS.map((r) => [`${r.family} ${r.id}`, r.provider]));

/**
 * The provider of one algorithm. An algorithm with no row has no provider: the caller's own list of what
 * is accepted refuses it first, and this throws rather than guess.
 */
export function providerOf(family: Family, id: string): Provider {
  const provider = ROUTES.get(`${family} ${id}`);
  if (!provider) throw new Error(`no provider is routed for ${family} ${id}`);
  return provider;
}
