// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Decrypting an <saml:EncryptedAssertion>, <saml:EncryptedID>, <saml:EncryptedAttribute> or a bare
// <xenc:EncryptedData> (XML Encryption 1.1) with node:crypto alone. The content key reaches this service
// provider one of three ways, by its key's type:
//
//   RSA (2048 bits or more)   RSA-OAEP key transport: xmlenc#rsa-oaep-mgf1p, or xmlenc11#rsa-oaep with any
//                             of SHA-1/256/384/512 as digest and as MGF1 hash, the two chosen separately.
//   EC P-256, P-384, P-521    xmlenc11#ECDH-ES key agreement, xmlenc11#ConcatKDF (SHA-256/384/512), the
//                             derived key unwrapping the content key with xmlenc#kw-aes128/192/256.
//   ML-KEM-512, -768, -1024   the 2026/08 xmldsig-more#ml-kem-* URIs: ML-KEM decapsulation, then HKDF
//                             (hmac-sha256/384/512) whose output is the content key itself.
//
// The content is AES-GCM (128/192/256). AES-CBC is unauthenticated, so it is refused unless the service
// provider opts in (`allowCbc`); then its padding is read as XML Encryption defines it (only the last octet,
// the pad length, is fixed). RSA PKCS#1 v1.5 key transport is refused always.
//
// Every failure, whatever its cause, is one error with one message (DECRYPTION_FAILED), so that nothing
// about the key, the padding or the tag reaches whoever sent the ciphertext. The reason is the error's
// `cause`, for the service provider's own log.

import {
  createDecipheriv, createHash, createPublicKey, constants, decapsulate, diffieHellman, hkdfSync,
  privateDecrypt, timingSafeEqual, type KeyObject,
} from 'node:crypto';
import { SamlError } from './errors.ts';
import { NS, attr, child, descendants, is, text } from './xml.ts';

/** The one message every decryption failure carries. */
export const DECRYPTION_FAILED = 'the encrypted XML could not be decrypted';

const DSIG11 = 'http://www.w3.org/2009/xmldsig11#';
const DSIG_MORE_2021 = 'http://www.w3.org/2021/04/xmldsig-more#';

const GCM: Record<string, { name: string; keyLength: number }> = {
  'http://www.w3.org/2009/xmlenc11#aes128-gcm': { name: 'aes-128-gcm', keyLength: 16 },
  'http://www.w3.org/2009/xmlenc11#aes192-gcm': { name: 'aes-192-gcm', keyLength: 24 },
  'http://www.w3.org/2009/xmlenc11#aes256-gcm': { name: 'aes-256-gcm', keyLength: 32 },
};
const CBC: Record<string, { name: string; keyLength: number }> = {
  'http://www.w3.org/2001/04/xmlenc#aes128-cbc': { name: 'aes-128-cbc', keyLength: 16 },
  'http://www.w3.org/2001/04/xmlenc#aes192-cbc': { name: 'aes-192-cbc', keyLength: 24 },
  'http://www.w3.org/2001/04/xmlenc#aes256-cbc': { name: 'aes-256-cbc', keyLength: 32 },
};

/** RSA key transport. */
export const RSA_OAEP_MGF1P = 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p';
export const RSA_OAEP = 'http://www.w3.org/2009/xmlenc11#rsa-oaep';
/** EC key agreement. */
export const ECDH_ES = 'http://www.w3.org/2009/xmlenc11#ECDH-ES';
export const CONCAT_KDF = 'http://www.w3.org/2009/xmlenc11#ConcatKDF';
const KEY_WRAP: Record<string, { name: string; keyLength: number }> = {
  'http://www.w3.org/2001/04/xmlenc#kw-aes128': { name: 'id-aes128-wrap', keyLength: 16 },
  'http://www.w3.org/2001/04/xmlenc#kw-aes192': { name: 'id-aes192-wrap', keyLength: 24 },
  'http://www.w3.org/2001/04/xmlenc#kw-aes256': { name: 'id-aes256-wrap', keyLength: 32 },
};
/** ML-KEM key encapsulation (draft-eastlake-rfc9231bis-xmlsec-uris), and the HKDF it uses. */
export const ML_KEM: Record<string, string> = {
  'ml-kem-512': 'http://www.w3.org/2026/08/xmldsig-more#ml-kem-512',
  'ml-kem-768': 'http://www.w3.org/2026/08/xmldsig-more#ml-kem-768',
  'ml-kem-1024': 'http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024',
};
export const HKDF = 'http://www.w3.org/2021/04/xmldsig-more#hkdf';
const ML_KEM_CIPHERTEXT: Record<string, number> = { 'ml-kem-512': 768, 'ml-kem-768': 1088, 'ml-kem-1024': 1568 };
const HMAC_PRF: Record<string, string> = {
  'http://www.w3.org/2001/04/xmldsig-more#hmac-sha256': 'sha256',
  'http://www.w3.org/2001/04/xmldsig-more#hmac-sha384': 'sha384',
  'http://www.w3.org/2001/04/xmldsig-more#hmac-sha512': 'sha512',
};

const DIGESTS: Record<string, string> = {
  'http://www.w3.org/2000/09/xmldsig#sha1': 'sha1',
  'http://www.w3.org/2001/04/xmlenc#sha256': 'sha256',
  'http://www.w3.org/2001/04/xmldsig-more#sha384': 'sha384',
  'http://www.w3.org/2001/04/xmlenc#sha512': 'sha512',
};
const MGFS: Record<string, string> = {
  'http://www.w3.org/2009/xmlenc11#mgf1sha1': 'sha1',
  'http://www.w3.org/2009/xmlenc11#mgf1sha256': 'sha256',
  'http://www.w3.org/2009/xmlenc11#mgf1sha384': 'sha384',
  'http://www.w3.org/2009/xmlenc11#mgf1sha512': 'sha512',
};
const CURVE_OIDS: Record<string, string> = {
  'urn:oid:1.2.840.10045.3.1.7': 'prime256v1',
  'urn:oid:1.3.132.0.34': 'secp384r1',
  'urn:oid:1.3.132.0.35': 'secp521r1',
};
const NODE_CURVES: Record<string, string> = { 'P-256': 'prime256v1', 'P-384': 'secp384r1', 'P-521': 'secp521r1' };

/** The content ciphers accepted: AES-GCM always; AES-CBC only with `allowCbc`. */
export function contentCiphers(allowCbc = false): string[] {
  return [...Object.keys(GCM).reverse(), ...(allowCbc ? Object.keys(CBC).reverse() : [])];
}

/** What the metadata advertises for a decryption key of this type: the key transport, agreement or KEM it accepts. */
export function keyMethodsFor(key: KeyObject): string[] {
  const type = key.asymmetricKeyType ?? '';
  if (type === 'rsa') return [RSA_OAEP, RSA_OAEP_MGF1P];
  if (type === 'ec') return [ECDH_ES, ...Object.keys(KEY_WRAP).reverse()];
  if (ML_KEM[type]) return [ML_KEM[type]!];
  return [];
}

/**
 * Checks that `key` is one this library decrypts with: RSA of 2048 bits or more, EC on P-256, P-384 or
 * P-521 (named by the key's OID), or ML-KEM-512/768/1024. Returns a reason when it is not.
 */
export function decryptionKeyProblem(key: KeyObject): string | undefined {
  const type = key.asymmetricKeyType ?? '';
  if (type === 'rsa') {
    const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
    return bits >= 2048 ? undefined : `the RSA key is ${bits} bits; at least 2048 are required`;
  }
  if (type === 'ec') {
    const curve = key.asymmetricKeyDetails?.namedCurve ?? '';
    return Object.values(NODE_CURVES).includes(curve) ? undefined : `the EC key is on ${curve || 'an unnamed curve'}; P-256, P-384 or P-521 is required`;
  }
  if (ML_KEM[type]) return undefined;
  return `the key is ${type || 'of an unknown type'}; an RSA, EC (P-256, P-384, P-521) or ML-KEM key is required`;
}

export interface DecryptOptions {
  /** Accept AES-CBC content (unauthenticated). Default false. */
  allowCbc?: boolean;
}

class Refusal extends Error {}
function refuse(reason: string): never {
  throw new Refusal(reason);
}

function b64(el: Element | undefined): Buffer {
  return Buffer.from(text(el).replace(/\s+/g, ''), 'base64');
}

function mgf1(seed: Buffer, length: number, hash: string): Buffer {
  const out: Buffer[] = [];
  for (let counter = 0, have = 0; have < length; counter++) {
    const c = Buffer.alloc(4);
    c.writeUInt32BE(counter);
    const block = createHash(hash).update(seed).update(c).digest();
    out.push(block);
    have += block.length;
  }
  return Buffer.concat(out).subarray(0, length);
}

/**
 * RSA-OAEP decoding (RFC 8017 7.1.2) over the raw RSA result, so that the label digest and the MGF1 hash
 * may differ (node:crypto's OAEP uses one hash for both). Every check is made before any is reported.
 */
function oaepDecrypt(key: KeyObject, ciphertext: Buffer, digest: string, mgf: string, label: Buffer): Buffer {
  const k = Math.ceil((key.asymmetricKeyDetails?.modulusLength ?? 0) / 8);
  if (ciphertext.length !== k) refuse('the RSA ciphertext is not the modulus length');
  const em = privateDecrypt({ key, padding: constants.RSA_NO_PADDING }, ciphertext);
  const hLen = createHash(digest).digest().length;
  if (k < 2 * hLen + 2) refuse('the RSA key is too short for this OAEP digest');
  const maskedSeed = em.subarray(1, 1 + hLen);
  const maskedDb = em.subarray(1 + hLen);
  const seedMask = mgf1(maskedDb, hLen, mgf);
  const seed = Buffer.from(maskedSeed.map((b, i) => b ^ seedMask[i]!));
  const dbMask = mgf1(seed, maskedDb.length, mgf);
  const db = Buffer.from(maskedDb.map((b, i) => b ^ dbMask[i]!));
  const lHash = createHash(digest).update(label).digest();
  let bad = em[0]! !== 0 ? 1 : 0;
  bad |= timingSafeEqual(db.subarray(0, hLen), lHash) ? 0 : 1;
  let index = -1;
  for (let i = hLen; i < db.length; i++) {
    if (index < 0 && db[i] === 1) index = i;
    else if (index < 0 && db[i] !== 0) bad |= 1;
  }
  if (bad || index < 0) refuse('the RSA-OAEP encoding is not valid');
  return db.subarray(index + 1);
}

function unwrapRsa(encryptedKey: Element, method: Element, alg: string, key: KeyObject): Buffer {
  const digestMethod = child(method, NS.ds, 'DigestMethod');
  const digestAlg = digestMethod ? attr(digestMethod, 'Algorithm') : undefined;
  const digest = digestAlg ? DIGESTS[digestAlg] ?? refuse(`the OAEP digest ${digestAlg} is not supported`) : 'sha1';
  let mgf = 'sha1';
  if (alg === RSA_OAEP) {
    const mgfEl = child(method, NS.xenc11, 'MGF');
    const mgfAlg = mgfEl ? attr(mgfEl, 'Algorithm') : undefined;
    if (mgfAlg) mgf = MGFS[mgfAlg] ?? refuse(`the OAEP mask generation function ${mgfAlg} is not supported`);
  }
  const paramsEl = child(method, NS.xenc, 'OAEPparams');
  const label = paramsEl ? b64(paramsEl) : Buffer.alloc(0);
  const cipherData = child(encryptedKey, NS.xenc, 'CipherData');
  return oaepDecrypt(key, b64(cipherData ? child(cipherData, NS.xenc, 'CipherValue') : undefined), digest, mgf, label);
}

/** A ConcatKDF parameter: hex of a bit string whose first octet is the count of unused bits (always 0 here). */
function bitString(value: string | undefined, what: string): Buffer {
  if (value === undefined || value === '') return Buffer.alloc(0);
  if (!/^(?:[0-9A-Fa-f]{2})+$/.test(value)) refuse(`${what} is not hex`);
  const bytes = Buffer.from(value, 'hex');
  if (bytes[0] !== 0) refuse(`${what} has unused bits`);
  return bytes.subarray(1);
}

function unwrapEcdh(encryptedKey: Element, method: Element, alg: string, key: KeyObject): Buffer {
  const wrap = KEY_WRAP[alg]!;
  const keyInfo = child(encryptedKey, NS.ds, 'KeyInfo');
  const agreement = keyInfo ? child(keyInfo, NS.xenc, 'AgreementMethod') : undefined;
  if (!agreement || attr(agreement, 'Algorithm') !== ECDH_ES) refuse('a key wrapped with AES-KW is not under an ECDH-ES AgreementMethod');
  const kdf = child(agreement, NS.xenc11, 'KeyDerivationMethod');
  if (!kdf || attr(kdf, 'Algorithm') !== CONCAT_KDF) refuse('the ECDH-ES key derivation is not ConcatKDF');
  const params = child(kdf, NS.xenc11, 'ConcatKDFParams') ?? refuse('ConcatKDFParams is missing');
  const digestMethod = child(params, NS.ds, 'DigestMethod');
  const digest = DIGESTS[digestMethod ? attr(digestMethod, 'Algorithm') ?? '' : ''];
  if (!digest || digest === 'sha1') refuse('the ConcatKDF digest is not SHA-256, SHA-384 or SHA-512');
  const otherInfo = Buffer.concat([
    bitString(attr(params, 'AlgorithmID'), 'AlgorithmID'),
    bitString(attr(params, 'PartyUInfo'), 'PartyUInfo'),
    bitString(attr(params, 'PartyVInfo'), 'PartyVInfo'),
    bitString(attr(params, 'SuppPubInfo'), 'SuppPubInfo'),
    bitString(attr(params, 'SuppPrivInfo'), 'SuppPrivInfo'),
  ]);
  const originator = child(agreement, NS.xenc, 'OriginatorKeyInfo');
  const keyValue = originator ? child(originator, NS.ds, 'KeyValue') : undefined;
  const ecKeyValue = keyValue ? child(keyValue, DSIG11, 'ECKeyValue') : undefined;
  if (!ecKeyValue) refuse('the originator key is not an ECKeyValue');
  const namedCurve = child(ecKeyValue, DSIG11, 'NamedCurve');
  const curve = CURVE_OIDS[namedCurve ? attr(namedCurve, 'URI') ?? '' : ''];
  if (!curve || curve !== key.asymmetricKeyDetails?.namedCurve) refuse('the originator key is not on this key\'s curve');
  const point = b64(child(ecKeyValue, DSIG11, 'PublicKey'));
  // Importing the point checks that it is on the curve.
  const jwk = ecPointToJwk(curve, point);
  let shared: Buffer;
  try {
    shared = diffieHellman({ privateKey: key, publicKey: createPublicKey({ key: jwk, format: 'jwk' }) });
  } catch (err) {
    return refuse(`the originator key cannot be used: ${(err as Error).message}`);
  }
  const blocks: Buffer[] = [];
  for (let counter = 1; Buffer.concat(blocks).length < wrap.keyLength; counter++) {
    const c = Buffer.alloc(4);
    c.writeUInt32BE(counter);
    blocks.push(createHash(digest).update(c).update(shared).update(otherInfo).digest());
  }
  const kek = Buffer.concat(blocks).subarray(0, wrap.keyLength);
  const cipherData = child(encryptedKey, NS.xenc, 'CipherData');
  const wrapped = b64(cipherData ? child(cipherData, NS.xenc, 'CipherValue') : undefined);
  if (wrapped.length < 24 || wrapped.length % 8) refuse('the wrapped key is not a whole number of AES-KW blocks');
  const unwrap = createDecipheriv(wrap.name, kek, Buffer.from('A6A6A6A6A6A6A6A6', 'hex'));
  return Buffer.concat([unwrap.update(wrapped), unwrap.final()]);
}

const COORD: Record<string, number> = { prime256v1: 32, secp384r1: 48, secp521r1: 66 };
const JWK_CRV: Record<string, string> = { prime256v1: 'P-256', secp384r1: 'P-384', secp521r1: 'P-521' };
function ecPointToJwk(curve: string, point: Buffer): { kty: 'EC'; crv: string; x: string; y: string } {
  const size = COORD[curve]!;
  if (point.length !== 1 + 2 * size || point[0] !== 4) refuse('the originator key is not an uncompressed point');
  return { kty: 'EC', crv: JWK_CRV[curve]!, x: point.subarray(1, 1 + size).toString('base64url'), y: point.subarray(1 + size).toString('base64url') };
}

function decapsulateMlKem(encryptedKey: Element, method: Element, type: string, key: KeyObject, cipherKeyLength: number): Buffer {
  const kdf = child(method, NS.xenc11, 'KeyDerivationMethod');
  if (!kdf || attr(kdf, 'Algorithm') !== HKDF) refuse('the ML-KEM key derivation is not HKDF');
  const params = child(kdf, DSIG_MORE_2021, 'HKDFParams') ?? refuse('HKDFParams is missing');
  const prf = child(params, DSIG_MORE_2021, 'PRF');
  const hash = HMAC_PRF[prf ? attr(prf, 'Algorithm') ?? '' : ''] ?? refuse('the HKDF PRF is not HMAC-SHA256, -384 or -512');
  const lengthEl = child(params, DSIG_MORE_2021, 'KeyLength');
  const length = Number(text(lengthEl).trim());
  if (!lengthEl || length !== cipherKeyLength) refuse('the HKDF KeyLength is not the content cipher\'s key length');
  const saltEl = child(params, DSIG_MORE_2021, 'Salt');
  const salt = saltEl ? b64(saltEl) : Buffer.alloc(0);
  const infoEl = child(params, DSIG_MORE_2021, 'Info');
  const info = infoEl ? b64(infoEl) : Buffer.alloc(0);
  const cipherData = child(encryptedKey, NS.xenc, 'CipherData');
  const ciphertext = b64(cipherData ? child(cipherData, NS.xenc, 'CipherValue') : undefined);
  if (ciphertext.length !== ML_KEM_CIPHERTEXT[type]) refuse(`the ${type} ciphertext is ${ciphertext.length} octets`);
  const shared = decapsulate(key, ciphertext);
  return Buffer.from(hkdfSync(hash, shared, salt, info, length));
}

/** The content key, from the first EncryptedKey made for this key's type that opens. */
function contentKey(encrypted: Element, key: KeyObject, cipherKeyLength: number): Buffer {
  const type = key.asymmetricKeyType ?? '';
  const reasons: string[] = [];
  for (const encryptedKey of descendants(encrypted, NS.xenc, 'EncryptedKey')) {
    const method = child(encryptedKey, NS.xenc, 'EncryptionMethod');
    const alg = method ? attr(method, 'Algorithm') ?? '' : '';
    try {
      let cek: Buffer;
      if (alg === RSA_OAEP_MGF1P || alg === RSA_OAEP) {
        if (type !== 'rsa') refuse(`${alg} needs an RSA key`);
        cek = unwrapRsa(encryptedKey, method!, alg, key);
      } else if (KEY_WRAP[alg]) {
        if (type !== 'ec') refuse('ECDH-ES needs an EC key');
        cek = unwrapEcdh(encryptedKey, method!, alg, key);
      } else if (Object.values(ML_KEM).includes(alg)) {
        if (ML_KEM[type] !== alg) refuse(`${alg} needs that ML-KEM key`);
        cek = decapsulateMlKem(encryptedKey, method!, type, key, cipherKeyLength);
      } else {
        refuse(`the content key is transported with ${alg || '(none)'}, which is not accepted`);
      }
      if (cek.length !== cipherKeyLength) refuse(`the content key is ${cek.length} octets; the cipher needs ${cipherKeyLength}`);
      return cek;
    } catch (err) {
      reasons.push(err instanceof Error ? err.message : String(err));
    }
  }
  return refuse(reasons.length ? reasons.join('; ') : 'there is no EncryptedKey');
}

/**
 * Decrypts `encrypted` (an `<xenc:EncryptedData>` itself, or an element holding one: EncryptedAssertion,
 * EncryptedID, EncryptedAttribute) and returns the plaintext XML. The content key is looked for inside
 * the EncryptedData's KeyInfo and, as many identity providers place it, beside the EncryptedData. Any
 * failure is a `decryption` SamlError with the message {@link DECRYPTION_FAILED}; its cause says why.
 */
export function decryptElement(encrypted: Element, key: KeyObject, options: DecryptOptions = {}): string {
  try {
    const data = is(encrypted, NS.xenc, 'EncryptedData') ? encrypted : child(encrypted, NS.xenc, 'EncryptedData');
    if (!data) refuse(`<${encrypted.localName}> has no EncryptedData`);
    const method = child(data, NS.xenc, 'EncryptionMethod');
    const uri = method ? attr(method, 'Algorithm') ?? '' : '';
    const gcm = GCM[uri];
    const cbc = CBC[uri];
    if (cbc && !options.allowCbc) refuse(`the content is encrypted with ${uri}, and AES-CBC is accepted only with allowCbc`);
    const cipher = gcm ?? cbc ?? refuse(`the content is encrypted with ${uri || '(none)'}, which is not supported`);
    const cek = contentKey(encrypted, key, cipher.keyLength);
    const cipherData = child(data, NS.xenc, 'CipherData');
    const bytes = b64(cipherData ? child(cipherData, NS.xenc, 'CipherValue') : undefined);
    if (gcm) {
      if (bytes.length < 12 + 16) refuse('the ciphertext is too short');
      const decipher = createDecipheriv(gcm.name as 'aes-256-gcm', cek, bytes.subarray(0, 12));
      decipher.setAuthTag(bytes.subarray(bytes.length - 16));
      return Buffer.concat([decipher.update(bytes.subarray(12, bytes.length - 16)), decipher.final()]).toString('utf8');
    }
    if (bytes.length < 32 || bytes.length % 16) refuse('the ciphertext is not a whole number of blocks');
    const decipher = createDecipheriv(cbc!.name, cek, bytes.subarray(0, 16));
    decipher.setAutoPadding(false);
    const plain = Buffer.concat([decipher.update(bytes.subarray(16)), decipher.final()]);
    // XML Encryption's padding: the last octet is the pad length; the other pad octets are arbitrary.
    const pad = plain[plain.length - 1] ?? 0;
    if (pad < 1 || pad > 16) refuse('the decrypted content is not padded as XML Encryption pads it');
    return plain.subarray(0, plain.length - pad).toString('utf8');
  } catch (err) {
    throw new SamlError('decryption', DECRYPTION_FAILED, { cause: err });
  }
}
