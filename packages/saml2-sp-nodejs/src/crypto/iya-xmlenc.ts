// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The iya XML Encryption provider: this library's own node:crypto decryption, moved here unchanged from
// src/encryption.ts, for what xml-encryption 6.0.2 does not support (src/crypto/algorithms.ts):
//
//   EC P-256, P-384, P-521    xmlenc11#ECDH-ES key agreement, xmlenc11#ConcatKDF (SHA-256/384/512), the
//                             derived key unwrapping the content key with xmlenc#kw-aes128/192/256.
//   ML-KEM-512, -768, -1024   the 2026/08 xmldsig-more#ml-kem-* URIs: ML-KEM decapsulation, then HKDF
//                             (hmac-sha256/384/512) whose output is the content key itself.
//   RSA-OAEP                  with the SHA-384 message digest (any MGF1 hash), or with AES-192 content:
//                             RFC 8017 decoding over the raw RSA result.
//   AES-192-GCM, AES-192-CBC  and the content of everything above, AES-GCM and AES-CBC at every size.
//
// What is accepted (key types, the ECDH-ES and ML-KEM structure, AES-CBC only with allowCbc, the digest
// and MGF lists) is decided by src/encryption.ts before this is called, and every throw becomes its one
// error.

import {
  createDecipheriv, createHash, createPublicKey, constants, decapsulate, diffieHellman, hkdfSync,
  privateDecrypt, timingSafeEqual, type KeyObject,
} from 'node:crypto';
import { NS, attr, child, text } from '../xml.ts';
import type { XmlDecryption, XmlDecryptionProvider } from './providers.ts';

const DSIG11 = 'http://www.w3.org/2009/xmldsig11#';
const DSIG_MORE_2021 = 'http://www.w3.org/2021/04/xmldsig-more#';

const CONTENT: Record<string, { name: string; gcm: boolean }> = {
  'http://www.w3.org/2009/xmlenc11#aes128-gcm': { name: 'aes-128-gcm', gcm: true },
  'http://www.w3.org/2009/xmlenc11#aes192-gcm': { name: 'aes-192-gcm', gcm: true },
  'http://www.w3.org/2009/xmlenc11#aes256-gcm': { name: 'aes-256-gcm', gcm: true },
  'http://www.w3.org/2001/04/xmlenc#aes128-cbc': { name: 'aes-128-cbc', gcm: false },
  'http://www.w3.org/2001/04/xmlenc#aes192-cbc': { name: 'aes-192-cbc', gcm: false },
  'http://www.w3.org/2001/04/xmlenc#aes256-cbc': { name: 'aes-256-cbc', gcm: false },
};

const RSA_OAEP_MGF1P = 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p';
const RSA_OAEP = 'http://www.w3.org/2009/xmlenc11#rsa-oaep';
const ECDH_ES = 'http://www.w3.org/2009/xmlenc11#ECDH-ES';
const CONCAT_KDF = 'http://www.w3.org/2009/xmlenc11#ConcatKDF';
const HKDF = 'http://www.w3.org/2021/04/xmldsig-more#hkdf';
const KEY_WRAP: Record<string, { name: string; keyLength: number }> = {
  'http://www.w3.org/2001/04/xmlenc#kw-aes128': { name: 'id-aes128-wrap', keyLength: 16 },
  'http://www.w3.org/2001/04/xmlenc#kw-aes192': { name: 'id-aes192-wrap', keyLength: 24 },
  'http://www.w3.org/2001/04/xmlenc#kw-aes256': { name: 'id-aes256-wrap', keyLength: 32 },
};
const ML_KEM_URI: Record<string, string> = {
  'http://www.w3.org/2026/08/xmldsig-more#ml-kem-512': 'ml-kem-512',
  'http://www.w3.org/2026/08/xmldsig-more#ml-kem-768': 'ml-kem-768',
  'http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024': 'ml-kem-1024',
};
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

function unwrapEcdh(encryptedKey: Element, alg: string, key: KeyObject): Buffer {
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

/** The content key from one EncryptedKey, whose method src/encryption.ts has already matched to the key. */
function contentKey(input: XmlDecryption, key: KeyObject): Buffer {
  const alg = input.keyAlgorithm;
  if (alg === RSA_OAEP_MGF1P || alg === RSA_OAEP) return unwrapRsa(input.encryptedKey, input.keyMethod, alg, key);
  if (KEY_WRAP[alg]) return unwrapEcdh(input.encryptedKey, alg, key);
  const type = ML_KEM_URI[alg];
  if (type) return decapsulateMlKem(input.encryptedKey, input.keyMethod, type, key, input.cipherKeyLength);
  return refuse(`the content key is transported with ${alg || '(none)'}, which is not routed to this provider`);
}

export const iyaXmlDecryption: XmlDecryptionProvider = Object.freeze({
  decrypt: (input: XmlDecryption, key: KeyObject): string => {
    const cipher = CONTENT[input.contentAlgorithm] ?? refuse(`the content is encrypted with ${input.contentAlgorithm}, which is not routed to this provider`);
    const cek = contentKey(input, key);
    if (cek.length !== input.cipherKeyLength) refuse(`the content key is ${cek.length} octets; the cipher needs ${input.cipherKeyLength}`);
    const bytes = input.cipherValue;
    if (cipher.gcm) {
      if (bytes.length < 12 + 16) refuse('the ciphertext is too short');
      const decipher = createDecipheriv(cipher.name as 'aes-256-gcm', cek, bytes.subarray(0, 12));
      decipher.setAuthTag(bytes.subarray(bytes.length - 16));
      return Buffer.concat([decipher.update(bytes.subarray(12, bytes.length - 16)), decipher.final()]).toString('utf8');
    }
    if (bytes.length < 32 || bytes.length % 16) refuse('the ciphertext is not a whole number of blocks');
    const decipher = createDecipheriv(cipher.name, cek, bytes.subarray(0, 16));
    decipher.setAutoPadding(false);
    const plain = Buffer.concat([decipher.update(bytes.subarray(16)), decipher.final()]);
    // XML Encryption's padding: the last octet is the pad length; the other pad octets are arbitrary.
    const pad = plain[plain.length - 1] ?? 0;
    if (pad < 1 || pad > 16) refuse('the decrypted content is not padded as XML Encryption pads it');
    return plain.subarray(0, plain.length - pad).toString('utf8');
  },
});
