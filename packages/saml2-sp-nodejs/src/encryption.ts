// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Decrypting an <saml:EncryptedAssertion>, <saml:EncryptedID>, <saml:EncryptedAttribute> or a bare
// <xenc:EncryptedData> (XML Encryption 1.1). The content key reaches this service provider one of three
// ways, by its key's type:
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
//
// What is accepted is decided here. The cryptography is a provider's, by the algorithm table
// (src/crypto/algorithms.ts): xml-encryption (src/crypto/standard-xmlenc.ts) when the key transport, its
// OAEP digest and the content cipher all have a standard row (RSA-OAEP with AES-128/256-GCM), and this
// library's own node:crypto code (src/crypto/iya-xmlenc.ts) otherwise: ECDH-ES, ML-KEM, the SHA-384 OAEP
// digest, AES-192 and AES-CBC.

import type { KeyObject } from 'node:crypto';
import { providerOf } from './crypto/algorithms.ts';
import { iyaXmlDecryption } from './crypto/iya-xmlenc.ts';
import type { XmlDecryption, XmlDecryptionProvider } from './crypto/providers.ts';
import { standardXmlDecryption } from './crypto/standard-xmlenc.ts';
import { SamlError } from './errors.ts';
import { NS, attr, child, descendants, is, text } from './xml.ts';

/** The one message every decryption failure carries. */
export const DECRYPTION_FAILED = 'the encrypted XML could not be decrypted';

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

const SHA1 = 'http://www.w3.org/2000/09/xmldsig#sha1';

/**
 * Refuses an element whose children include one of these local names in another namespace, or one of
 * them twice: a reader that matches by local name, or takes the first match, then reads what was checked.
 */
function oneOfEach(el: Element, expected: Readonly<Record<string, string>>, what: string): void {
  const seen = new Set<string>();
  for (let n = el.firstChild; n; n = n.nextSibling) {
    if (n.nodeType !== 1) continue;
    const c = n as Element;
    const ns = Object.hasOwn(expected, c.localName) ? expected[c.localName] : undefined;
    if (ns === undefined) continue;
    if (c.namespaceURI !== ns) refuse(`${what} has a ${c.localName} in the namespace ${c.namespaceURI ?? '(none)'}`);
    if (seen.has(c.localName)) refuse(`${what} has more than one ${c.localName}`);
    seen.add(c.localName);
  }
}

const DATA_CHILDREN = Object.freeze({ EncryptionMethod: NS.xenc, KeyInfo: NS.ds, CipherData: NS.xenc });
const KEY_CHILDREN = Object.freeze({ EncryptionMethod: NS.xenc, KeyInfo: NS.ds, CipherData: NS.xenc });
const METHOD_CHILDREN = Object.freeze({ DigestMethod: NS.ds, MGF: NS.xenc11, OAEPparams: NS.xenc, KeySize: NS.xenc });
const CIPHER_DATA_CHILDREN = Object.freeze({ CipherValue: NS.xenc, CipherReference: NS.xenc });

/** The CipherValue of an EncryptedData or EncryptedKey, after its structure is checked. */
function cipherValueOf(el: Element, what: string): Buffer {
  const cipherData = child(el, NS.xenc, 'CipherData');
  if (cipherData) oneOfEach(cipherData, CIPHER_DATA_CHILDREN, `${what}'s CipherData`);
  return b64(cipherData ? child(cipherData, NS.xenc, 'CipherValue') : undefined);
}
const PROVIDERS: Readonly<Record<'standard' | 'iya', XmlDecryptionProvider>> = Object.freeze({ standard: standardXmlDecryption, iya: iyaXmlDecryption });

/**
 * Checks one EncryptedKey against the key and the lists above, as before any cryptography, and returns
 * the provider that runs it: the standard one only when every algorithm involved has a standard row.
 */
function route(
  encryptedKey: Element, method: Element | undefined, alg: string, key: KeyObject, contentAlgorithm: string, rebuilt: XmlDecryption['rebuilt'],
): XmlDecryptionProvider {
  const type = key.asymmetricKeyType ?? '';
  oneOfEach(encryptedKey, KEY_CHILDREN, 'the EncryptedKey');
  if (method) oneOfEach(method, METHOD_CHILDREN, 'the EncryptedKey\'s EncryptionMethod');
  rebuilt.keyCipherValue = cipherValueOf(encryptedKey, 'the EncryptedKey');
  const routes = [providerOf('xmlenc-content', contentAlgorithm)];
  if (alg === RSA_OAEP_MGF1P || alg === RSA_OAEP) {
    if (type !== 'rsa') refuse(`${alg} needs an RSA key`);
    const digestMethod = child(method!, NS.ds, 'DigestMethod');
    const digestAlg = digestMethod ? attr(digestMethod, 'Algorithm') || undefined : undefined;
    if (digestAlg && !DIGESTS[digestAlg]) refuse(`the OAEP digest ${digestAlg} is not supported`);
    const mgfEl = child(method!, NS.xenc11, 'MGF');
    // rsa-oaep-mgf1p fixes MGF1 to SHA-1: an MGF beside it is refused (XML Encryption 1.1 section 5.5.2).
    if (mgfEl && alg === RSA_OAEP_MGF1P) refuse(`an MGF is not allowed with ${alg}`);
    const mgfAlg = mgfEl ? attr(mgfEl, 'Algorithm') || undefined : undefined;
    if (mgfAlg && !MGFS[mgfAlg]) refuse(`the OAEP mask generation function ${mgfAlg} is not supported`);
    const params = child(method!, NS.xenc, 'OAEPparams');
    rebuilt.digest = digestAlg;
    rebuilt.mgf = mgfAlg;
    rebuilt.oaepParams = params ? b64(params) : undefined;
    routes.push(providerOf('xmlenc-key', alg), providerOf('xmlenc-oaep-digest', digestAlg ?? SHA1));
  } else if (KEY_WRAP[alg]) {
    if (type !== 'ec') refuse('ECDH-ES needs an EC key');
    routes.push(providerOf('xmlenc-key', alg));
  } else if (Object.values(ML_KEM).includes(alg)) {
    if (ML_KEM[type] !== alg) refuse(`${alg} needs that ML-KEM key`);
    routes.push(providerOf('xmlenc-key', alg));
  } else {
    refuse(`the content key is transported with ${alg || '(none)'}, which is not accepted`);
  }
  return PROVIDERS[routes.every((r) => r === 'standard') ? 'standard' : 'iya'];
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
    oneOfEach(data, DATA_CHILDREN, 'the EncryptedData');
    const method = child(data, NS.xenc, 'EncryptionMethod');
    const uri = method ? attr(method, 'Algorithm') ?? '' : '';
    const gcm = GCM[uri];
    const cbc = CBC[uri];
    if (cbc && !options.allowCbc) refuse(`the content is encrypted with ${uri}, and AES-CBC is accepted only with allowCbc`);
    const cipher = gcm ?? cbc ?? refuse(`the content is encrypted with ${uri || '(none)'}, which is not supported`);
    const bytes = cipherValueOf(data, 'the EncryptedData');
    if (gcm && bytes.length < 12 + 16) refuse('the ciphertext is too short');
    if (cbc && (bytes.length < 32 || bytes.length % 16)) refuse('the ciphertext is not a whole number of blocks');
    // The first EncryptedKey made for this key's type that opens, wherever it is: inside the
    // EncryptedData's KeyInfo or, as many identity providers place it, beside the EncryptedData.
    const reasons: string[] = [];
    for (const encryptedKey of descendants(encrypted, NS.xenc, 'EncryptedKey')) {
      const keyMethod = child(encryptedKey, NS.xenc, 'EncryptionMethod');
      const keyAlgorithm = keyMethod ? attr(keyMethod, 'Algorithm') ?? '' : '';
      try {
        const rebuilt: XmlDecryption['rebuilt'] = { keyCipherValue: Buffer.alloc(0) };
        const provider = route(encryptedKey, keyMethod, keyAlgorithm, key, uri, rebuilt);
        return provider.decrypt({
          encryptedKey, keyMethod: keyMethod!, keyAlgorithm, contentAlgorithm: uri, cipherValue: bytes,
          cipherKeyLength: cipher.keyLength, allowCbc: !!options.allowCbc, rebuilt,
        }, key);
      } catch (err) {
        reasons.push(err instanceof Error ? err.message : String(err));
      }
    }
    return refuse(reasons.length ? reasons.join('; ') : 'there is no EncryptedKey');
  } catch (err) {
    throw new SamlError('decryption', DECRYPTION_FAILED, { cause: err });
  }
}
