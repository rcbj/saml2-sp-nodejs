// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The standard XML Encryption provider: xml-encryption decrypts RSA-OAEP key transport (xmlenc#rsa-oaep-mgf1p,
// xmlenc11#rsa-oaep with its MGF, the OAEP label) and AES-128/256-GCM content.
//
// xml-encryption reads elements by local name, so it is never given received XML. The EncryptedKey and the
// EncryptedData it decrypts are REBUILT from what src/encryption.ts validated: the key method's Algorithm,
// its DigestMethod, MGF and OAEPparams, the key's CipherValue, the content Algorithm and the content's
// CipherValue. Every URI comes from the algorithm table and every value is re-encoded base64, so nothing
// of the received document reaches xml-encryption's parser as markup. Its insecure-algorithm refusal is
// always on: AES-CBC is routed to the iya provider instead, and RSA PKCS#1 v1.5 and Triple DES have no row.
// Its decrypt() calls back before it returns; test/crypto-providers.test.ts holds it to that.

import { createRequire } from 'node:module';
import type { KeyObject } from 'node:crypto';
import { NS } from '../xml.ts';
import type { XmlDecryption, XmlDecryptionProvider } from './providers.ts';

interface XmlEncryption {
  decrypt(
    xml: string,
    options: { key: string; disallowDecryptionWithInsecureAlgorithm: boolean; warnInsecureAlgorithm: boolean },
    callback: (err: Error | null, result?: string) => void,
  ): void;
}

// xml-encryption is CommonJS and has no type declarations; this is the one function used.
const xmlenc = createRequire(import.meta.url)('xml-encryption') as XmlEncryption;

const XENC11 = 'http://www.w3.org/2009/xmlenc11#';

/** One call of xml-encryption's decrypt(), which answers through its callback before it returns. */
export function decryptNow(document: string, key: string): string {
  let outcome: { err: Error | null; result?: string } | undefined;
  xmlenc.decrypt(document, { key, disallowDecryptionWithInsecureAlgorithm: true, warnInsecureAlgorithm: false }, (err, result) => {
    outcome = { err, result };
  });
  if (!outcome) throw new Error('xml-encryption did not answer synchronously');
  if (outcome.err) throw outcome.err;
  if (typeof outcome.result !== 'string') throw new Error('xml-encryption returned no plaintext');
  return outcome.result;
}

export const standardXmlDecryption: XmlDecryptionProvider = Object.freeze({
  decrypt: (input: XmlDecryption, key: KeyObject): string => {
    const r = input.rebuilt;
    const method = `<xenc:EncryptionMethod Algorithm="${input.keyAlgorithm}">`
      + (r.digest ? `<ds:DigestMethod Algorithm="${r.digest}"/>` : '')
      + (r.mgf ? `<xenc11:MGF Algorithm="${r.mgf}"/>` : '')
      + (r.oaepParams ? `<xenc:OAEPparams>${r.oaepParams.toString('base64')}</xenc:OAEPparams>` : '')
      + '</xenc:EncryptionMethod>';
    const document = `<xenc:EncryptedData xmlns:xenc="${NS.xenc}" xmlns:xenc11="${XENC11}" xmlns:ds="${NS.ds}">`
      + `<xenc:EncryptionMethod Algorithm="${input.contentAlgorithm}"/>`
      + `<ds:KeyInfo><xenc:EncryptedKey>${method}<xenc:CipherData><xenc:CipherValue>${r.keyCipherValue.toString('base64')}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>`
      + `<xenc:CipherData><xenc:CipherValue>${input.cipherValue.toString('base64')}</xenc:CipherValue></xenc:CipherData>`
      + '</xenc:EncryptedData>';
    return decryptNow(document, key.export({ type: 'pkcs8', format: 'pem' }).toString());
  },
});
