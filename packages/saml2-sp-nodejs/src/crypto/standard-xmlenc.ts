// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The standard XML Encryption provider: xml-encryption decrypts RSA-OAEP key transport (xmlenc#rsa-oaep-mgf1p,
// xmlenc11#rsa-oaep with its MGF, the OAEP label) and AES-128/256 GCM or CBC content.
//
// xml-encryption reads the EncryptedKey from the EncryptedData's KeyInfo, so it is handed a document
// that holds exactly the one EncryptedKey src/encryption.ts chose, the content algorithm src/encryption.ts
// has already accepted, and the CipherValue: nothing of the received document besides the EncryptedKey,
// which it reads as it was received. It is called with its insecure-algorithm switch on unless AES-CBC
// was allowed; RSA PKCS#1 v1.5 and Triple DES never reach it (they have no row in the algorithm table).
// Its decrypt() calls back before it returns.

import { createRequire } from 'node:module';
import type { KeyObject } from 'node:crypto';
import { NS, serialize } from '../xml.ts';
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

export const standardXmlDecryption: XmlDecryptionProvider = Object.freeze({
  decrypt: (input: XmlDecryption, key: KeyObject): string => {
    const document = `<xenc:EncryptedData xmlns:xenc="${NS.xenc}" xmlns:ds="${NS.ds}">`
      + `<xenc:EncryptionMethod Algorithm="${input.contentAlgorithm}"/>`
      + `<ds:KeyInfo>${serialize(input.encryptedKey)}</ds:KeyInfo>`
      + `<xenc:CipherData><xenc:CipherValue>${input.cipherValue.toString('base64')}</xenc:CipherValue></xenc:CipherData>`
      + '</xenc:EncryptedData>';
    let outcome: { err: Error | null; result?: string } | undefined;
    xmlenc.decrypt(document, {
      key: key.export({ type: 'pkcs8', format: 'pem' }).toString(),
      disallowDecryptionWithInsecureAlgorithm: !input.allowCbc,
      warnInsecureAlgorithm: false,
    }, (err, result) => { outcome = { err, result }; });
    if (!outcome) throw new Error('xml-encryption did not answer synchronously');
    if (outcome.err) throw outcome.err;
    if (typeof outcome.result !== 'string') throw new Error('xml-encryption returned no plaintext');
    return outcome.result;
  },
});
