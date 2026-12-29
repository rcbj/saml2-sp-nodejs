// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The two provider interfaces. Each has a standard adapter (a maintained library) and an iya adapter
// (this library's own node:crypto code); src/crypto/algorithms.ts says which one runs for an algorithm.
// A provider does cryptography only: what is acceptable is decided before it is called.

import type { KeyObject } from 'node:crypto';
import type { Jwk, Spec } from '../ssf/jws.ts';

/** One JWS signature check, with one key the caller has already chosen and judged fit. */
export interface JwsCheck {
  /** The compact JWS as received. */
  token: string;
  alg: string;
  spec: Spec;
  jwk: Jwk;
  /** The JWS signing input, `header.payload`, as ASCII. */
  data: Buffer;
  /** The decoded signature. */
  signature: Buffer;
}

export interface JoseProvider {
  /** True when the signature verifies; false when it does not. Throws when the key cannot be used. */
  verify(check: JwsCheck): Promise<boolean>;
}

export interface XmlSignatureProvider {
  /** Verifies a base64 SignatureValue over `data` (the canonical SignedInfo, or a Redirect query). */
  verify(uri: string, data: Buffer, key: KeyObject, signatureValue: string): boolean;
  /** Signs `data`; base64. */
  sign(uri: string, data: Buffer, key: KeyObject): string;
  /** A Reference digest over canonical XML; base64. */
  digest(uri: string, xml: string): string;
}

/** One XML Encryption attempt: one EncryptedKey, and the EncryptedData it is for. */
export interface XmlDecryption {
  encryptedKey: Element;
  /** The EncryptedKey's EncryptionMethod element, and its Algorithm. */
  keyMethod: Element;
  keyAlgorithm: string;
  /** The EncryptedData's EncryptionMethod Algorithm, and its decoded CipherValue. */
  contentAlgorithm: string;
  cipherValue: Buffer;
  /** The content cipher's key length in octets. */
  cipherKeyLength: number;
  allowCbc: boolean;
  /** What src/encryption.ts read and validated from the EncryptedKey, for a provider that rebuilds it. */
  rebuilt: { digest?: string; mgf?: string; oaepParams?: Buffer; keyCipherValue: Buffer };
}

export interface XmlDecryptionProvider {
  /** The plaintext XML. Throws on any failure; the caller turns every throw into the one decryption error. */
  decrypt(input: XmlDecryption, key: KeyObject): string;
}
