// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The iya XML Signature provider: this library's own node:crypto signature methods and digest, moved
// here unchanged from src/xml-algorithms.ts, for what xml-crypto 6.4.0 does not ship
// (src/crypto/algorithms.ts):
//
// - rsa-sha384 (RFC 9231): RSASSA-PKCS1-v1_5.
// - ecdsa-sha256/384/512 (RFC 9231, XML Signature 1.1 section 6.4.3): SignatureValue is the raw r || s, each
//   half the field width; a DER Ecdsa-Sig-Value is read too.
// - ml-dsa-44/65/87, slh-dsa-sha2-128s and slh-dsa-shake-128s (draft-eastlake-rfc9231bis-xmlsec-uris-11):
//   pure ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) with an empty context over the canonical SignedInfo.
// - the sha384 DigestMethod.
//
// The key has already been judged fit (its type, RSA size, EC curve) by src/xml-algorithms.ts.

import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import type { XmlSignatureProvider } from './providers.ts';

const MORE = 'http://www.w3.org/2001/04/xmldsig-more#';
const PQ = 'http://www.w3.org/2026/08/xmldsig-more#';

type Kind =
  | { kind: 'rsa'; hash: string }
  | { kind: 'ecdsa'; hash: string }
  | { kind: 'pq'; size: number };

const METHODS: Record<string, Kind> = {
  [`${MORE}rsa-sha384`]: { kind: 'rsa', hash: 'sha384' },
  [`${MORE}ecdsa-sha256`]: { kind: 'ecdsa', hash: 'sha256' },
  [`${MORE}ecdsa-sha384`]: { kind: 'ecdsa', hash: 'sha384' },
  [`${MORE}ecdsa-sha512`]: { kind: 'ecdsa', hash: 'sha512' },
  [`${PQ}ml-dsa-44`]: { kind: 'pq', size: 2420 },
  [`${PQ}ml-dsa-65`]: { kind: 'pq', size: 3309 },
  [`${PQ}ml-dsa-87`]: { kind: 'pq', size: 4627 },
  [`${PQ}slh-dsa-sha2-128s`]: { kind: 'pq', size: 7856 },
  [`${PQ}slh-dsa-shake-128s`]: { kind: 'pq', size: 7856 },
};

const DIGESTS: Record<string, string> = {
  [`${MORE}sha384`]: 'sha384',
};

const EC_FIELD: Record<string, number> = { prime256v1: 32, secp384r1: 48, secp521r1: 66 };

function method(uri: string): Kind {
  const m = METHODS[uri];
  if (!m) throw new Error(`the signature method ${uri} is not routed to this provider`);
  return m;
}

export const iyaXmlSignature: XmlSignatureProvider = Object.freeze({
  verify: (uri: string, data: Buffer, keyObject: KeyObject, signatureValue: string): boolean => {
    const m = method(uri);
    const signature = Buffer.from(signatureValue.replace(/\s+/g, ''), 'base64');
    switch (m.kind) {
      case 'rsa':
        return verify(m.hash, data, keyObject, signature);
      case 'ecdsa': {
        const field = EC_FIELD[keyObject.asymmetricKeyDetails?.namedCurve ?? '']!;
        // Raw r || s is what XML Signature 1.1 specifies; a DER value is read as well.
        if (signature.length === 2 * field) return verify(m.hash, data, { key: keyObject, dsaEncoding: 'ieee-p1363' }, signature);
        if (signature[0] !== 0x30) return false;
        try {
          return verify(m.hash, data, { key: keyObject, dsaEncoding: 'der' }, signature);
        } catch {
          return false;
        }
      }
      case 'pq':
        if (signature.length !== m.size) return false;
        // Pure ML-DSA / SLH-DSA, empty context: no SignatureContext element is read.
        return verify(null, data, keyObject, signature);
    }
  },
  sign: (uri: string, data: Buffer, keyObject: KeyObject): string => {
    const m = method(uri);
    if (m.kind === 'rsa') return sign(m.hash, data, keyObject).toString('base64');
    if (m.kind === 'ecdsa') return sign(m.hash, data, { key: keyObject, dsaEncoding: 'ieee-p1363' }).toString('base64');
    return sign(null, data, keyObject).toString('base64');
  },
  digest: (uri: string, xml: string): string => {
    const hash = DIGESTS[uri];
    if (!hash) throw new Error(`the digest ${uri} is not routed to this provider`);
    return createHash(hash).update(xml, 'utf8').digest('base64');
  },
});
