// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The standard XML Signature provider: xml-crypto's own signature methods (RsaSha256, RsaSha512) and
// digests (Sha256, Sha512), the ones it ships that this library accepts. Its SHA-1, HMAC and
// RSASSA-PSS methods are never routed here. src/xml-algorithms.ts registers every accepted method on
// each SignedXml, with the key checks above this provider.

import type { KeyObject } from 'node:crypto';
import { Sha256, Sha512 } from 'xml-crypto/lib/hash-algorithms.js';
import { RsaSha256, RsaSha512 } from 'xml-crypto/lib/signature-algorithms.js';
import type { XmlSignatureProvider } from './providers.ts';

const MORE = 'http://www.w3.org/2001/04/xmldsig-more#';
const XENC = 'http://www.w3.org/2001/04/xmlenc#';

interface Method {
  getSignature(signedInfo: Buffer, privateKey: KeyObject): string;
  verifySignature(material: string, key: KeyObject, signatureValue: string): boolean;
}

// One instance of each: xml-crypto's methods hold no state between calls.
const METHODS: Readonly<Record<string, Method>> = Object.freeze({
  [`${MORE}rsa-sha256`]: new RsaSha256() as Method,
  [`${MORE}rsa-sha512`]: new RsaSha512() as Method,
});

const DIGESTS: Readonly<Record<string, { getHash(xml: string): string }>> = Object.freeze({
  [`${XENC}sha256`]: new Sha256(),
  [`${XENC}sha512`]: new Sha512(),
});

function method(uri: string): Method {
  const m = METHODS[uri];
  if (!m) throw new Error(`the signature method ${uri} is not routed to xml-crypto`);
  return m;
}

export const standardXmlSignature: XmlSignatureProvider = Object.freeze({
  // xml-crypto's method feeds `material` to node:crypto's Verify, which takes the octets as they are; it
  // is typed as a string because xml-crypto itself always passes the canonical SignedInfo as one.
  verify: (uri: string, data: Buffer, key: KeyObject, signatureValue: string): boolean =>
    method(uri).verifySignature(data as unknown as string, key, signatureValue.replace(/\s+/g, '')),
  sign: (uri: string, data: Buffer, key: KeyObject): string => method(uri).getSignature(data, key),
  digest: (uri: string, xml: string): string => {
    const d = DIGESTS[uri];
    if (!d) throw new Error(`the digest ${uri} is not routed to xml-crypto`);
    return d.getHash(xml);
  },
});
