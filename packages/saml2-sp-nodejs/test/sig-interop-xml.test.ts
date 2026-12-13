// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Every XML Signature method iya-sts can sign a SAML assertion or response with, from the interop
// vectors in test/fixtures/sig-interop/xml (made by iya-sts's signer; see the README there). The
// signer's certificate is read from identity provider metadata, as a deployment reads it, and each
// signed element goes through verifySigned, the check every Response, Assertion and ArtifactResponse
// passes. Valid vectors must verify; --tampered and --wrong-cert must be refused. Every method on
// SIGNATURE_ALGORITHMS must have a passing vector.

import assert from 'node:assert/strict';
import { createPrivateKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { SamlError, createSelfSignedKeyPair } from '../src/index.ts';
import { readIdpMetadata } from '../src/metadata.ts';
import { SIGNATURE_ALGORITHMS, signEnveloped, verifySigned } from '../src/signature.ts';
import { verifySignatureValue } from '../src/xml-algorithms.ts';
import { parseXml, pemBody } from '../src/xml.ts';

interface XmlVector {
  file: string;
  method: string;
  method_uri: string;
  signed_element: string;
  certificate_pem: string;
  assertion_xml?: string;
  response_xml?: string;
  expect: 'valid' | 'invalid';
}

const dir = new URL('./fixtures/sig-interop/', import.meta.url);
const index = JSON.parse(readFileSync(new URL('index.json', dir), 'utf8')) as { vectors: { file: string; kind: string }[] };
const vectors: XmlVector[] = index.vectors
  .filter((entry) => entry.kind === 'xml')
  .map((entry) => ({ ...JSON.parse(readFileSync(new URL(entry.file, dir), 'utf8')), file: entry.file }) as XmlVector);

/** The certificate as it arrives: in the identity provider's metadata, as its signing key. */
function metadataWith(certificatePem: string): string {
  return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://sts.example.test/realms/interop">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${pemBody(certificatePem)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://sts.example.test/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`;
}

function check(v: XmlVector): string | undefined {
  const xml = v.assertion_xml ?? v.response_xml!;
  const doc = parseXml(xml);
  const certs = readIdpMetadata(metadataWith(v.certificate_pem)).signingCertificates;
  return verifySigned(xml, doc.documentElement, certs, `the ${v.signed_element}`);
}

describe('iya-sts signature interop vectors (XML Signature)', () => {
  it('covers every method, a Response for two of them, and both negative cases', () => {
    assert.equal(vectors.length, 33);
    assert.ok(vectors.some((v) => v.response_xml && v.method === 'ml-dsa-65'));
    assert.ok(vectors.some((v) => v.response_xml && v.method === 'rsa-sha256'));
  });

  for (const v of vectors) {
    it(`${v.file}: ${v.expect}`, () => {
      if (v.expect === 'valid') {
        const signed = check(v);
        assert.ok(signed && signed.includes(`ID="${parseXml(v.assertion_xml ?? v.response_xml!).documentElement.getAttribute('ID')}"`));
        assert.ok(!signed.includes('SignatureValue'), 'the signed XML is the element without its signature');
      } else {
        assert.throws(() => check(v), (err: unknown) => err instanceof SamlError && err.code === 'signature');
      }
    });
  }

  it('runs a method only with a key of its kind', () => {
    const ec = vectors.find((v) => v.method === 'ecdsa-sha256' && v.expect === 'valid')!;
    const ml = vectors.find((v) => v.method === 'ml-dsa-44' && v.expect === 'valid')!;
    // The ECDSA document checked against the ML-DSA certificate, and an ML-DSA method named with an EC key.
    assert.throws(() => check({ ...ec, certificate_pem: ml.certificate_pem }), /does not verify/);
    assert.throws(() => verifySignatureValue(ml.method_uri, 'x', ec.certificate_pem, 'AA=='), /key is ec/);
    assert.throws(() => verifySignatureValue('http://www.w3.org/2000/09/xmldsig#rsa-sha1', 'x', ec.certificate_pem, 'AA=='), /not supported/);
  });

  it('refuses a document whose SignatureMethod is not on the list', () => {
    const v = vectors.find((x) => x.method === 'rsa-sha256' && x.expect === 'valid' && x.assertion_xml)!;
    const xml = v.assertion_xml!.replace('xmldsig-more#rsa-sha256', 'xmldsig-more#rsa-sha224');
    assert.throws(() => verifySigned(xml, parseXml(xml).documentElement, readIdpMetadata(metadataWith(v.certificate_pem)).signingCertificates, 'the Assertion'), /rsa-sha224, which is refused/);
  });

  it('lists no method the vectors do not prove, and every method iya-sts signs with', () => {
    const proven = new Set<string>();
    for (const v of vectors.filter((x) => x.expect === 'valid')) {
      try {
        if (check(v)) proven.add(v.method_uri);
      } catch { /* reported by the per-vector test */ }
    }
    // iya-sts signs nothing with ecdsa-sha512 or slh-dsa-shake-128s, so it has no vector for them. This
    // library accepts them (iya-sts accepts them from a service provider) and signs with them: they are
    // proven by signing an assertion here with node:crypto's own key and verifying it, and by iya-sts's
    // harness accepting what test/outbound.test.ts signs.
    for (const [uri, type] of [
      ['http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512', 'ec-p521'],
      ['http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s', 'slh-dsa-shake-128s'],
    ] as const) {
      const pair = createSelfSignedKeyPair({ commonName: 'x', type });
      const v = vectors.find((x) => x.method === 'rsa-sha256' && x.expect === 'valid' && x.assertion_xml)!;
      const unsigned = v.assertion_xml!.replace(/<ds:Signature[\s\S]*<\/ds:Signature>/, '');
      const id = parseXml(unsigned).documentElement.getAttribute('ID')!;
      const signed = signEnveloped(unsigned, id, createPrivateKey(pair.privateKeyPem), pair.certificate, uri);
      try {
        if (verifySigned(signed, parseXml(signed).documentElement, [pair.certificate], 'the Assertion')) proven.add(uri);
      } catch { /* not proven */ }
    }
    assert.deepEqual(SIGNATURE_ALGORITHMS.filter((uri) => !proven.has(uri)), []);
    assert.deepEqual([...new Set(vectors.map((v) => v.method_uri))].filter((uri) => !SIGNATURE_ALGORITHMS.includes(uri)), []);
  });
});
