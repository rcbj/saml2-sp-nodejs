// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The HTTP-Redirect binding's query signature (SigAlg and Signature over the query string as it
// arrived) under the same rules as an XML Signature: the same method URIs, each method run only with a
// key of its own kind, RSA keys of 2048 bits or more, and the same signature encodings. Every case goes
// through ServiceProvider.acs on a GET, with the signer's certificate in the identity provider's
// metadata, as a deployment configures it. Keys and certificates are made here with node:crypto.

import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';
import { deflateRawSync } from 'node:zlib';
import { describe, it } from 'node:test';
import { SamlError, ServiceProvider } from '../src/index.ts';
import { ACS, IDP_ENTITY, SP_CERT, SP_ENTITY, SP_KEY, assertionXml, responseXml } from './stub-idp.ts';

const MORE = 'http://www.w3.org/2001/04/xmldsig-more#';
const PQ = 'http://www.w3.org/2026/08/xmldsig-more#';

// --- a minimal X.509 certificate around any public key. SAML metadata uses the certificate only as a
// container for the key, so the issuer's signature (here a throwaway RSA key's) is never checked.
const len = (n: number) => {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
};
const tlv = (tag: number, ...c: Buffer[]) => { const b = Buffer.concat(c); return Buffer.concat([Buffer.from([tag]), len(b.length), b]); };
const seq = (...c: Buffer[]) => tlv(0x30, ...c);
const SHA256_RSA = seq(tlv(0x06, Buffer.from('2a864886f70d01010b', 'hex')), Buffer.from([0x05, 0x00]));
const CN = seq(tlv(0x31, seq(tlv(0x06, Buffer.from('550403', 'hex')), tlv(0x0c, Buffer.from('redirect test idp')))));
const utc = (d: Date) => tlv(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));
const issuerKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;

function certificateFor(publicKey: KeyObject): string {
  const tbs = seq(
    tlv(0xa0, tlv(0x02, Buffer.from([0x02]))),
    tlv(0x02, Buffer.from([0x01])),
    SHA256_RSA, CN,
    seq(utc(new Date(Date.now() - 60_000)), utc(new Date(Date.now() + 86_400_000))),
    CN,
    publicKey.export({ type: 'spki', format: 'der' }),
  );
  const der = seq(tbs, SHA256_RSA, tlv(0x03, Buffer.from([0]), sign('sha256', tbs, issuerKey)));
  return `-----BEGIN CERTIFICATE-----\n${der.toString('base64').replace(/(.{64})/g, '$1\n')}\n-----END CERTIFICATE-----\n`;
}

function metadataWith(certificatePem: string): string {
  const body = certificatePem.replace(/-----(BEGIN|END) CERTIFICATE-----|\s+/g, '');
  return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="${IDP_ENTITY}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${body}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.test/saml2/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`;
}

type Signer = (data: Buffer) => Buffer;

/**
 * The query of a Response sent on HTTP-Redirect, with SigAlg `sigAlg` and `signer`'s signature. Neither
 * the Response nor its assertion carries an XML signature: the query signature alone authenticates it.
 */
function query(sigAlg: string, signer: Signer): string {
  const parts = [
    `SAMLResponse=${encodeURIComponent(deflateRawSync(Buffer.from(responseXml({ inResponseTo: '_r', assertion: assertionXml({ inResponseTo: '_r' }).xml }))).toString('base64'))}`,
    `RelayState=${encodeURIComponent('/there')}`,
    `SigAlg=${encodeURIComponent(sigAlg)}`,
  ];
  const signed = parts.join('&');
  return `${signed}&Signature=${encodeURIComponent(signer(Buffer.from(signed, 'utf8')).toString('base64'))}`;
}

async function acs(publicKey: KeyObject, sigAlg: string, signer: Signer) {
  const sp = await ServiceProvider.create({
    entityId: SP_ENTITY, acsUrl: ACS, privateKey: SP_KEY, certificate: SP_CERT,
    idpMetadata: metadataWith(certificateFor(publicKey)),
    // The assertion is unsigned, so the query signature is the only thing that authenticates the Response.
    wantAssertionsSigned: false,
  });
  return sp.acs({ method: 'GET', url: `/saml/acs?${query(sigAlg, signer)}` }, { requestId: '_r' });
}

async function refused(p: Promise<unknown>) {
  await assert.rejects(p, (err: unknown) => {
    assert.ok(err instanceof SamlError, `expected a SamlError, got ${String(err)}`);
    assert.equal(err.code, 'signature', err.message);
    // Refused by the query signature check, not by anything later.
    assert.match(err.message, /^the query (string signature does not verify|is signed with)/);
    return true;
  });
}

const rsa = (bits: number) => generateKeyPairSync('rsa', { modulusLength: bits });
const ec = (namedCurve: string) => generateKeyPairSync('ec', { namedCurve });
const pq = (type: 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87' | 'slh-dsa-sha2-128s') => generateKeyPairSync(type as never) as unknown as { publicKey: KeyObject; privateKey: KeyObject };

const withHash = (hash: string, key: KeyObject, dsaEncoding?: 'der' | 'ieee-p1363'): Signer =>
  (data) => sign(hash, data, dsaEncoding ? { key, dsaEncoding } : key);
const pure = (key: KeyObject): Signer => (data) => sign(null, data, key);

describe('HTTP-Redirect query signature: methods and keys', () => {
  const rsa2048 = rsa(2048);
  const rsa3072 = rsa(3072);
  const p256 = ec('prime256v1');
  const p384 = ec('secp384r1');
  const ml44 = pq('ml-dsa-44');
  const ml65 = pq('ml-dsa-65');
  const ml87 = pq('ml-dsa-87');
  const slh = pq('slh-dsa-sha2-128s');

  const good: [string, string, { publicKey: KeyObject }, Signer][] = [
    ['rsa-sha256, RSA-2048', `${MORE}rsa-sha256`, rsa2048, withHash('sha256', rsa2048.privateKey)],
    ['rsa-sha384, RSA-2048', `${MORE}rsa-sha384`, rsa2048, withHash('sha384', rsa2048.privateKey)],
    ['rsa-sha512, RSA-3072', `${MORE}rsa-sha512`, rsa3072, withHash('sha512', rsa3072.privateKey)],
    ['ecdsa-sha256, P-256, raw r || s', `${MORE}ecdsa-sha256`, p256, withHash('sha256', p256.privateKey, 'ieee-p1363')],
    ['ecdsa-sha256, P-256, DER', `${MORE}ecdsa-sha256`, p256, withHash('sha256', p256.privateKey, 'der')],
    ['ecdsa-sha384, P-384, raw r || s', `${MORE}ecdsa-sha384`, p384, withHash('sha384', p384.privateKey, 'ieee-p1363')],
    ['ml-dsa-44', `${PQ}ml-dsa-44`, ml44, pure(ml44.privateKey)],
    ['ml-dsa-65', `${PQ}ml-dsa-65`, ml65, pure(ml65.privateKey)],
    ['ml-dsa-87', `${PQ}ml-dsa-87`, ml87, pure(ml87.privateKey)],
    ['slh-dsa-sha2-128s', `${PQ}slh-dsa-sha2-128s`, slh, pure(slh.privateKey)],
  ];
  for (const [label, uri, pair, signer] of good) {
    it(`verifies ${label}`, async () => {
      const who = await acs(pair.publicKey, uri, signer);
      assert.equal(who.binding, 'redirect');
      assert.equal(who.relayState, '/there');
    });
  }

  it('refuses rsa-sha256 from an RSA-1024 key, though the signature itself is sound', async () => {
    const weak = rsa(1024);
    const signer = withHash('sha256', weak.privateKey);
    assert.ok(verify('sha256', Buffer.from('x'), weak.publicKey, signer(Buffer.from('x'))));
    await refused(acs(weak.publicKey, `${MORE}rsa-sha256`, signer));
  });

  for (const encoding of ['der', 'ieee-p1363'] as const) {
    it(`refuses a query labelled rsa-sha256 that an EC key signed (${encoding})`, async () => {
      const signer = withHash('sha256', p256.privateKey, encoding);
      // node:crypto's verify alone would accept it: the key type decides, not the SigAlg.
      assert.ok(verify('sha256', Buffer.from('x'), { key: p256.publicKey, dsaEncoding: encoding }, signer(Buffer.from('x'))));
      await refused(acs(p256.publicKey, `${MORE}rsa-sha256`, signer));
    });
  }

  it('refuses a method with a key of another kind or parameter set', async () => {
    await refused(acs(ml65.publicKey, `${PQ}ml-dsa-44`, pure(ml65.privateKey)));
    await refused(acs(ml44.publicKey, `${PQ}ml-dsa-65`, pure(ml44.privateKey)));
    await refused(acs(rsa2048.publicKey, `${MORE}ecdsa-sha256`, withHash('sha256', rsa2048.privateKey)));
    await refused(acs(p256.publicKey, `${PQ}ml-dsa-44`, withHash('sha256', p256.privateKey)));
  });

  it('refuses a method the XML path does not accept', async () => {
    await refused(acs(rsa2048.publicKey, 'http://www.w3.org/2000/09/xmldsig#rsa-sha1', withHash('sha1', rsa2048.privateKey)));
    await refused(acs(rsa2048.publicKey, `${MORE}rsa-sha224`, withHash('sha224', rsa2048.privateKey)));
    await refused(acs(p256.publicKey, 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1', withHash('sha1', p256.privateKey)));
  });
});
