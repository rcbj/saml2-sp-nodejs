// What this service provider signs, with every XML Signature method iya-sts accepts from one that this
// library offers (sig-interop-vectors/OUTBOUND_SPEC.md section 7): the AuthnRequest on HTTP-Redirect
// (SigAlg over the query as sent) and on HTTP-POST (enveloped), the ArtifactResolve (enveloped, SOAP),
// and, with signMetadata, its metadata. Each is verified here with the library's own verifier
// (readRedirect, verifySigned); a guard fails if an offered method has no passing test.
//
// With OUTBOUND_ARTIFACTS_DIR set, every signed message is also written in the input format of
// sig-interop-vectors/outbound/tools/sts-verify.mjs (saml_redirect, saml_post, saml_metadata), so
// iya-sts's own SAML request-signature check can be run over them (outside CI: the image is not public).

import assert from 'node:assert/strict';
import { createPrivateKey } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { SIGNATURE_METHODS, SamlError, ServiceProvider, createSelfSignedKeyPair, digestMethodFor, signatureMethodFor, type KeyType, type SamlConfig } from '../src/index.ts';
import { readRedirect } from '../src/bindings.ts';
import { verifySigned } from '../src/signature.ts';
import { parseXml } from '../src/xml.ts';
import { ACS, SP_ENTITY, artifactFor, idpMetadata } from './stub-idp.ts';

const artifacts = process.env.OUTBOUND_ARTIFACTS_DIR;
if (artifacts) mkdirSync(artifacts, { recursive: true });
function artifact(name: string, body: Record<string, unknown>): void {
  if (artifacts) writeFileSync(join(artifacts, `${name}.json`), JSON.stringify(body, null, 2));
}

const MORE = 'http://www.w3.org/2001/04/xmldsig-more#';
const PQ = 'http://www.w3.org/2026/08/xmldsig-more#';
/** Every method the library signs with, the key type that signs it, and the `signatureAlgorithm` named. */
const CASES: { method: string; type: KeyType; named?: string }[] = [
  { method: `${MORE}rsa-sha256`, type: 'rsa' },
  { method: `${MORE}rsa-sha384`, type: 'rsa', named: 'rsa-sha384' },
  { method: `${MORE}rsa-sha512`, type: 'rsa', named: `${MORE}rsa-sha512` },
  { method: `${MORE}ecdsa-sha256`, type: 'ec-p256' },
  { method: `${MORE}ecdsa-sha384`, type: 'ec-p384' },
  { method: `${MORE}ecdsa-sha512`, type: 'ec-p521' },
  { method: `${PQ}ml-dsa-44`, type: 'ml-dsa-44' },
  { method: `${PQ}ml-dsa-65`, type: 'ml-dsa-65' },
  { method: `${PQ}ml-dsa-87`, type: 'ml-dsa-87' },
  { method: `${PQ}slh-dsa-sha2-128s`, type: 'slh-dsa-sha2-128s' },
  { method: `${PQ}slh-dsa-shake-128s`, type: 'slh-dsa-shake-128s' },
];
const proven = new Set<string>();

function configFor(pair: { privateKeyPem: string; certificatePem: string }, extra: Partial<SamlConfig> = {}, arsUrl?: string): SamlConfig {
  return { entityId: SP_ENTITY, acsUrl: ACS, privateKey: pair.privateKeyPem, certificate: pair.certificatePem, idpMetadata: idpMetadata(arsUrl), ...extra };
}

describe('signed requests, every method', () => {
  // An artifact resolution service that records each ArtifactResolve and resolves nothing.
  const received: string[] = [];
  let server: http.Server;
  let arsUrl = '';
  before(async () => {
    server = http.createServer((req, res) => {
      let text = '';
      req.on('data', (c) => { text += c; });
      req.on('end', () => {
        received.push(text);
        // No keep-alive: SLH-DSA signing takes seconds, longer than an idle socket is kept.
        res.writeHead(500, { connection: 'close' });
        res.end();
      });
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    arsUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}/ars`;
  });
  after(() => new Promise<void>((r) => server.close(() => r())));

  for (const c of CASES) {
    const name = c.method.split('#')[1]!;
    it(`${name}: AuthnRequest on Redirect and POST, ArtifactResolve and metadata, each verified`, async () => {
      // RSA 3072: iya-sts's product floor for XML signatures.
      const pair = createSelfSignedKeyPair({ commonName: 'sp.test', type: c.type });
      const sp = await ServiceProvider.create(configFor(pair, { ...(c.named ? { signatureAlgorithm: c.named } : {}), signMetadata: true }, arsUrl));
      const certs = [pair.certificate];

      const redirect = sp.login({ requestBinding: 'redirect', relayState: '/after' });
      assert.equal(redirect.binding, 'redirect');
      const query = redirect.url.slice(redirect.url.indexOf('?') + 1);
      assert.match(query, new RegExp(`SigAlg=${encodeURIComponent(c.method).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
      assert.equal(readRedirect(query, 'SAMLRequest', certs).signed, true);
      const tampered = query.replace('RelayState=%2Fafter', 'RelayState=%2Fother');
      assert.throws(() => readRedirect(tampered, 'SAMLRequest', certs), (err: unknown) => err instanceof SamlError && err.code === 'signature');
      artifact(`saml-redirect--${name}`, { kind: 'saml_redirect', method: name, query, message_field: 'SAMLRequest', root: 'AuthnRequest', sp_certificate_pem: pair.certificatePem, expect: 'accepted' });

      const post = sp.login({ requestBinding: 'post' });
      assert.equal(post.binding, 'post');
      const doc = parseXml(post.xml);
      assert.ok(verifySigned(post.xml, doc.documentElement, certs, 'the AuthnRequest'));
      assert.match(post.xml, new RegExp(`<ds:SignatureMethod Algorithm="${c.method}"`));
      assert.match(post.xml, new RegExp(`<ds:DigestMethod Algorithm="${digestMethodFor(c.method)}"`));
      assert.match(post.xml, /<ds:CanonicalizationMethod Algorithm="http:\/\/www.w3.org\/2001\/10\/xml-exc-c14n#"/);
      // The signature sits right after the Issuer.
      assert.match(post.xml, /<\/saml:Issuer><ds:Signature/);
      artifact(`saml-post--${name}`, { kind: 'saml_post', method: name, xml: post.xml, root: 'AuthnRequest', sp_certificate_pem: pair.certificatePem, expect: 'accepted' });

      received.length = 0;
      await assert.rejects(sp.acs({ method: 'GET', url: `/saml/acs?SAMLart=${encodeURIComponent(artifactFor())}` }, { requestId: '_r' }));
      assert.equal(received.length, 1);
      const resolve = /<samlp:ArtifactResolve[\s\S]*<\/samlp:ArtifactResolve>/.exec(received[0]!)![0];
      assert.ok(verifySigned(resolve, parseXml(resolve).documentElement, certs, 'the ArtifactResolve'));
      assert.match(resolve, new RegExp(`<ds:SignatureMethod Algorithm="${c.method}"`));
      artifact(`saml-artifactresolve--${name}`, { kind: 'saml_post', method: name, xml: resolve, root: 'ArtifactResolve', sp_certificate_pem: pair.certificatePem, expect: 'accepted' });

      const metadata = sp.metadata();
      const md = parseXml(metadata).documentElement;
      assert.ok(verifySigned(metadata, md, certs, 'the metadata'));
      // The signature is the EntityDescriptor's first element (Metadata 2.3.2).
      const first = Array.from(md.childNodes as unknown as ArrayLike<Node>).find((n) => n.nodeType === 1) as Element;
      assert.equal(first.localName, 'Signature');
      artifact(`saml-metadata--${name}`, { kind: 'saml_metadata', method: name, xml: metadata.replace(/^<\?xml[^>]*>\s*/, ''), anchor_certificate_pem: pair.certificatePem, expect: 'accepted' });
      proven.add(c.method);
    });
  }

  it('guard: every method the library signs with has a passing test, and the key decides it', () => {
    assert.deepEqual(SIGNATURE_METHODS.filter((m) => !proven.has(m)), []);
    const ec = createPrivateKey(createSelfSignedKeyPair({ commonName: 'x', type: 'ec-p384' }).privateKeyPem);
    assert.equal(signatureMethodFor(ec), `${MORE}ecdsa-sha384`);
    assert.equal(signatureMethodFor(ec, 'ecdsa-sha256'), `${MORE}ecdsa-sha256`);
    assert.throws(() => signatureMethodFor(ec, 'rsa-sha256'), /does not fit/);
    assert.throws(() => signatureMethodFor(ec, 'ml-dsa-65'), /does not fit/);
    assert.throws(() => signatureMethodFor(ec, 'rsa-sha1'), /not one this library signs with/);
  });
});
