// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The algorithm table (src/crypto/algorithms.ts) and the two providers behind it.
//
//   the checklist      every row still on this library's own code (`iya`), with the library release
//                      expected to add it; moving a row to `standard` means editing this list too
//   every algorithm    each algorithm the library accepts has exactly one row, and nothing else has one
//   the pins           the standard libraries are the released versions the table was proven with
//   concurrency        verifications and decryptions on both providers at once, started behind one
//                      barrier, each answering exactly what it answers alone

import assert from 'node:assert/strict';
import { createCipheriv, createPrivateKey, createPublicKey, constants, publicEncrypt, randomBytes, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { describe, it } from 'node:test';
import { DOMParser } from '@xmldom/xmldom';
import { ALGORITHMS, providerOf, type Family } from '../src/crypto/algorithms.ts';
import { contentCiphers, decryptElement, ECDH_ES, keyMethodsFor } from '../src/encryption.ts';
import { DECRYPTION_FAILED, SamlError } from '../src/index.ts';
import { readIdpMetadata } from '../src/metadata.ts';
import { verifySigned } from '../src/signature.ts';
import { SUPPORTED_JWS_ALGS, verifyCompactJws, type Jwk, type Spec } from '../src/ssf/jws.ts';
import { standardJose } from '../src/crypto/standard-jose.ts';
import { DIGEST_METHODS, SIGNATURE_METHODS } from '../src/xml-algorithms.ts';
import { parseXml, pemBody } from '../src/xml.ts';
import { decryptNow } from '../src/crypto/standard-xmlenc.ts';

const MORE = 'http://www.w3.org/2001/04/xmldsig-more#';
const PQ = 'http://www.w3.org/2026/08/xmldsig-more#';
const XENC = 'http://www.w3.org/2001/04/xmlenc#';
const XENC11 = 'http://www.w3.org/2009/xmlenc11#';

/**
 * THE CHECKLIST: every row that still runs this library's own code, and the library it moves to. When a
 * release adds one, flip its row in src/crypto/algorithms.ts, delete its line here, and the interop
 * vectors decide whether it stays flipped.
 */
const IYA_ROWS: readonly (readonly [Family, string, string])[] = [
  ['jws', 'ES256K', 'jose'],
  ['jws', 'EdDSA/Ed448', 'jose'],
  ['jws', 'ML-DSA-44', 'jose'],
  ['jws', 'ML-DSA-65', 'jose'],
  ['jws', 'ML-DSA-87', 'jose'],
  ['jws', 'SLH-DSA-SHA2-128s', 'jose'],
  ['jws', 'SLH-DSA-SHAKE-128s', 'jose'],
  ['jws', 'ML-DSA-44-ES256', 'jose'],
  ['jws', 'ML-DSA-65-ES256', 'jose'],
  ['jws', 'ML-DSA-65-ES384', 'jose'],
  ['jws', 'ML-DSA-87-ES384', 'jose'],
  ['jws', 'ML-DSA-44-Ed25519', 'jose'],
  ['jws', 'ML-DSA-65-Ed25519', 'jose'],
  ['jws', 'ML-DSA-87-Ed448', 'jose'],
  ['xmldsig', `${MORE}rsa-sha384`, 'xml-crypto'],
  ['xmldsig', `${MORE}ecdsa-sha256`, 'xml-crypto'],
  ['xmldsig', `${MORE}ecdsa-sha384`, 'xml-crypto'],
  ['xmldsig', `${MORE}ecdsa-sha512`, 'xml-crypto'],
  ['xmldsig', `${PQ}ml-dsa-44`, 'xml-crypto'],
  ['xmldsig', `${PQ}ml-dsa-65`, 'xml-crypto'],
  ['xmldsig', `${PQ}ml-dsa-87`, 'xml-crypto'],
  ['xmldsig', `${PQ}slh-dsa-sha2-128s`, 'xml-crypto'],
  ['xmldsig', `${PQ}slh-dsa-shake-128s`, 'xml-crypto'],
  ['xmldsig-digest', `${MORE}sha384`, 'xml-crypto'],
  ['xmlenc-key', `${XENC}kw-aes128`, 'xml-encryption'],
  ['xmlenc-key', `${XENC}kw-aes192`, 'xml-encryption'],
  ['xmlenc-key', `${XENC}kw-aes256`, 'xml-encryption'],
  ['xmlenc-key', `${PQ}ml-kem-512`, 'xml-encryption'],
  ['xmlenc-key', `${PQ}ml-kem-768`, 'xml-encryption'],
  ['xmlenc-key', `${PQ}ml-kem-1024`, 'xml-encryption'],
  ['xmlenc-oaep-digest', `${MORE}sha384`, 'xml-encryption'],
  ['xmlenc-content', `${XENC11}aes192-gcm`, 'xml-encryption'],
  ['xmlenc-content', `${XENC}aes128-cbc`, 'xml-encryption'],
  ['xmlenc-content', `${XENC}aes192-cbc`, 'xml-encryption'],
  ['xmlenc-content', `${XENC}aes256-cbc`, 'xml-encryption'],
];

/** The released versions the standard rows were proven with (the brief's floor, with their advisories fixed). */
const PINS: Record<string, string> = { jose: '6.3.1', 'xml-crypto': '6.4.0', 'xml-encryption': '6.0.2' };

const atLeast = (have: string, want: string): boolean => {
  const a = have.split('.').map(Number);
  const b = want.split('.').map(Number);
  for (let i = 0; i < 3; i++) if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) > (b[i] ?? 0);
  return true;
};

describe('the algorithm table', () => {
  it('lists every iya row, each with the library release expected to add it', () => {
    const iya = ALGORITHMS.filter((r) => r.provider === 'iya');
    assert.deepEqual(iya.map((r) => [r.family, r.id, r.library]), IYA_ROWS.map((r) => [...r]));
    for (const r of iya) assert.ok(r.awaiting && r.awaiting.includes(r.library), `${r.family} ${r.id}: ${r.awaiting}`);
    for (const r of ALGORITHMS.filter((x) => x.provider === 'standard')) assert.equal(r.awaiting, undefined, r.id);
  });

  it('has exactly one row for each algorithm the library accepts, and none for anything else', () => {
    const ids = (family: Family) => ALGORITHMS.filter((r) => r.family === family).map((r) => r.id).sort();
    const keys = ALGORITHMS.map((r) => `${r.family} ${r.id}`);
    assert.equal(new Set(keys).size, keys.length, 'no algorithm has two rows');
    assert.deepEqual(ids('jws'), SUPPORTED_JWS_ALGS.flatMap((alg) => alg === 'EdDSA' ? ['EdDSA/Ed25519', 'EdDSA/Ed448'] : [alg]).sort());
    assert.deepEqual(ids('xmldsig'), [...SIGNATURE_METHODS].sort());
    assert.deepEqual(ids('xmldsig-digest'), Object.keys(DIGEST_METHODS).sort());
    assert.deepEqual(ids('xmlenc-content'), contentCiphers(true).sort());
    const rsa = keyMethodsFor(createPrivateKey(readFileSync(new URL('./fixtures/sp.key', import.meta.url))));
    const ec = keyMethodsFor(createPrivateKey(JSON.parse(readFileSync(new URL('./fixtures/outbound-xmlenc/enc-ec-p256__aes256-gcm.json', import.meta.url), 'utf8')).recipient_private_key_pem));
    const mlKem = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'].map((t) => `${PQ}${t}`);
    // ECDH-ES is the AgreementMethod; the EncryptedKey's own method is the AES key wrap under it.
    assert.deepEqual(ids('xmlenc-key'), [...rsa, ...ec.filter((u) => u !== ECDH_ES), ...mlKem].sort());
    assert.deepEqual(ids('xmlenc-oaep-digest'), ['http://www.w3.org/2000/09/xmldsig#sha1', `${XENC}sha256`, `${MORE}sha384`, `${XENC}sha512`].sort());
    assert.throws(() => providerOf('jws', 'HS256'), /no provider/);
    assert.throws(() => providerOf('xmldsig', 'http://www.w3.org/2000/09/xmldsig#rsa-sha1'), /no provider/);
    assert.throws(() => providerOf('xmlenc-key', `${XENC}rsa-1_5`), /no provider/);
  });

  it('has jose verify the ML-DSA vectors, so moving those rows waits only on Node', async () => {
    for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
      for (const [file, expect] of [[alg, true], [`${alg}--wrong-key`, false]] as const) {
        const v = read(`sig-interop/jws/${file}.json`) as JwsVector;
        const [h, p, s] = v.token.split('.') as [string, string, string];
        const answer = await standardJose.verify({
          token: v.token, alg, spec: { family: 'pq', type: alg.toLowerCase(), oid: '', pub: 0, sig: 0 } as Spec, jwk: v.jwks.keys[0]!,
          data: Buffer.from(`${h}.${p}`, 'ascii'), signature: Buffer.from(s, 'base64url'),
        });
        assert.equal(answer, expect, file);
      }
    }
  });

  it('is frozen: no request can change a route', () => {
    assert.ok(Object.isFrozen(ALGORITHMS));
    for (const r of ALGORITHMS) assert.ok(Object.isFrozen(r));
  });

  it('runs on the released library versions it was proven with', () => {
    const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { dependencies: Record<string, string> };
    const require = createRequire(import.meta.url);
    for (const [name, version] of Object.entries(PINS)) {
      assert.equal(manifest.dependencies[name], `^${version}`, name);
      const installed = JSON.parse(readFileSync(require.resolve(`${name}/package.json`), 'utf8')) as { version: string };
      assert.ok(atLeast(installed.version, version) && installed.version.split('.')[0] === version.split('.')[0], `${name} ${installed.version}`);
    }
  });
});

// The vectors made by iya-sts (test/fixtures), one per route.
const dir = new URL('./fixtures/', import.meta.url);
const read = (file: string) => JSON.parse(readFileSync(new URL(file, dir), 'utf8'));
interface JwsVector { token: string; jwks: { keys: Jwk[] }; payload: Record<string, unknown> }
interface XmlVector { certificate_pem: string; assertion_xml?: string; response_xml?: string }
interface EncVector { recipient_private_key_pem: string; encrypted_xml: string; plaintext_xml: string }

function metadataWith(certificatePem: string): string {
  return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://sts.example.test/realms/interop">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${pemBody(certificatePem)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://sts.example.test/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`;
}

type Check = { name: string; route: 'standard' | 'iya'; run: () => Promise<string> };

function jwsCheck(file: string, route: Check['route']): Check[] {
  const v = read(`sig-interop/jws/${file}.json`) as JwsVector;
  const wrong = read(`sig-interop/jws/${file}--wrong-key.json`) as JwsVector;
  return [
    { name: `JWS ${file}`, route, run: async () => JSON.stringify((await verifyCompactJws(v.token, v.jwks.keys)).payload) },
    {
      name: `JWS ${file} under another key`, route, run: async () => {
        await assert.rejects(verifyCompactJws(wrong.token, wrong.jwks.keys), /does not verify/);
        return 'refused';
      },
    },
  ];
}

function xmlCheck(file: string, route: Check['route']): Check[] {
  const check = (v: XmlVector) => {
    const xml = v.assertion_xml ?? v.response_xml!;
    return verifySigned(xml, parseXml(xml).documentElement, readIdpMetadata(metadataWith(v.certificate_pem)).signingCertificates, 'the Assertion');
  };
  const v = read(`sig-interop/xml/${file}.json`) as XmlVector;
  const tampered = read(`sig-interop/xml/${file}--tampered.json`) as XmlVector;
  return [
    {
      name: `XML ${file}`, route, run: async () => {
        await tick();
        const signed = check(v)!;
        await tick();
        return signed;
      },
    },
    {
      name: `XML ${file} tampered`, route, run: async () => {
        assert.throws(() => check(tampered), (err: unknown) => err instanceof SamlError && err.code === 'signature');
        return 'refused';
      },
    },
  ];
}

function encCheck(file: string, route: Check['route']): Check[] {
  const v = read(`outbound-xmlenc/${file}.json`) as EncVector;
  const key = createPrivateKey(v.recipient_private_key_pem);
  const root = () => new DOMParser().parseFromString(v.encrypted_xml, 'text/xml').documentElement as unknown as Element;
  const tampered = v.encrypted_xml.replace(/(<xenc:EncryptedData[\s\S]*?<xenc:CipherValue>)([A-Za-z0-9+/])/, (_m, head: string, c: string) => `${head}${c === 'A' ? 'B' : 'A'}`);
  return [
    {
      name: `XML Encryption ${file}`, route, run: async () => {
        // A turn between parsing and decrypting, and after it, so decryptions interleave with the rest.
        const el = root();
        await tick();
        const plain = decryptElement(el, key);
        await tick();
        return plain;
      },
    },
    {
      name: `XML Encryption ${file} altered`, route, run: async () => {
        assert.throws(() => decryptElement(new DOMParser().parseFromString(tampered, 'text/xml').documentElement as unknown as Element, key),
          (err: unknown) => err instanceof SamlError && err.code === 'decryption' && err.message === DECRYPTION_FAILED);
        return 'refused';
      },
    },
  ];
}

const tick = () => new Promise<void>((r) => setImmediate(r));

/** Resolves every waiter at once, so the tasks behind it start in the same turn. */
function barrier(): { wait: () => Promise<void>; open: () => void } {
  let open!: () => void;
  const gate = new Promise<void>((r) => { open = r; });
  return { wait: () => gate, open };
}

describe('both providers at once', () => {
  const checks: Check[] = [
    ...jwsCheck('RS256', 'standard'),
    ...jwsCheck('ES256', 'standard'),
    ...jwsCheck('EdDSA-ed25519', 'standard'),
    ...jwsCheck('ML-DSA-44', 'iya'),
    ...jwsCheck('ES256K', 'iya'),
    ...jwsCheck('EdDSA-ed448', 'iya'),
    ...jwsCheck('SLH-DSA-SHA2-128s', 'iya'),
    ...jwsCheck('ML-DSA-44-ES256-draft07', 'iya'),
    ...xmlCheck('rsa-sha256', 'standard'),
    ...xmlCheck('rsa-sha512', 'standard'),
    ...xmlCheck('rsa-sha384', 'iya'),
    ...xmlCheck('ecdsa-sha256', 'iya'),
    ...xmlCheck('ml-dsa-65', 'iya'),
    ...encCheck('enc-rsa__aes256-gcm__rsa-oaep', 'standard'),
    ...encCheck('enc-rsa__aes256-gcm__rsa-oaep-mgf1p', 'standard'),
    ...encCheck('enc-ec-p256__aes256-gcm', 'iya'),
    ...encCheck('ml-kem-768__aes256-gcm', 'iya'),
  ];

  it('mixes standard and iya routes', () => {
    assert.ok(checks.some((c) => c.route === 'standard') && checks.some((c) => c.route === 'iya'));
  });

  it('answers every check, started together, as it answers alone', async () => {
    const alone = new Map<string, string>();
    for (const c of checks) alone.set(c.name, await c.run());
    const ROUNDS = 4;
    for (let round = 0; round < ROUNDS; round++) {
      const gate = barrier();
      // Every check three times, in an order that differs each round, all behind one gate.
      const tasks = [...checks, ...checks, ...checks]
        .map((c, i) => ({ c, k: (i * 7919 + round * 104729) % 997 }))
        .sort((a, b) => a.k - b.k)
        .map(({ c }) => (async () => {
          await gate.wait();
          return [c.name, await c.run()] as const;
        })());
      gate.open();
      for (const [name, answer] of await Promise.all(tasks)) assert.equal(answer, alone.get(name), `${name}, round ${round}`);
    }
  });
});

const XENC_NS = 'http://www.w3.org/2001/04/xmlenc#';
const DS_NS = 'http://www.w3.org/2000/09/xmldsig#';
const PLAIN = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_d">decoy</saml:Assertion>';

/** An EncryptedAssertion built by hand: the content key under `keyCipherValue`, `keyMethod` as written. */
function handMade(content: 'aes128-cbc' | 'aes128-gcm', keyMethod: string, wrap: (cek: Buffer) => Buffer): string {
  const cek = randomBytes(16);
  let body: Buffer;
  let uri: string;
  if (content === 'aes128-cbc') {
    const iv = randomBytes(16);
    const c = createCipheriv('aes-128-cbc', cek, iv);
    body = Buffer.concat([iv, c.update(PLAIN, 'utf8'), c.final()]);
    uri = `${XENC_NS}aes128-cbc`;
  } else {
    const iv = randomBytes(12);
    const c = createCipheriv('aes-128-gcm', cek, iv);
    body = Buffer.concat([iv, c.update(PLAIN, 'utf8'), c.final(), c.getAuthTag()]);
    uri = 'http://www.w3.org/2009/xmlenc11#aes128-gcm';
  }
  return `<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><xenc:EncryptedData xmlns:xenc="${XENC_NS}" xmlns:ds="${DS_NS}">`
    + `<xenc:EncryptionMethod Algorithm="${uri}"/><ds:KeyInfo><xenc:EncryptedKey>${keyMethod}`
    + `<xenc:CipherData><xenc:CipherValue>${wrap(cek).toString('base64')}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>`
    + `<xenc:CipherData><xenc:CipherValue>${body.toString('base64')}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>`;
}

describe('XML Encryption structure, on both routes', () => {
  const v = read('outbound-xmlenc/enc-rsa__aes256-gcm__rsa-oaep.json') as EncVector;
  const v1p = read('outbound-xmlenc/enc-rsa__aes256-gcm__rsa-oaep-mgf1p.json') as EncVector;
  const key = createPrivateKey(v.recipient_private_key_pem);
  const key1p = createPrivateKey(v1p.recipient_private_key_pem);
  const pub: KeyObject = createPublicKey(key);
  const el = (xml: string) => new DOMParser().parseFromString(xml, 'text/xml').documentElement as unknown as Element;
  const refused = (xml: string, k: KeyObject, allowCbc = false) => assert.throws(() => decryptElement(el(xml), k, { allowCbc }),
    (err: unknown) => err instanceof SamlError && err.code === 'decryption' && err.message === DECRYPTION_FAILED);
  const v15 = (cek: Buffer) => publicEncrypt({ key: pub, padding: constants.RSA_PKCS1_PADDING }, cek);
  const decoy = (local: string, alg: string) => `<f:${local} xmlns:f="urn:x" Algorithm="${alg}"/>`;

  it('refuses an EncryptionMethod in another namespace beside the real one, with and without AES-CBC', () => {
    const real = `<xenc:EncryptionMethod Algorithm="${XENC_NS}rsa-oaep-mgf1p"/>`;
    const fake = decoy('EncryptionMethod', `${XENC_NS}rsa-1_5`);
    for (const content of ['aes128-cbc', 'aes128-gcm'] as const) {
      refused(handMade(content, fake + real, v15), key, true);
      refused(handMade(content, real + fake, v15), key, true);
      refused(handMade(content, fake, v15), key, true);
    }
  });

  it('refuses a DigestMethod or an MGF in another namespace beside the real one', () => {
    assert.equal(decryptElement(el(v.encrypted_xml), key), v.plaintext_xml);
    const withDigest = v.encrypted_xml.replace('<ds:DigestMethod', `${decoy('DigestMethod', 'http://www.w3.org/2000/09/xmldsig#sha1')}<ds:DigestMethod`);
    const withMgf = v.encrypted_xml.replace('<xenc11:MGF', `${decoy('MGF', 'http://www.w3.org/2009/xmlenc11#mgf1sha1')}<xenc11:MGF`);
    for (const xml of [withDigest, withMgf]) {
      assert.notEqual(xml, v.encrypted_xml);
      refused(xml, key);
    }
    // Two of the same, in the right namespace, are refused as well.
    refused(v.encrypted_xml.replace('<xenc11:MGF', '<xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha1"/><xenc11:MGF'), key);
  });

  it('refuses an MGF beside rsa-oaep-mgf1p, on either route', () => {
    assert.equal(decryptElement(el(v1p.encrypted_xml), key1p), v1p.plaintext_xml);
    const mgf = '<xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha1"/>';
    // Standard route (AES-256-GCM) and iya route (the same key under AES-128-CBC is built by hand with OAEP).
    refused(v1p.encrypted_xml.replace('</xenc:EncryptionMethod><ds:KeyInfo>', `${mgf}</xenc:EncryptionMethod><ds:KeyInfo>`), key1p);
    const oaep = (cek: Buffer) => publicEncrypt({ key: pub, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha1' }, cek);
    const ok = handMade('aes128-cbc', `<xenc:EncryptionMethod Algorithm="${XENC_NS}rsa-oaep-mgf1p"/>`, oaep);
    assert.equal(decryptElement(el(ok), key, { allowCbc: true }), PLAIN);
    refused(handMade('aes128-cbc', `<xenc:EncryptionMethod Algorithm="${XENC_NS}rsa-oaep-mgf1p">${mgf}</xenc:EncryptionMethod>`, oaep), key, true);
  });

  it('refuses an OAEPparams, CipherValue, KeyInfo or CipherData in another namespace, or twice, on both routes', () => {
    const oaep = (cek: Buffer) => publicEncrypt({ key: pub, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha1' }, cek);
    const params = '<xenc:OAEPparams></xenc:OAEPparams>';
    const method = (inner: string) => `<xenc:EncryptionMethod Algorithm="${XENC_NS}rsa-oaep-mgf1p">${inner}</xenc:EncryptionMethod>`;
    const keyData = '<xenc:CipherData><xenc:CipherValue>';
    const foreignKeyInfo = '<f:KeyInfo xmlns:f="urn:x"/>';
    const foreignCipherData = '<f:CipherData xmlns:f="urn:x"><f:CipherValue>AAAA</f:CipherValue></f:CipherData>';
    for (const content of ['aes128-gcm', 'aes128-cbc'] as const) {
      // The same message with an empty OAEPparams (the empty label) decrypts, so each refusal below is the decoy's.
      const good = handMade(content, method(params), oaep);
      assert.equal(decryptElement(el(good), key, { allowCbc: true }), PLAIN, content);
      const variants: Record<string, string> = {
        'a foreign OAEPparams before the real one': handMade(content, method(`<f:OAEPparams xmlns:f="urn:x">AAAA</f:OAEPparams>${params}`), oaep),
        'two OAEPparams': handMade(content, method(params + params), oaep),
        // The first CipherData in the document is the EncryptedKey's.
        'a foreign CipherValue in the key\'s CipherData': good.replace(keyData, '<xenc:CipherData><f:CipherValue xmlns:f="urn:x">AAAA</f:CipherValue><xenc:CipherValue>'),
        'two CipherValues in the key\'s CipherData': good.replace(keyData, '<xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue><xenc:CipherValue>'),
        'a foreign KeyInfo in the EncryptedKey': good.replace('</xenc:EncryptionMethod>', `</xenc:EncryptionMethod>${foreignKeyInfo}`),
        'a foreign CipherData in the EncryptedKey': good.replace(keyData, `${foreignCipherData}${keyData}`),
        'a foreign KeyInfo in the EncryptedData': good.replace('<ds:KeyInfo>', `${foreignKeyInfo}<ds:KeyInfo>`),
        'a foreign CipherData in the EncryptedData': good.replace('</ds:KeyInfo>', `</ds:KeyInfo>${foreignCipherData}`),
      };
      for (const [what, xml] of Object.entries(variants)) {
        assert.notEqual(xml, good, what);
        assert.throws(() => decryptElement(el(xml), key, { allowCbc: true }),
          (err: unknown) => err instanceof SamlError && err.code === 'decryption' && err.message === DECRYPTION_FAILED, `${content}: ${what}`);
      }
    }
  });

  it('gets xml-encryption\'s answer before its decrypt() returns, for a plaintext and for an error', () => {
    const pem = key1p.export({ type: 'pkcs8', format: 'pem' }).toString();
    assert.equal(decryptNow(v1p.encrypted_xml, pem), v1p.plaintext_xml);
    assert.throws(() => decryptNow('<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/>', pem), (err: unknown) => !/synchronously/.test(String(err)));
  });
});
