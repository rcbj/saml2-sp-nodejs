// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The embedded PEP's SAML wiring. Nothing here calls Pep.start; a decision without a PEP loads iya-pep for its Decision.

import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { SamlError, ServiceProvider, addSubjectsSetting, deny, jwkThumbprint, pemThumbprint, pepSection, pepSubjectOf, resolveConfig, sameThumbprint, statusMap, unavailable, usernameOf, wantsEvents, type SamlLogin } from '../src/index.ts';
import { MemorySessionIndex } from '../src/ssf/session-index.ts';
import { ACS, IDP_ENTITY, SP_CERT, SP_ENTITY, SP_KEY, idpMetadata } from './stub-idp.ts';

function login(over: Partial<SamlLogin> = {}): SamlLogin {
  return {
    nameId: 'transient-handle',
    authnInstant: new Date(1_700_000_000_000),
    issuer: IDP_ENTITY,
    binding: 'post',
    encrypted: false,
    responseId: 'r',
    assertionId: 'a',
    attributes: {},
    attributeFriendlyNames: {},
    ...over,
  };
}

function base(extra: Record<string, unknown> = {}) {
  return {
    entityId: SP_ENTITY,
    acsUrl: ACS,
    privateKey: SP_KEY,
    certificate: SP_CERT,
    idpMetadata: idpMetadata(),
    ...extra,
  };
}

describe('pep wiring', () => {
  it('reads a username from the first attribute that has one', () => {
    assert.equal(usernameOf(login()), undefined);
    const named = login({ attributes: { uid: [''], 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name': ['adfs'] } });
    assert.equal(usernameOf(named), 'adfs');
    named.attributes.preferred_username = ['preferred'];
    assert.equal(usernameOf(named), 'preferred');
    named.attributes.username = ['real'];
    assert.equal(usernameOf(named), 'real');
    named.attributes['urn:oid:0.9.2342.19200300.100.1.1'] = ['ldap'];
    assert.equal(usernameOf(named), 'real');
  });

  it('builds a subject from the username, else the NameID, and keeps the sign-in claims', () => {
    const who = login({
      attributes: { mail: ['a@b.test'], amr: ['pwd', 'otp'] },
      attributeFriendlyNames: { mail: 'email' },
      authnContextClassRef: 'urn:example:acr',
    });
    const subject = pepSubjectOf(who);
    assert.equal(subject.id, 'transient-handle');
    assert.equal(subject.properties.mail, 'a@b.test');
    assert.equal(subject.properties.email, 'a@b.test');
    assert.equal(subject.properties.acr, 'urn:example:acr');
    assert.equal(subject.properties.auth_time, 1_700_000_000);
    assert.deepEqual(subject.properties.amr, ['pwd', 'otp']);
    who.attributes.uid = ['alice'];
    assert.equal(pepSubjectOf(who).id, 'alice');
    const several = login({ attributes: { groups: ['staff', 'admins'] } });
    assert.deepEqual(pepSubjectOf(several).properties.groups, ['staff', 'admins']);
  });

  it('fills pep section defaults and does not build a PEP', () => {
    const dir = mkdtempSync(join(tmpdir(), 'saml-pep-'));
    const ca = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';
    const config = base({ idpCa: ca, ssf: { transmitter: 'https://idp.test' }, pep: { name: 'pep-test', assertionKey: 'generated/pep-key.pem' } });
    const resolved = resolveConfig(config, dir);
    assert.equal(resolved.pep?.signals, true);
    assert.equal(resolved.pep?.tlsCa, ca);
    assert.equal(resolved.pep?.assertionKey, join(dir, 'generated/pep-key.pem'));
    assert.equal(resolveConfig({ ...config, signals: false }, dir).pep?.signals, false);
    assert.equal(resolveConfig({ ...config, pep: { name: 'pep-test', assertionKey: 'generated/pep-key.pem', signals: false } }, dir).pep?.signals, false);
    const gone = { ...config };
    delete (gone as { pep?: unknown }).pep;
    assert.equal(resolveConfig(gone, dir).pep, undefined);
    assert.throws(() => resolveConfig({ ...config, pep: 'no' }, dir), (err: unknown) => err instanceof SamlError && /pep must be an object/.test(err.message));
    assert.equal(pepSection({ pep: null }, dir), undefined);
  });

  it('requires the receiver TLS client certificate and key together, as PKCS#8', () => {
    assert.throws(() => resolveConfig(base({ ssf: { transmitter: 'https://idp.test', clientKey: SP_KEY } })), /go together/);
    const both = resolveConfig(base({ ssf: { transmitter: 'https://idp.test', clientCertificate: SP_CERT, clientKey: SP_KEY } }));
    assert.match(both.ssfClientKey ?? '', /PRIVATE KEY/);
    assert.match(both.ssfClientCertificate ?? '', /CERTIFICATE/);
    assert.equal(resolveConfig(base({ ssf: { transmitter: 'https://idp.test', clientCertificate: '  ', clientKey: '' } })).ssfClientKey, undefined);
    assert.throws(() => resolveConfig(base({ ssf: { clientKey: 1 } })), /ssf\.clientKey must be a PEM/);
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const sec1 = privateKey.export({ type: 'sec1', format: 'pem' }).toString();
    assert.throws(() => resolveConfig(base({ ssf: { clientCertificate: SP_CERT, clientKey: sec1 } })), /not PKCS#8/);
    assert.equal(addSubjectsSetting(undefined), true);
    assert.equal(addSubjectsSetting({ transmitter: 'https://idp.test' }), true);
    assert.equal(addSubjectsSetting({ addSubjects: false }), false);
    assert.throws(() => addSubjectsSetting({ addSubjects: 'no' }), /addSubjects must be true or false/);
  });

  it('denies an untracked or expired session without a PEP, and is unavailable otherwise', async () => {
    const sp = await ServiceProvider.create(base());
    assert.equal(sp.pep(), undefined);
    const who = login({ nameId: 'alice' });
    const sessions = new MemorySessionIndex();
    const missing = await sp.decideSession(sessions, 'sid', who, { action: 'read', resourceType: 'order', resourceId: '42' });
    assert.equal(missing.httpStatus(), 403);
    assert.equal(missing.why, 'no signed-in session');
    assert.equal(missing.kind, 'Deny');
    sessions.add({ localId: 'sid', person: 'alice', expiresAt: new Date(Date.now() - 5000) });
    assert.equal(sessions.contains('sid'), false);
    assert.equal((await sp.decideSession(sessions, 'sid', who, { action: 'read', resourceType: 'order', resourceId: '42' })).why, 'no signed-in session');
    sessions.add({ localId: 'live', person: 'alice' });
    const open = await sp.decideSession(sessions, 'live', who, { action: 'read', resourceType: 'order', resourceId: '42' });
    assert.equal(open.httpStatus(), 403);
    assert.equal(open.why, 'no pep section is configured');
    assert.equal(open.isPermit(), false);
    assert.equal(open.kind, 'Unavailable');
    assert.equal(deny('x').httpStatus(), 403);
    assert.equal(unavailable('y').kind, 'Unavailable');
  });

  it('compares a key to itself by its JWK thumbprint, and reads a PEP status with no secret', () => {
    const thumb = pemThumbprint(SP_KEY);
    assert.ok(thumb);
    assert.equal(sameThumbprint(SP_KEY, thumb), true);
    assert.equal(sameThumbprint(SP_KEY, 'other'), false);
    assert.equal(sameThumbprint(undefined, thumb), false);
    const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = publicKey.export({ format: 'jwk' });
    assert.equal(jwkThumbprint({ crv: jwk.crv!, kty: 'EC', x: jwk.x!, y: jwk.y! }), pemThumbprint(publicKey.export({ type: 'spki', format: 'pem' }).toString()));
    assert.deepEqual(statusMap({ status: () => ({ registered: true, mode: 'local' }) }), { registered: true, mode: 'local' });
    assert.deepEqual(statusMap({ status: () => { throw new Error('secret-key-material'); } }), { error: 'status could not be read' });
    assert.equal(wantsEvents({ config: () => ({ mode: 'local', permitCacheMs: 0 }) }), true);
    assert.equal(wantsEvents({ config: () => ({ mode: 'central', permitCacheMs: 0 }) }), false);
    assert.equal(wantsEvents({ config: () => ({ mode: { name: 'LOCAL' }, permitCacheMs: 0 }) }), true);
    assert.equal(wantsEvents({ config: { mode: 'central', permitCacheMs: 1 } }), true);
  });
});
