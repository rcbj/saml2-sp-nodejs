// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
// The setup script's plan, offline: what it registers, and where.
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { ACR_ATTRIBUTE, ENCRYPTION, MULTIPLE_ACCOUNTS, PEP_NAME, filesOf, idpMetadataUrl, makePepKey, metadataFor, ordersPolicy, parseArgs, pepPlan, planFor, realmOf, ssfCalls, ssfClientPlan, waitUntilReadable } from './configure-iya-sts.ts';
import { demoPort, endpointsFor, onPort } from './redirects.mjs';

describe('configure-iya-sts', () => {
  const dir = mkdtempSync(join(tmpdir(), 'saml-setup-'));
  const config = join(dir, 'saml.json');
  writeFileSync(config, JSON.stringify({
    entityId: 'http://localhost:3000/saml/metadata', acsUrl: 'http://localhost:3000/saml/acs',
    privateKey: 'generated/sp.key', certificate: 'generated/sp.crt',
    idpMetadata: 'generated/idp-metadata.xml', idpCa: 'generated/idp-ca.pem',
  }));

  it('creates the PEP key 0600 under umask 077, never readable by others between write and chmod', () => {
    // A stand-in openssl on PATH writes the key and records the file's mode at that moment.
    const dir = mkdtempSync(join(tmpdir(), 'saml-pepkey-'));
    const seen = join(dir, 'seen');
    const fake = join(dir, 'openssl');
    writeFileSync(fake, `#!/bin/sh\nwhile [ $# -gt 0 ]; do if [ "$1" = -out ]; then out="$2"; fi; shift; done\necho key > "$out"\nstat -c %a "$out" > ${JSON.stringify(seen)}\n`);
    chmodSync(fake, 0o755);
    const path = process.env.PATH;
    const umask = process.umask(0o022);
    process.env.PATH = `${dir}:${path ?? ''}`;
    try {
      const key = join(dir, 'generated', 'pep-key.pem');
      makePepKey(key);
      assert.equal(readFileSync(seen, 'utf8').trim(), '600', 'created 0600, not 0644 then narrowed');
      assert.equal(statSync(key).mode & 0o777, 0o600);
      assert.equal(process.umask(), 0o022, 'the umask is restored');
      chmodSync(key, 0o644);
      makePepKey(key);
      assert.equal(statSync(key).mode & 0o777, 0o600, 'an existing key is narrowed before it is overwritten');
    } finally {
      process.env.PATH = path;
      process.umask(umask);
    }
  });

  it('resolves the configuration\'s files next to it', () => {
    const files = filesOf(config);
    assert.equal(files.key, join(dir, 'generated/sp.key'));
    assert.equal(files.spMetadata, join(dir, 'generated/sp-metadata.xml'));
    assert.equal(files.idpCa, join(dir, 'generated/idp-ca.pem'));
  });

  it('registers from the metadata document, pins encryption, and fetches the per-SP IdP metadata', () => {
    const files = filesOf(config);
    const plan = planFor(files, 'https://localhost:8081', 'saml-demo-user', '<md:EntityDescriptor/>');
    const create = plan[0]!;
    assert.match(create.path, /\/admin-api\/applications\/create$/);
    assert.deepEqual(create.body, {
      identifier: 'http://localhost:3000/saml/metadata', name: 'saml2-sp-nodejs demo', protocols: ['saml2'],
      fields: { samlSpMetadata: '<md:EntityDescriptor/>' },
    });
    assert.match(plan[1]!.path, /\/admin-api\/saml2\/upload-metadata$/);
    const sets = plan.filter((c) => c.path.endsWith('/applications/set')).map((c) => c.body as { attribute: string; value: string });
    assert.deepEqual(Object.fromEntries(sets.map((s) => [s.attribute, s.value])), ENCRYPTION);
    assert.ok(plan.some((c) => c.path === 'https://localhost:8081/saml2/metadata/http%3A%2F%2Flocalhost%3A3000%2Fsaml%2Fmetadata'));
    assert.deepEqual(plan.find((c) => c.path.endsWith('/admin-api/config/set'))?.body, MULTIPLE_ACCOUNTS);
    const createUser = plan.filter((c) => c.path.endsWith('/users/create'));
    assert.equal(createUser.length, 1);
    assert.ok(plan.some((c) => c.path.endsWith('/policies/define-person-attribute')));
    assert.deepEqual(plan.find((c) => c.path.endsWith('/users/set-attribute'))?.body, { user: 'saml-demo-user', attribute: 'attr1', value: 'abc123' });
    assert.equal(planFor(files, 'https://localhost:8081', '', 'x').some((c) => c.path.endsWith('/users/create')), false);
  });

  it('with an ssf block, declares Shared Signals access and plans a realm TLS client certificate', () => {
    const withSsf = join(dir, 'saml-ssf.json');
    writeFileSync(withSsf, JSON.stringify({ ...JSON.parse(readFileSync(config, 'utf8')), ssf: { transmitter: 'https://localhost:8081' } }));
    const files = filesOf(withSsf);
    assert.equal(files.ssfTransmitter, 'https://localhost:8081');
    const calls = ssfCalls(files, 'https://localhost:8081');
    assert.deepEqual(calls.map((c) => c.path.replace('https://localhost:8081/admin-api', '')),
      ['/applications/add', '/roles/add-member']);
    assert.deepEqual(calls[0]!.body, { application: 'http://localhost:3000/saml/metadata', attribute: 'oauthAllowedScope', value: 'ssf.manage' });
    assert.deepEqual(calls[1]!.body, { role: 'SSF_MANAGE', kind: 'application', member: 'http://localhost:3000/saml/metadata' });
    const plan = planFor(files, 'https://localhost:8081', '', 'x');
    assert.ok(plan.some((c) => c.path.endsWith('/applications/issue-tls-client-certificate')));
    assert.deepEqual(ssfClientPlan(files, 'https://localhost:8081')[1]!.body, {
      application: files.entityId, password: '<one-time>', keyAlg: 'ec-p256', label: 'saml2-sp-nodejs demo SSF',
    });
    assert.ok(!plan.some((c) => c.path.endsWith('/tls/trust/add') || c.path.endsWith('/applications/add-certificate')));
    assert.ok(!planFor(filesOf(config), 'https://localhost:8081', '', 'x').some((c) => c.path.includes('issue-tls-client-certificate')), 'no ssf block, no access');
  });

  it('with signals false, skips Shared Signals access and does not require a transmitter', () => {
    const off = join(dir, 'saml-signals-off.json');
    writeFileSync(off, JSON.stringify({
      ...JSON.parse(readFileSync(config, 'utf8')),
      signals: false,
      ssf: { transmitter: 'https://localhost:8081' },
    }));
    const files = filesOf(off);
    assert.equal(files.ssfTransmitter, undefined);
    assert.equal(files.entityId, 'http://localhost:3000/saml/metadata');
    assert.ok(!planFor(files, 'https://localhost:8081', '', 'x').some((c) => /\/applications\/add|\/roles\/add-member|\/tls\/trust\/add|\/applications\/add-certificate/.test(c.path)));
    const noTransmitter = join(dir, 'saml-signals-off-no-tx.json');
    writeFileSync(noTransmitter, JSON.stringify({ ...JSON.parse(readFileSync(config, 'utf8')), signals: false, ssf: {} }));
    assert.equal(filesOf(noTransmitter).ssfTransmitter, undefined);
    const bad = join(dir, 'saml-signals-bad.json');
    writeFileSync(bad, JSON.stringify({ ...JSON.parse(readFileSync(config, 'utf8')), signals: 'no', ssf: { transmitter: 'https://localhost:8081' } }));
    assert.throws(() => filesOf(bad), /signals must be true or false/);
  });

  it('keeps a realm\'s base and refuses any other path', () => {
    assert.deepEqual(realmOf('https://idp.test/realm/acme'), { origin: 'https://idp.test', base: 'https://idp.test/realm/acme' });
    assert.throws(() => realmOf('https://idp.test/saml2'), /realm/);
    assert.equal(idpMetadataUrl('https://idp.test/realm/acme', 'urn:x'), 'https://idp.test/realm/acme/saml2/metadata/urn%3Ax');
  });

  it('takes its options, and refuses plain http', () => {
    const a = parseArgs(['--idp', 'https://idp.test/', '--public-url', 'http://app.test/', '--no-test-user', '--dry-run'], {});
    assert.equal(a.idp, 'https://idp.test');
    assert.equal(a.publicUrl, 'http://app.test');
    assert.equal(a.publicUrlGiven, true);
    assert.equal(parseArgs([], {}).publicUrlGiven, false);
    assert.equal(parseArgs([], { PUBLIC_URL: 'http://demo.test' }).publicUrlGiven, true);
    assert.equal(a.testUser, '');
    assert.equal(a.dryRun, true);
    assert.throws(() => parseArgs(['--idp', 'http://idp.test'], {}), /https/);
    assert.throws(() => parseArgs(['--public-url', ''], {}), /empty/);
    assert.throws(() => parseArgs(['--bogus'], {}), /Unknown argument/);
    assert.equal(parseArgs(['--pep'], {}).pep, 'local');
    assert.equal(parseArgs(['--pep'], {}).pepName, 'pep-saml2-sp-nodejs-demo');
    assert.equal(parseArgs(['--pep', 'central', '--pep-name', 'pep-a'], {}).pep, 'central');
    assert.equal(parseArgs(['--pep', 'central', '--pep-name', 'pep-a'], {}).pepName, 'pep-a');
    assert.throws(() => parseArgs(['--pep', 'bogus'], {}), /central or local/);
    const files = filesOf(config);
    const lines = pepPlan(files, 'https://localhost:8081', PEP_NAME, 'local').join('\n');
    assert.match(lines, new RegExp(ACR_ATTRIBUTE));
    assert.match(ordersPolicy(), /urn:example:acr/);
    assert.match(ordersPolicy('samlspdemolocked', 'deny'), /read_effect|deny/);
    assert.doesNotMatch(ordersPolicy('samlspdemolocked', 'deny'), /integerGreaterThan/);
  });

  it('registers a loopback entityID and ACS on the port the demo listens on', () => {
    const file = { entityId: 'http://localhost:3000/saml/metadata', acsUrl: 'http://localhost:3000/saml/acs' };
    const moved = endpointsFor(file.entityId, file.acsUrl, { publicUrlGiven: false, port: 3001 });
    assert.equal(moved.entityId, 'http://localhost:3001/saml/metadata');
    assert.equal(moved.acsUrl, 'http://localhost:3001/saml/acs');
    assert.equal(onPort('http://127.0.0.1:3000/saml/acs', 3001), 'http://127.0.0.1:3001/saml/acs');
    assert.equal(onPort('http://[::1]:3000/saml/acs', 3001), 'http://[::1]:3001/saml/acs');
    const published = endpointsFor('https://app.example/saml/metadata', 'https://app.example/saml/acs', { publicUrlGiven: false, port: 3001 });
    assert.equal(published.entityId, 'https://app.example/saml/metadata');
    assert.equal(published.acsUrl, 'https://app.example/saml/acs');
    const explicit = endpointsFor(file.entityId, file.acsUrl, { publicUrl: 'http://app.test:9', publicUrlGiven: true, port: 3001 });
    assert.equal(explicit.entityId, 'http://app.test:9/saml/metadata');
    assert.equal(explicit.acsUrl, 'http://app.test:9/saml/acs');
    const plain = endpointsFor('saml2-sp-nodejs-demo', 'http://localhost:3000/saml/acs', { publicUrl: 'http://app.test:9', publicUrlGiven: true, port: 3001 });
    assert.equal(plain.entityId, 'saml2-sp-nodejs-demo');
    assert.equal(plain.acsUrl, 'http://app.test:9/saml/acs');
    assert.equal(onPort('saml2-sp-nodejs-demo', 3001), 'saml2-sp-nodejs-demo');
    assert.equal(demoPort('3000', '3001'), 3001);
    assert.equal(demoPort('3001', ''), 3001);
    assert.equal(demoPort('3000', 'nope'), 3000);
    assert.equal(demoPort('', undefined), undefined);
    assert.equal(demoPort('nope', undefined), undefined);

    const files = filesOf(config);
    const endpoints = endpointsFor(files.entityId, files.acsUrl, { publicUrlGiven: false, port: 3001 });
    files.entityId = endpoints.entityId;
    files.acsUrl = endpoints.acsUrl;
    const plan = planFor(files, 'https://localhost:8081', '', '<md:EntityDescriptor/>');
    assert.equal((plan[0]!.body as { identifier: string }).identifier, 'http://localhost:3001/saml/metadata');
    assert.ok(plan.some((c) => c.path === idpMetadataUrl('https://localhost:8081', endpoints.entityId)));

    const fixtures = join(dirname(fileURLToPath(import.meta.url)), '../packages/saml2-sp-nodejs/test/fixtures');
    const metaConfig = join(dir, 'saml-port.json');
    writeFileSync(metaConfig, JSON.stringify({
      entityId: file.entityId, acsUrl: file.acsUrl,
      privateKey: join(fixtures, 'sp.key'), certificate: join(fixtures, 'sp.crt'),
      idpMetadata: 'https://idp.example/metadata',
      ssf: {
        transmitter: 'https://localhost:8081', pollIntervalMs: 3000,
        clientKey: 'generated/missing.key', clientCertificate: 'generated/missing.crt',
      },
    }));
    const xml = metadataFor(metaConfig, endpoints.entityId, endpoints.acsUrl);
    assert.match(xml, /entityID="http:\/\/localhost:3001\/saml\/metadata"/);
    assert.match(xml, /Location="http:\/\/localhost:3001\/saml\/acs"/);
    assert.doesNotMatch(xml, /localhost:3000/);
    const registered = planFor(files, 'https://localhost:8081', '', xml)[0]!.body as { fields: { samlSpMetadata: string } };
    assert.equal(registered.fields.samlSpMetadata, xml);
    const saved = JSON.parse(readFileSync(metaConfig, 'utf8'));
    assert.equal(saved.ssf.pollIntervalMs, 3000);
    assert.equal(saved.ssf.clientKey, 'generated/missing.key');
  });

  it('waits for a file that is already there and gives up quickly when it is not', () => {
    const present = join(dir, 'already.txt');
    writeFileSync(present, 'x');
    waitUntilReadable(present, 'ssf.clientKey', 0.3);
    const started = Date.now();
    assert.throws(() => waitUntilReadable(join(dir, 'missing.key'), 'ssf.clientKey', 0.3), /was not a readable file/);
    assert.ok(Date.now() - started < 2000);
  });
});
