// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// iya-pep is an optional peer dependency pinned to a commit, as saml2-sp-rust's `pep` feature is
// optional and pinned. Without it the library loads and works, and a `pep` section is refused.
// `pep.assertionKey` expands `env:` and `file:` placeholders, as saml2-sp-rust's does.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { IYA_PEP_SPEC, PEP_NOT_INSTALLED, SamlError, ServiceProvider, expandPlaceholder, pepSection } from '../src/index.ts';
import { ACS, SP_CERT, SP_ENTITY, SP_KEY, idpMetadata } from './stub-idp.ts';

const HERE = dirname(fileURLToPath(import.meta.url));
const INDEX = new URL('../src/index.ts', import.meta.url).href;

function base(extra: Record<string, unknown> = {}) {
  return { entityId: SP_ENTITY, acsUrl: ACS, privateKey: SP_KEY, certificate: SP_CERT, idpMetadata: idpMetadata(), ...extra };
}

describe('iya-pep is optional and pinned', () => {
  it('package.json and the lockfile name the same commit, never a branch', () => {
    const root = join(HERE, '../../..');
    const manifest = JSON.parse(readFileSync(join(HERE, '../package.json'), 'utf8'));
    assert.equal(manifest.dependencies?.['iya-pep'], undefined, 'not a hard dependency');
    assert.equal(manifest.peerDependencies['iya-pep'], IYA_PEP_SPEC);
    assert.equal(manifest.peerDependenciesMeta['iya-pep'].optional, true);
    assert.equal(manifest.devDependencies['iya-pep'], IYA_PEP_SPEC);
    const sha = /#([0-9a-f]{40})$/.exec(IYA_PEP_SPEC)?.[1];
    assert.ok(sha, `${IYA_PEP_SPEC} pins a commit`);
    const lock = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8'));
    assert.match(lock.packages['node_modules/iya-pep'].resolved, new RegExp(`#${sha}$`));
    const demo = JSON.parse(readFileSync(join(root, 'demo/package.json'), 'utf8'));
    assert.equal(demo.dependencies['iya-pep'], IYA_PEP_SPEC, 'the demo image installs it');
  });

  it('without the package the library works, and a pep section is refused saying how to enable it', () => {
    // A child process whose resolver hides iya-pep, as a project that did not install it.
    const dir = mkdtempSync(join(tmpdir(), 'saml-nopep-'));
    const hook = join(dir, 'hide.mjs');
    writeFileSync(hook, [
      'export async function resolve(specifier, context, next) {',
      "  if (specifier === 'iya-pep' || specifier.startsWith('iya-pep/')) {",
      "    const error = new Error(`Cannot find package '${specifier}'`);",
      "    error.code = 'ERR_MODULE_NOT_FOUND';",
      '    throw error;',
      '  }',
      '  return next(specifier, context);',
      '}',
    ].join('\n'));
    const program = [
      "import { register } from 'node:module';",
      `register(${JSON.stringify(new URL(`file://${hook}`).href)});`,
      `const lib = await import(${JSON.stringify(INDEX)});`,
      `const support = await import(${JSON.stringify(new URL('./stub-idp.ts', import.meta.url).href)});`,
      'const base = (extra) => ({ entityId: support.SP_ENTITY, acsUrl: support.ACS, privateKey: support.SP_KEY, certificate: support.SP_CERT, idpMetadata: support.idpMetadata(), ...extra });',
      'const sp = await lib.ServiceProvider.create(base());',
      "const login = { nameId: 'n', attributes: {}, attributeFriendlyNames: {} };",
      "const d = await sp.decide(login, { action: 'read', resourceType: 'order', resourceId: '1' });",
      'let refused = null;',
      "try { await lib.ServiceProvider.create(base({ pep: { name: 'pep-1', assertionKey: '/nonexistent.pem', pdpUrl: 'https://sts.example' } })); } catch (e) { refused = { code: e.code, message: e.message }; }",
      'process.stdout.write(JSON.stringify({ login: !!sp.login({}).id, kind: d.kind, why: d.why, status: d.httpStatus(), permit: d.isPermit(), obligations: d.obligations, refused }));',
    ].join('\n');
    const run = spawnSync(process.execPath, ['--input-type=module', '-e', program], { encoding: 'utf8', timeout: 30_000 });
    assert.equal(run.status, 0, run.stderr);
    const got = JSON.parse(run.stdout);
    assert.deepEqual(got, {
      login: true,
      kind: 'Unavailable',
      why: 'no pep section is configured',
      status: 403,
      permit: false,
      obligations: [],
      refused: { code: 'config', message: PEP_NOT_INSTALLED },
    });
    assert.match(PEP_NOT_INSTALLED, /npm install github:rcbj\/iya-pep-nodejs#[0-9a-f]{40}$/);
  });

  it("a decision is the package's Decision, kind a property", async () => {
    const sp = await ServiceProvider.create(base());
    const decision = await sp.decide({ nameId: 'n', attributes: {}, attributeFriendlyNames: {} } as never, { action: 'read', resourceType: 'order', resourceId: '1' });
    const { Decision } = await import('iya-pep');
    assert.ok(decision instanceof Decision);
    assert.equal(decision.kind, 'Unavailable');
  });
});

describe('pep.assertionKey placeholders', () => {
  const dir = mkdtempSync(join(tmpdir(), 'saml-pep-key-'));

  it('expands env: and file:, then resolves against the configuration directory', () => {
    process.env.SAML_PEP_TEST_KEY = '/etc/pep/key.pem';
    process.env.SAML_PEP_TEST_REL = 'keys/pep.pem';
    process.env.SAML_PEP_TEST_NESTED = 'file:nested.pem';
    try {
      assert.equal(pepSection({ pep: { assertionKey: 'env:SAML_PEP_TEST_KEY' } }, dir)?.assertionKey, '/etc/pep/key.pem');
      assert.equal(pepSection({ pep: { assertionKey: 'env:SAML_PEP_TEST_REL' } }, dir)?.assertionKey, join(dir, 'keys/pep.pem'));
      assert.equal(pepSection({ pep: { assertionKey: 'file:/etc/pep/key.pem' } }, dir)?.assertionKey, '/etc/pep/key.pem');
      assert.equal(pepSection({ pep: { assertionKey: 'file:pep.pem' } }, dir)?.assertionKey, join(dir, 'pep.pem'));
      assert.equal(pepSection({ pep: { assertionKey: 'env:SAML_PEP_TEST_NESTED' } }, dir)?.assertionKey, join(dir, 'nested.pem'));
      assert.equal(pepSection({ pep: { assertionKey: 'pep.pem' } }, dir)?.assertionKey, join(dir, 'pep.pem'));
    } finally {
      delete process.env.SAML_PEP_TEST_KEY;
      delete process.env.SAML_PEP_TEST_REL;
      delete process.env.SAML_PEP_TEST_NESTED;
    }
  });

  it('refuses a variable that is not set, an empty name, and nesting deeper than four', () => {
    delete process.env.SAML_PEP_TEST_UNSET;
    assert.throws(() => pepSection({ pep: { assertionKey: 'env:SAML_PEP_TEST_UNSET' } }, dir),
      (e: unknown) => e instanceof SamlError && e.code === 'config' && /SAML_PEP_TEST_UNSET is not set/.test(e.message));
    assert.throws(() => expandPlaceholder('env:', 'pep.assertionKey'), /env: is not set/);
    assert.equal(expandPlaceholder('file:file:file:file:k.pem', 'x'), 'k.pem');
    assert.throws(() => expandPlaceholder('file:file:file:file:file:k.pem', 'x'), /nested too deeply/);
  });

  it('a PEP built from an env: key reads the file it names', async () => {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const path = join(dir, 'pep-env.pem');
    writeFileSync(path, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    process.env.SAML_PEP_TEST_FILE = path;
    try {
      const sp = await ServiceProvider.create(base({ pep: { name: 'pep-env', mode: 'central', assertionKey: 'env:SAML_PEP_TEST_FILE', pdpUrl: 'http://127.0.0.1:9', heartbeatIntervalMs: 60_000 } }));
      const pep = sp.pep();
      assert.ok(pep);
      assert.ok(pep.keyThumbprint().length > 0, 'the key named by the variable was read');
      await pep.stop?.();
    } finally {
      delete process.env.SAML_PEP_TEST_FILE;
    }
  });
});
