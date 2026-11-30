// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The embedded PEP against a stub PDP. These tests load `iya-pep`. When that package cannot be
// loaded they fail with the "iya-pep package is not installed" refusal rather than being skipped.

import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { SamlError, ServiceProvider, buildPep, type SamlLogin } from '../src/index.ts';
import { ACS, SP_CERT, SP_ENTITY, SP_KEY, idpMetadata } from './stub-idp.ts';

const MISSING = 'npm test could not load iya-pep (a dev dependency: run npm ci)';

const READ_ONLY = '<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="orders" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/><Rule RuleId="read" Effect="Permit"><Target><AnyOf><AllOf><Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal"><AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">read</AttributeValue><AttributeDesignator Category="urn:oasis:names:tc:xacml:3.0:attribute-category:action" AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="false"/></Match></AllOf></AnyOf></Target></Rule></Policy>';

async function requireEngine(): Promise<void> {
  try {
    const mod = await import('iya-pep') as { Pep?: { create?: unknown }; default?: { Pep?: { create?: unknown } } };
    const root = mod.Pep ? mod : mod.default;
    if (!root?.Pep?.create) assert.fail(MISSING);
  } catch (err) {
    if (err && typeof err === 'object' && (err as { code?: string }).code === 'ERR_ASSERTION') throw err;
    assert.fail(MISSING);
  }
}

function ecKey(dir: string, name: string): string {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const path = join(dir, name);
  writeFileSync(path, privateKey.export({ type: 'pkcs8', format: 'pem' }));
  return path;
}

function base(extra: Record<string, unknown> = {}) {
  return {
    entityId: SP_ENTITY, acsUrl: ACS, privateKey: SP_KEY, certificate: SP_CERT, idpMetadata: idpMetadata(), ...extra,
  };
}

function who(): SamlLogin {
  return {
    nameId: 'alice', authnInstant: new Date(), issuer: 'https://idp.test/saml2', binding: 'post', encrypted: false,
    responseId: 'r', assertionId: 'a', attributes: { uid: ['alice'] }, attributeFriendlyNames: {},
  };
}

function holds(pep: { status(): unknown }): boolean {
  const status = pep.status() as { holdsPolicy?: boolean; holds_policy?: boolean };
  return !!(status?.holdsPolicy || status?.holds_policy);
}

describe('iya-pep engine', () => {
  it('refuses a PEP key whose thumbprint is the service provider key or ssf.clientKey', async () => {
    await requireEngine();
    const dir = mkdtempSync(join(tmpdir(), 'saml-pep-key-'));
    const same = join(dir, 'same.pem');
    writeFileSync(same, SP_KEY);
    await assert.rejects(
      () => buildPep({ name: 'pep-test', assertionKey: same, pdpUrl: 'http://127.0.0.1:9', mode: 'central' }, 'https://idp.test/saml2', SP_ENTITY, SP_KEY, undefined),
      (err: unknown) => err instanceof SamlError && /privateKey/.test(err.message),
    );
    const other = ecKey(dir, 'other.pem');
    await assert.rejects(
      () => buildPep({ name: 'pep-test', assertionKey: same, pdpUrl: 'http://127.0.0.1:9', mode: 'central' }, 'https://idp.test/saml2', SP_ENTITY, other, SP_KEY),
      (err: unknown) => err instanceof SamlError && /ssf\.clientKey/.test(err.message),
    );
    const built = await buildPep({ name: 'pep-test', assertionKey: other, pdpUrl: 'http://127.0.0.1:9', mode: 'central', heartbeatIntervalMs: 60_000 }, 'https://idp.test/saml2', SP_ENTITY, SP_KEY, undefined);
    assert.notEqual(built.pep.keyThumbprint(), '');
  });

  it('names pdpUrl when the identity provider entityID is not iya-sts', async () => {
    await requireEngine();
    const dir = mkdtempSync(join(tmpdir(), 'saml-pep-url-'));
    const key = ecKey(dir, 'pep.pem');
    await assert.rejects(
      () => buildPep({ name: 'pep-test', assertionKey: key, mode: 'central' }, 'urn:example:idp', SP_ENTITY, SP_KEY, undefined),
      (err: unknown) => err instanceof SamlError && /pep\.pdpUrl/.test(err.message) && /name the service in pep\.pdpUrl/.test(err.message),
    );
  });

  it('fails closed in local mode until a policy is held, then decides in process', async () => {
    await requireEngine();
    let policiesUp = false;
    let policies = 0;
    let evaluation = 0;
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
        if (path.startsWith('/xacml/pep/policies')) policies += 1;
        if (path.startsWith('/access/v1/evaluation')) evaluation += 1;
        const send = (status: number, body: unknown, type = 'application/json') => {
          const raw = typeof body === 'string' ? body : JSON.stringify(body);
          res.writeHead(status, { 'content-type': type });
          res.end(raw);
        };
        const authorization = req.headers.authorization ?? '';
        if (path !== '/oauth2/token' && !authorization.startsWith('DPoP ')) return send(401, { error: 'invalid_token' });
        if (path === '/oauth2/token') return send(200, { access_token: 'pep-token', token_type: 'DPoP', expires_in: 300 });
        if (path === '/xacml/pep/register') return send(201, { registered: true });
        if (path === '/xacml/pep/heartbeat') return send(200, { acknowledged: true, current: true });
        if (path === '/xacml/pep/authzen-catalogue') return send(200, { syncToken: 'c1', rows: [{ object: 'subject', property: 'acr', attributeId: 'urn:example:acr' }], settings: { obligationsProfile: false } });
        if (path === '/xacml/pep/policies') {
          if (!policiesUp) return send(503, { error: 'server_error', error_description: 'not now' });
          return send(200, { syncToken: 'p1', policies: [{ policyId: 'orders', kind: 'Policy', version: '1.0', isRoot: true, document: READ_ONLY }] });
        }
        if (path === '/admin-api/pep-audit') return send(200, { acknowledged: 0 });
        if (path === '/access/v1/evaluation') return send(200, { decision: true });
        return send(404, { error: 'not_found' });
      });
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const port = (server.address() as AddressInfo).port;
    const dir = mkdtempSync(join(tmpdir(), 'saml-pep-local-'));
    const key = ecKey(dir, 'pep.pem');
    let sp: ServiceProvider | undefined;
    try {
      sp = await ServiceProvider.create(base({
        pep: {
          name: 'pep-local', mode: 'local', pollIntervalMs: 1000, heartbeatIntervalMs: 60_000,
          assertionKey: key, pdpUrl: `http://127.0.0.1:${port}`,
        },
      }));
      const pep = sp.pep();
      assert.ok(pep);
      assert.equal(pep.config().signals, false);
      const closed = await sp.decide(who(), { action: 'read', resourceType: 'order', resourceId: '42' });
      assert.equal(closed.kind, 'Unavailable');
      policiesUp = true;
      const deadline = Date.now() + 8000;
      while (Date.now() < deadline && !holds(pep)) await new Promise((r) => setTimeout(r, 100));
      assert.equal(holds(pep), true, `the poll pulled once the service answered: ${JSON.stringify(pep.status())}`);
      assert.equal((await sp.decide(who(), { action: 'read', resourceType: 'order', resourceId: '42' })).isPermit(), true);
      assert.equal((await sp.decide(who(), { action: 'write', resourceType: 'order', resourceId: '42' })).kind, 'Deny');
      assert.equal((await sp.decide(who(), { action: 'read', resourceType: 'order', resourceId: '42' })).httpStatus(), 200);
      assert.equal((await sp.decide(who(), { action: 'write', resourceType: 'order', resourceId: '42' })).httpStatus(), 403);
      assert.equal(evaluation, 0, 'decided in process');
      assert.ok(policies >= 2, `policies were requested ${policies} times`);
    } finally {
      await sp?.pep()?.stop?.();
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});
