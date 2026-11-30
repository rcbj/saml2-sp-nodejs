// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The AuthZEN case table through a local-mode service provider and a stub PDP. Loads iya-pep; when that
// package is missing the test fails with "npm test could not load iya-pep".

import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { ServiceProvider } from '../src/index.ts';
import { ACS, SP_CERT, SP_ENTITY, SP_KEY, idpMetadata } from './stub-idp.ts';
import { TABLE, answerOf, ask, isExpected, phaseOf, requireEngine, xmlOf } from './authzen-support.ts';

function document(file: string): string {
  const xml = xmlOf(file);
  return xml;
}

function pulled(phase: string): unknown {
  const row = (key: string, root: boolean) => {
    const policy = TABLE.policies[key]!;
    const doc = document(policy.xacml);
    assert.ok(doc.includes(policy.policyId), `${policy.xacml} is not ${policy.policyId}`);
    return { name: policy.name ?? key, policyId: policy.policyId, kind: policy.kind, version: '1.0', isRoot: root, description: '', document: doc };
  };
  const policies = phase === 'root' ? [row('root', true)] : [row('application', true), row('shared', false)];
  return { syncToken: `azn-${phase}`, scope: 'bound-application', source: phase === 'root' ? 'root' : 'application', policies, withheld: [], note: '' };
}

function pipAnswer(query: string): string {
  const subject = /subject-id"[^>]*>\s*<AttributeValue[^>]*>([^<]*)</.exec(query);
  const id = subject?.[1] ?? '';
  const person = TABLE.directory[id] ?? {};
  let out = '<PIPResponse xmlns="urn:sts:xacml:pip:1.0">';
  for (const match of query.matchAll(/<AttributeDesignator[^>]*Category="([^"]*)"[^>]*AttributeId="([^"]*)"[^>]*DataType="([^"]*)"/g)) {
    const value = person[match[2] ?? ''];
    if (typeof value === 'string') {
      out += `<Attributes xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" Category="${match[1]}"><Attribute AttributeId="${match[2]}" IncludeInResult="false"><AttributeValue DataType="${match[3]}">${value}</AttributeValue></Attribute></Attributes>`;
    }
  }
  return `${out}</PIPResponse>`;
}

async function stub(phase: string): Promise<{ url: string; close(): Promise<void> }> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname.replace(/^\/realm\/azn/, '');
      const send = (status: number, body: unknown, type = 'application/json') => {
        const raw = typeof body === 'string' ? body : JSON.stringify(body);
        res.writeHead(status, { 'content-type': type });
        res.end(raw);
      };
      const authorization = req.headers.authorization ?? '';
      if (path !== '/oauth2/token' && !authorization.startsWith('DPoP ')) return send(401, { error: 'invalid_token' });
      if (path === '/oauth2/token') return send(200, { access_token: 'azn-token', token_type: 'DPoP', expires_in: 300 });
      if (path === '/xacml/pep/register') return send(201, { registered: true, identity: 'uid=pep-azn,ou=users,dc=azn' });
      if (path === '/xacml/pep/heartbeat') return send(200, { acknowledged: true, current: true });
      if (path === '/xacml/pep/authzen-catalogue') {
        return send(200, {
          syncToken: 'azn-c', realm: 'azn', rows: TABLE.catalogue,
          fgaApplications: phase === 'application' ? [SP_ENTITY] : [],
          settings: { obligationsProfile: true },
        });
      }
      if (path === '/xacml/pep/policies') return send(200, pulled(phase));
      if (path === '/xacml/pip') return send(200, pipAnswer(Buffer.concat(chunks).toString('utf8')), 'application/xml');
      if (path === '/admin-api/pep-audit') return send(200, { acknowledged: 0 });
      return send(404, { error: 'not_found' });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/realm/azn`;
  return { url, close: () => new Promise((resolve) => server.close(() => resolve())) };
}

function holds(status: unknown): boolean {
  const row = status as { holdsPolicy?: boolean; holds_policy?: boolean };
  return !!(row?.holdsPolicy || row?.holds_policy);
}

describe('authzen table', () => {
  it('decides as the table says, offline, in local mode', async () => {
    try {
      await requireEngine();
    } catch (err) {
      assert.fail((err as Error).message);
    }
    const subjectRoots = new Set(TABLE.catalogue.filter((row) => row.object === 'subject').map((row) => String(row.property).split('.')[0]));
    const failures: string[] = [];
    let run = 0;
    for (const phase of ['root', 'application'] as const) {
      const server = await stub(phase);
      const dir = mkdtempSync(join(tmpdir(), 'saml-authzen-'));
      const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const key = join(dir, 'pep.pem');
      writeFileSync(key, privateKey.export({ type: 'pkcs8', format: 'pem' }));
      let sp: ServiceProvider | undefined;
      try {
        sp = await ServiceProvider.create({
          entityId: SP_ENTITY, acsUrl: ACS, privateKey: SP_KEY, certificate: SP_CERT, idpMetadata: idpMetadata(),
          pep: {
            name: 'pep-azn', mode: 'local', assertionKey: key, pdpUrl: server.url,
            heartbeatIntervalMs: 60_000, pollIntervalMs: 60_000, decisionRecords: false,
            supportedObligations: TABLE.supportedObligations,
          },
        });
        const pep = sp.pep();
        assert.ok(pep);
        const deadline = Date.now() + 20_000;
        while (Date.now() < deadline && !holds(pep.status())) await new Promise((r) => setTimeout(r, 100));
        assert.equal(holds(pep.status()), true, `the local PEP did not hold the table's policy: ${JSON.stringify(pep.status())}`);
        const status = pep.status() as { catalogueSubjectProperties?: number; catalogue_subject_properties?: number; lastError?: string };
        const roots = status.catalogueSubjectProperties ?? status.catalogue_subject_properties;
        assert.equal(roots, subjectRoots.size, `every subject row of the table was read: ${status.lastError ?? ''}`);
        for (const row of TABLE.cases.filter((item) => phaseOf(item) === phase)) {
          run += 1;
          const decision = await ask(sp, row);
          const answer = answerOf(decision);
          const want = row.expect as { decision: string; obligations?: Array<{ type: unknown; properties: unknown }> };
          if (!isExpected(answer, want)) failures.push(`${String(row.name)} [${phase}]: ${JSON.stringify(answer)} (${decision.why()}), the table says ${JSON.stringify(want)}`);
        }
      } finally {
        await sp?.pep()?.stop?.();
        await server.close();
        rmSync(dir, { recursive: true, force: true });
      }
    }
    assert.equal(run, TABLE.cases.length, 'every case has a phase this runner knows');
    assert.deepEqual(failures, [], failures.join('\n'));
  });
});
