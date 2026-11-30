// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The receiver's side of the embedded PEP, against a stub transmitter. No iya-pep: the PEP is a stand-in
// that records stream state and policy events.

import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, it } from 'node:test';
import { POLICIES_CHANGED_EVENT, SamlError, SignalsReceiver, pemThumbprint, type PepHandle, type SamlLogin } from '../src/index.ts';

interface Recorded { subjects: Array<Record<string, unknown>>; states: unknown[]; events: unknown[]; patched: unknown[]; created?: unknown }

function standIn(application: string, mode: unknown = 'local', permitCacheMs = 0, thumbprint = 'pep-thumb'): PepHandle & { states: unknown[]; events: unknown[] } {
  const states: unknown[] = [];
  const events: unknown[] = [];
  return {
    states,
    events,
    config: () => ({ mode, permitCacheMs, application }),
    keyThumbprint: () => thumbprint,
    start: () => {},
    decide: () => { throw new Error('not asked'); },
    onPolicyEvent: (payload) => { events.push(payload); },
    setEventStream: (state) => { states.push(state); },
    status: () => ({ registered: true }),
  };
}

function login(): SamlLogin {
  return {
    nameId: 'alice', nameIdFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
    sessionIndex: 'idp-1', authnInstant: new Date(), issuer: 'https://idp.test', binding: 'post', encrypted: false,
    responseId: 'r', assertionId: 'a', attributeFriendlyNames: {},
    attributes: {
      'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier': ['urn:uuid:alice'],
      'urn:oid:0.9.2342.19200300.100.1.3': ['alice@example.com'],
    },
  };
}

async function transmitter(recorded: Recorded, options: { deliverPolicy?: boolean; refusePatch?: boolean; existing?: boolean } = {}): Promise<{ url: string; close(): Promise<void> }> {
  let base = '';
  const server = http.createServer((req, res) => {
    let text = '';
    req.on('data', (c) => { text += c; });
    req.on('end', () => {
      const out = (status: number, body?: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(body === undefined ? '' : JSON.stringify(body));
      };
      const url = new URL(req.url ?? '/', base);
      const body = text ? JSON.parse(text) as Record<string, unknown> : {};
      if (url.pathname === '/.well-known/ssf-configuration') {
        return out(200, {
          issuer: base, jwks_uri: `${base}/jwks`, configuration_endpoint: `${base}/ssf/stream`,
          add_subject_endpoint: `${base}/ssf/subjects/add`, remove_subject_endpoint: `${base}/ssf/subjects/remove`,
          delivery_methods_supported: ['urn:ietf:rfc:8936'],
        });
      }
      if (url.pathname === '/jwks') return out(200, { keys: [] });
      if (url.pathname === '/ssf/stream' && req.method === 'GET') {
        if (!options.existing) return out(200, []);
        return out(200, [{ stream_id: 's1', aud: 'app', delivery: { method: 'urn:ietf:rfc:8936', endpoint_url: `${base}/ssf/poll/s1` }, events_requested: ['https://schemas.openid.net/secevent/caep/event-type/session-revoked'], events_delivered: ['https://schemas.openid.net/secevent/caep/event-type/session-revoked'] }]);
      }
      if (url.pathname === '/ssf/stream' && req.method === 'PATCH') {
        recorded.patched.push(body);
        if (options.refusePatch) return out(400, { err: 'no' });
        return out(200, { stream_id: 's1', aud: 'app', delivery: { method: 'urn:ietf:rfc:8936', endpoint_url: `${base}/ssf/poll/s1` }, events_requested: body.events_requested, events_delivered: body.events_requested });
      }
      if (url.pathname === '/ssf/stream' && req.method === 'POST') {
        recorded.created = body;
        const delivered = options.deliverPolicy === false ? [] : body.events_requested;
        return out(201, { stream_id: 's1', aud: 'app', delivery: { method: 'urn:ietf:rfc:8936', endpoint_url: `${base}/ssf/poll/s1` }, events_requested: body.events_requested, events_delivered: delivered });
      }
      if (url.pathname.startsWith('/ssf/poll/')) return out(200, { sets: {}, moreAvailable: false });
      if (url.pathname === '/ssf/subjects/add' || url.pathname === '/ssf/subjects/remove') {
        recorded.subjects.push({ ...body, added: url.pathname.endsWith('/add') });
        return out(204);
      }
      return out(404, { err: 'not found' });
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return { url: base, close: () => new Promise((r) => server.close(() => r())) };
}

async function until(ready: () => boolean): Promise<void> {
  const deadline = Date.now() + 2000;
  while (!ready()) {
    assert.ok(Date.now() < deadline, 'timed out');
    await new Promise((r) => setTimeout(r, 20));
  }
}

describe('receiver and the embedded PEP', () => {
  it('reports the stream, adds the application subject and never removes it', async () => {
    const recorded: Recorded = { subjects: [], states: [], events: [], patched: [] };
    const stub = await transmitter(recorded);
    const pep = standIn('https://sp.test/saml/metadata');
    const receiver = new SignalsReceiver({
      transmitter: stub.url, pep, pollIntervalMs: 60_000, onEndSessions: () => {}, log: { info() {}, warn() {}, error() {} },
    });
    try {
      await receiver.start();
      assert.ok(receiver.eventsRequested().includes(POLICIES_CHANGED_EVENT));
      await until(() => recorded.subjects.some((call) => (call.subject as { format?: string })?.format === 'opaque'));
      const first = recorded.subjects[0]!;
      assert.equal((first.subject as { format: string; id: string }).format, 'opaque');
      assert.equal((first.subject as { id: string }).id, 'https://sp.test/saml/metadata');
      assert.equal(first.verified, true);
      assert.deepEqual(pep.states[0], 'requested');
      await receiver.track('L1', login());
      await receiver.pollOnce();
      const added = recorded.subjects.filter((call) => call.added).map((call) => call.subject as { format: string });
      assert.ok(added.some((subject) => subject.format === 'iss_sub'));
      assert.ok(added.some((subject) => subject.format === 'email'));
      await receiver.untrack('L1');
      await receiver.pollOnce();
      const removed = recorded.subjects.filter((call) => !call.added).map((call) => (call.subject as { format: string }).format);
      assert.deepEqual(removed.sort(), ['email', 'iss_sub']);
      assert.equal(recorded.subjects.filter((call) => !call.added && (call.subject as { format: string }).format === 'opaque').length, 0);
      receiver.stop();
      assert.equal(pep.states.at(-1), 'down');
    } finally {
      receiver.stop();
      await stub.close();
    }
  });

  it('does not add subjects when addSubjects is false, and skips policy events the PEP does not want', async () => {
    const quiet: Recorded = { subjects: [], states: [], events: [], patched: [] };
    const stub = await transmitter(quiet);
    const pep = standIn('https://sp.test/saml/metadata');
    const receiver = new SignalsReceiver({
      transmitter: stub.url, pep, addSubjects: false, pollIntervalMs: 60_000, onEndSessions: () => {}, log: { info() {}, warn() {}, error() {} },
    });
    try {
      await receiver.start();
      await receiver.track('L1', login());
      await receiver.pollOnce();
      assert.equal(quiet.subjects.length, 0);
      assert.equal(pep.states[0], 'requested');
    } finally {
      receiver.stop();
      await stub.close();
    }

    const central: Recorded = { subjects: [], states: [], events: [], patched: [] };
    const other = await transmitter(central);
    const cachedOff = standIn('https://sp.test/saml/metadata', 'central', 0);
    const plain = new SignalsReceiver({
      transmitter: other.url, pep: cachedOff, pollIntervalMs: 60_000, onEndSessions: () => {}, log: { info() {}, warn() {}, error() {} },
    });
    try {
      await plain.start();
      await plain.track('L1', login());
      await plain.pollOnce();
      assert.equal(cachedOff.states.length, 0);
      assert.equal(central.subjects.length, 0);
      assert.equal(plain.eventsRequested().includes(POLICIES_CHANGED_EVENT), false);
    } finally {
      plain.stop();
      await other.close();
    }
  });

  it('still starts when a stream update is refused, and refuses a PEP key that is the TLS client key', async () => {
    const recorded: Recorded = { subjects: [], states: [], events: [], patched: [] };
    const stub = await transmitter(recorded, { existing: true, refusePatch: true });
    const pep = standIn('https://sp.test/saml/metadata');
    const receiver = new SignalsReceiver({
      transmitter: stub.url, pep, pollIntervalMs: 60_000, onEndSessions: () => {}, log: { info() {}, warn() {}, error() {} },
    });
    try {
      await receiver.start();
      assert.equal(recorded.patched.length, 1);
      assert.equal(pep.states[0], 'excluded');
    } finally {
      receiver.stop();
      await stub.close();
    }

    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const thumb = pemThumbprint(pem);
    assert.ok(thumb);
    const clash = standIn('app', 'local', 0, thumb);
    const blocked = new SignalsReceiver({
      transmitter: 'http://127.0.0.1:9', pep: clash, tls: { key: pem }, onEndSessions: () => {},
    });
    await assert.rejects(() => blocked.start(), (err: unknown) => err instanceof SamlError && /TLS client key/.test(err.message) && /pep\.assertionKey/.test(err.message));
  });
});
