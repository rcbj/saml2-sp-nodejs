// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Concurrency: the library as a web application shares it, by many requests at once on Node's one thread,
// interleaving at every `await`. Each case starts its tasks together (one Promise.all, behind a barrier
// where the interleaving matters) and repeats for enough rounds to catch an ordering that breaks it.
//
//   multiple users        N people sign in at once; each gets their own login, none crossed
//   one-time values       N callbacks with one Response: exactly one accepted, every round
//   shared stores         the replay cache and the session index under concurrent add, remove, find, iterate
//   SSF                   session-revoked for A leaves B; track/untrack of one person keeps the subject;
//                         start() is re-entrant; stop() during a poll leaves no loop behind

import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { after, before, describe, it } from 'node:test';
import {
  EVENT, MemoryReplayCache, MemorySessionIndex, ServiceProvider, SignalsReceiver, type SamlConfig, type SamlLogin,
  type SessionIndex, type TrackedSession,
} from '../src/index.ts';
import { POLICIES_CHANGED_EVENT } from '../src/pep/saml-pep.ts';
import { queueSet, startTransmitter, type Transmitter } from './stub-transmitter.ts';
import { ACS, SP_CERT, SP_ENTITY, SP_KEY, idpMetadata, responseXml, signedAssertion } from './stub-idp.ts';

const N = 16;
const quiet = { info() {}, warn() {}, error() {} };
const b64 = (s: string) => Buffer.from(s, 'utf8').toString('base64');
const tick = () => new Promise<void>((r) => setImmediate(r));
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Resolves every waiter at once, so the tasks behind it start in the same turn. */
function barrier(): { wait: () => Promise<void>; open: () => void } {
  let open!: () => void;
  const gate = new Promise<void>((r) => { open = r; });
  return { wait: () => gate, open };
}

function config(): SamlConfig {
  return { entityId: SP_ENTITY, acsUrl: ACS, privateKey: SP_KEY, certificate: SP_CERT, idpMetadata: idpMetadata() };
}

function responseFor(person: string, requestId: string): string {
  const assertion = signedAssertion({ inResponseTo: requestId, nameId: person, mail: `${person}@example.com`, sessionIndex: `idp-${person}` }).xml;
  return responseXml({ inResponseTo: requestId, assertion });
}

const post = (sp: ServiceProvider, xml: string, requestId: string | string[]) =>
  sp.acs({ method: 'POST', url: '/saml/acs', body: { SAMLResponse: b64(xml) } }, { requestId });

describe('concurrency: sign-in', () => {
  it(`concurrency: ${N} people sign in at once, each gets their own login`, async () => {
    const sp = await ServiceProvider.create(config());
    for (let round = 0; round < 5; round++) {
      const people = Array.from({ length: N }, (_, i) => `user${round}-${i}`);
      const gate = barrier();
      const runs = people.map(async (person) => {
        const request = sp.login({ relayState: '/' });
        const xml = responseFor(person, request.id);
        await gate.wait();
        return post(sp, xml, request.id);
      });
      gate.open();
      const logins = await Promise.all(runs);
      assert.deepEqual(logins.map((l) => l.nameId), people, `round ${round}: every person got their own login`);
      assert.deepEqual(logins.map((l) => l.sessionIndex), people.map((p) => `idp-${p}`));
      assert.equal(new Set(logins.map((l) => l.assertionId)).size, N);
    }
  });

  it(`concurrency: one Response posted by ${N} callbacks at once is accepted exactly once, every round`, async () => {
    const sp = await ServiceProvider.create(config());
    for (let round = 0; round < 40; round++) {
      const request = sp.login({ relayState: '/' });
      const xml = responseFor('alice', request.id);
      const gate = barrier();
      const runs = Array.from({ length: N }, async () => {
        await gate.wait();
        return post(sp, xml, request.id);
      });
      gate.open();
      const settled = await Promise.allSettled(runs);
      const accepted = settled.filter((r) => r.status === 'fulfilled').length;
      assert.equal(accepted, 1, `round ${round}: ${accepted} accepted`);
      for (const r of settled) if (r.status === 'rejected') assert.match(String((r.reason as Error).message), /accepted before/);
    }
  });
});

describe('concurrency: shared stores', () => {
  it('concurrency: the replay cache records each id once under concurrent checkAndRecord', async () => {
    const cache = new MemoryReplayCache(100_000);
    const ids = Array.from({ length: 200 }, () => randomUUID());
    const until = new Date(Date.now() + 60_000);
    const gate = barrier();
    const runs = ids.flatMap((id) => Array.from({ length: 8 }, async () => {
      await gate.wait();
      await tick();
      return { id, seen: cache.checkAndRecord(id, until) };
    }));
    gate.open();
    const answers = await Promise.all(runs);
    for (const id of ids) assert.equal(answers.filter((a) => a.id === id && !a.seen).length, 1, `${id} accepted once`);
  });

  it('concurrency: the session index loses nothing under concurrent add, remove, find and iterate', async () => {
    const index = new MemorySessionIndex();
    const people = Array.from({ length: N }, (_, i) => `urn:uuid:p${i}`);
    for (let round = 0; round < 20; round++) {
      const keep = new Set<string>();
      const gate = barrier();
      const tasks: Promise<unknown>[] = [];
      for (const person of people) {
        for (let k = 0; k < 6; k++) {
          const id = `${round}-${person}-${k}`;
          tasks.push((async () => {
            await gate.wait();
            index.add({ localId: id, person, email: `${person.slice(9)}@example.com`, idpSession: `s-${id}` });
            await tick();
            if (k % 2) index.remove(id);
            else keep.add(id);
            index.byPerson(person);
            index.byEmail(`${person.slice(9)}@example.com`);
            index.byIdpSession(`s-${id}`);
          })());
        }
      }
      gate.open();
      await Promise.all(tasks);
      for (const person of people) {
        const want = [...keep].filter((id) => id.startsWith(`${round}-${person}-`)).sort();
        assert.deepEqual(index.byPerson(person).filter((id) => id.startsWith(`${round}-`)).sort(), want);
      }
    }
  });
});

const login = (person: string, sessionIndex: string): SamlLogin => ({
  nameId: person, authnInstant: new Date(), issuer: 'x', binding: 'post', encrypted: true, responseId: 'r', assertionId: randomUUID(),
  attributes: { 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier': [`urn:uuid:${person}`], 'urn:oid:0.9.2342.19200300.100.1.3': [`${person}@example.com`] },
  attributeFriendlyNames: {}, sessionIndex,
} as unknown as SamlLogin);

describe('concurrency: Shared Signals', () => {
  let t: Transmitter;
  before(async () => { t = await startTransmitter(); });
  after(async () => { await t.close(); });

  it('concurrency: session-revoked for A, with A and B signed in, ends only A', async () => {
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: t.url, onEndSessions: (ids) => { ended.push(...ids); }, pollIntervalMs: 60_000, log: quiet });
    await r.start();
    r.stop();
    const people = Array.from({ length: N }, (_, i) => `person${i}`);
    await Promise.all(people.map((p) => r.track(`L-${p}`, login(p, `IDP-${p}`))));
    queueSet(t, EVENT.sessionRevoked, { format: 'complex', user: { format: 'iss_sub', iss: t.url, sub: 'urn:uuid:person0' }, session: { format: 'opaque', id: 'IDP-person0' } });
    await r.pollOnce();
    assert.deepEqual(ended, ['L-person0']);
    for (const p of people.slice(1)) assert.deepEqual(await r.sessionIndex.byPerson(`urn:uuid:${p}`), [`L-${p}`], `${p} still signed in`);
  });

  it('concurrency: start() called many times at once starts one poll loop, and stop() ends it', async () => {
    const discoveries = t.discoveries;
    const r = new SignalsReceiver({ transmitter: t.url, onEndSessions: () => {}, pollIntervalMs: 10, log: quiet });
    await Promise.all(Array.from({ length: 8 }, () => r.start()));
    assert.equal(t.discoveries - discoveries, 1, 'the transmitter was discovered once');
    await sleep(60);
    r.stop();
    await sleep(40);
    const polls = t.polls;
    await sleep(150);
    assert.equal(t.polls, polls, 'no poll after stop()');
  });

  it('concurrency: stop() and start() again while a poll is in flight leave one poll loop', async () => {
    for (let round = 0; round < 3; round++) {
      t.pollDelay = 40;
      const r = new SignalsReceiver({ transmitter: t.url, onEndSessions: () => {}, pollIntervalMs: 10, log: quiet });
      await r.start();
      const polls = t.polls;
      while (t.polls === polls) await sleep(2); // the first poll is on the wire
      r.stop();
      await r.start();
      await sleep(120);
      r.stop();
      t.pollDelay = 0;
      await sleep(80);
      const after = t.polls;
      await sleep(150);
      assert.equal(t.polls, after, `round ${round}: a poll loop survived stop()`);
    }
  });

  it('concurrency: a stop() while start() is in progress wins', async () => {
    const r = new SignalsReceiver({ transmitter: t.url, onEndSessions: () => {}, pollIntervalMs: 10, log: quiet });
    const polls = t.polls;
    const starting = r.start();
    r.stop();
    await starting;
    await sleep(100);
    assert.equal(t.polls, polls, 'nothing polled');
  });

  it('concurrency: a sign-out and a new sign-in of one person at once leave the person subscribed', async () => {
    // An index whose lookups answer from the moment they were asked, after a delay, as a remote store does.
    class SlowIndex implements SessionIndex {
      readonly inner = new MemorySessionIndex();
      add(s: TrackedSession) { return sleep(1).then(() => this.inner.add(s)); }
      remove(id: string) { this.inner.remove(id); }
      take(id: string) { return this.inner.take(id); }
      byPerson(p: string) { const now = this.inner.byPerson(p); return sleep(20).then(() => now); }
      byEmail(e: string) { const now = this.inner.byEmail(e); return sleep(20).then(() => now); }
      byIdpSession(s: string) { return this.inner.byIdpSession(s); }
    }
    for (let round = 0; round < 3; round++) {
      const before = t.subjects.length;
      const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: new SlowIndex(), onEndSessions: () => {}, pollIntervalMs: 60_000, log: quiet });
      await r.start();
      r.stop();
      const person = `frank${round}`;
      await r.track('L-1', login(person, 'IDP-1'));
      // Twice: the first may join the poll start() began.
      await r.pollOnce();
      await r.pollOnce();
      await Promise.all([r.untrack('L-1'), r.track('L-2', login(person, 'IDP-2'))]);
      await r.pollOnce();
      await r.pollOnce();
      const calls = t.subjects.slice(before).filter((c) => c.subject.sub === `urn:uuid:${person}`);
      assert.ok(calls.length >= 1);
      assert.equal(calls.at(-1)!.add, true, `round ${round}: the last subject call for a signed-in person is Add (${calls.map((c) => (c.add ? 'add' : 'remove')).join(', ')})`);
    }
  });

  it('concurrency: stop() and start() again do not hand one policy event to the PEP twice', async () => {
    let told = 0;
    const pep = {
      config: () => ({ mode: 'local', application: 'app1' }),
      keyThumbprint: () => 'not-the-tls-key',
      start() {},
      decide: () => Promise.reject(new Error('unused')),
      onPolicyEvent: () => { told++; },
      status: () => ({}),
    };
    const r = new SignalsReceiver({ transmitter: t.url, onEndSessions: () => {}, pollIntervalMs: 60_000, pep, addSubjects: false, log: quiet });
    for (let i = 0; i < 3; i++) {
      await r.start();
      r.stop();
    }
    queueSet(t, POLICIES_CHANGED_EVENT, { format: 'opaque', id: 'app1' });
    // Twice: the first may join the poll start() began.
    await r.pollOnce();
    await r.pollOnce();
    assert.equal(told, 1);
  });

  it('concurrency: untrack after track of the only session removes the subject', async () => {
    const before = t.subjects.length;
    const r = new SignalsReceiver({ transmitter: t.url, onEndSessions: () => {}, pollIntervalMs: 60_000, log: quiet });
    await r.start();
    r.stop();
    await r.track('L-g', login('grace', 'IDP-g'));
    await r.untrack('L-g');
    // Twice: the first may join the poll start() began.
    await r.pollOnce();
    await r.pollOnce();
    const calls = t.subjects.slice(before).filter((c) => c.subject.sub === 'urn:uuid:grace');
    assert.deepEqual(calls.map((c) => c.add), [true, false]);
  });
});
