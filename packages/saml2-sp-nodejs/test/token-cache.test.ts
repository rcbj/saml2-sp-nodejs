// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The service provider's own state: envelopes, key providers, slot keys, lifetimes checked at the
// read, compare-and-set, revocation on Shared Signals through a shared store, the replay cache's
// hashed keys, and redaction.

import assert from 'node:assert/strict';
import crypto, { randomBytes } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { after, before, describe, it, mock } from 'node:test';
import { inspect } from 'node:util';
import {
  DEFAULT_ENDING_EVENTS, DEFAULT_EVENTS_REQUESTED, EVENT, EXTENDED_ENDING_EVENTS, HashedReplayCache, MemoryReplayCache, MemorySessionIndex, MemorySessionStore, RandomCacheKeyProvider,
  CacheKeyUnavailableError, SamlError, ServiceProvider, SignalsReceiver, StaticCacheKeyProvider, StoreSessionIndex, resolveConfig, type ReplayCache, type SamlLogin,
} from '../src/index.ts';
import { aadFor, isEnvelope, openWith, seal, slotKeyWith } from '../src/cache.ts';
import { queueSet, startTransmitter, type Transmitter } from './stub-transmitter.ts';
import { ACS, SP_CERT, SP_ENTITY, SP_KEY, idpMetadata, responseXml, signedAssertion } from './stub-idp.ts';

const quiet = { info() {}, warn() {}, error() {} };
const tick = () => new Promise<void>((r) => setImmediate(r));
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

function barrier(): { wait: () => Promise<void>; open: () => void } {
  let open!: () => void;
  const gate = new Promise<void>((r) => { open = r; });
  return { wait: () => gate, open };
}

function staticKeys(): StaticCacheKeyProvider {
  return new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', randomBytes(32));
}

function everything(x: unknown): string {
  return [inspect(x, { depth: 10, showHidden: false }), JSON.stringify(x) ?? '', String(x)].join('\n');
}

const login = (person: string, sessionIndex: string): SamlLogin => ({
  nameId: person, authnInstant: new Date(), issuer: 'x', binding: 'post', encrypted: true, responseId: 'r', assertionId: 'a',
  attributes: { 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier': [`urn:uuid:${person}`], 'urn:oid:0.9.2342.19200300.100.1.3': [`${person}@example.com`] },
  attributeFriendlyNames: {}, sessionIndex,
} as unknown as SamlLogin);

describe('token cache: envelopes and keys', () => {
  it('an envelope opens only in its own store, slot and kid, with a fresh nonce per write', () => {
    const key = { kid: 'k1', key: randomBytes(32) };
    const a = seal(key, 'ns', 'slot1', Buffer.from('hello'));
    const b = seal(key, 'ns', 'slot1', Buffer.from('hello'));
    assert.ok(isEnvelope(a));
    assert.equal(a.v, 1);
    assert.notEqual(a.nonce, b.nonce);
    assert.notEqual(a.ct, b.ct);
    assert.equal(openWith(key.key, 'ns', 'slot1', a)?.toString(), 'hello');
    assert.equal(openWith(key.key, 'ns', 'slot2', a), undefined, 'another slot');
    assert.equal(openWith(key.key, 'other', 'slot1', a), undefined, 'another store');
    assert.equal(openWith(key.key, 'ns', 'slot1', { ...a, kid: 'k2' }), undefined, 'another kid');
    assert.equal(openWith(randomBytes(32), 'ns', 'slot1', a), undefined, 'another key');
    const ct = Buffer.from(a.ct, 'base64url');
    ct[0]! ^= 1;
    assert.equal(openWith(key.key, 'ns', 'slot1', { ...a, ct: ct.toString('base64url') }), undefined, 'changed bytes');
    assert.equal(openWith(undefined, 'ns', 'slot1', a), undefined, 'no key');
  });

  it('the authenticated data is the label, namespace, slot and kid, each length-prefixed', () => {
    const aad = aadFor('ns', 'sl', 'k');
    const want = Buffer.concat([Buffer.from([0, 0, 0, 18]), Buffer.from('iya-token-cache/v1'), Buffer.from([0, 0, 0, 2]), Buffer.from('ns'),
      Buffer.from([0, 0, 0, 2]), Buffer.from('sl'), Buffer.from([0, 0, 0, 1]), Buffer.from('k')]);
    assert.deepEqual(aad, want);
  });

  it('slot keys are HMAC-SHA-256 under the index key, or SHA-256, never the value', () => {
    const ik = randomBytes(32);
    const h = slotKeyWith(ik, 'session-1');
    assert.notEqual(h, 'session-1');
    assert.equal(h, slotKeyWith(ik, 'session-1'));
    assert.notEqual(h, slotKeyWith(randomBytes(32), 'session-1'));
    assert.notEqual(h, slotKeyWith(undefined, 'session-1'));
    assert.match(slotKeyWith(undefined, 'session-1'), /^[A-Za-z0-9_-]{43}$/);
  });

  it('key providers never print a key', () => {
    const raw = randomBytes(32);
    const index = randomBytes(32);
    const s = new StaticCacheKeyProvider({ k1: raw }, 'k1', index);
    const r = new RandomCacheKeyProvider();
    for (const p of [s, r]) {
      const text = everything(p);
      for (const k of [raw, index, Buffer.from(p.current().key), Buffer.from(p.indexKey())]) {
        assert.ok(!text.includes(k.toString('hex')) && !text.includes(k.toString('base64')) && !text.includes(k.toString('base64url')), text);
      }
      assert.match(text, /redacted/);
    }
  });

  it('destroy() fills the keys with zeros', () => {
    const r = new RandomCacheKeyProvider();
    const key = r.current().key;
    r.destroy();
    assert.ok(Buffer.from(key).equals(Buffer.alloc(32)));
  });

  it('StaticCacheKeyProvider refuses a key that is not 32 bytes, or an unknown current kid', () => {
    assert.throws(() => new StaticCacheKeyProvider({ k1: randomBytes(16) }, 'k1', randomBytes(32)), /32 bytes/);
    assert.throws(() => new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k2', randomBytes(32)), /currentKid/);
    assert.throws(() => new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', randomBytes(31)), /32 bytes/);
  });
});

describe('token cache: StoreSessionIndex', () => {
  it('with cacheKeyProvider off (the default) it works, stores fields under hashed keys, and warns once', async () => {
    const warnings: string[] = [];
    const store = new MemorySessionStore();
    const a = new StoreSessionIndex({ store, log: { warn: (m: string) => warnings.push(m) } });
    const b = new StoreSessionIndex({ store, log: { warn: (m: string) => warnings.push(m) } });
    assert.equal(warnings.length, 1);
    assert.match(warnings[0]!, /cacheKeyProvider/);
    await a.add({ localId: 'L-1', person: 'urn:uuid:p', email: 'P@Example.com', idpSession: 'S-1' });
    assert.deepEqual(await b.byPerson('urn:uuid:p'), ['L-1']);
    assert.deepEqual(await b.byEmail('p@example.com'), ['L-1']);
    assert.deepEqual(await b.byIdpSession('S-1'), ['L-1']);
    assert.equal(await b.containsAsync('L-1'), true);
    const [slot, entry] = store.entries()[0]!;
    assert.equal(slot, slotKeyWith(undefined, 'L-1'));
    assert.equal((entry.value as { v: number }).v, 0);
    for (const name of store.setNames()) assert.ok(!name.includes('urn:uuid:p') && !name.includes('S-1') && !name.includes('example'), name);
    await b.remove('L-1');
    assert.equal(await a.containsAsync('L-1'), false);
    assert.equal(store.size, 0);
    assert.deepEqual(store.setNames(), []);
  });

  it('with a provider, nothing raw is stored: not the session id, person, email or IdP session', async () => {
    const store = new MemorySessionStore();
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    await index.add({ localId: 'L-secret-1', person: 'urn:uuid:person-x', email: 'x@example.com', idpSession: 'IDP-SESSION-X' });
    const dump = JSON.stringify(store.entries()) + JSON.stringify(store.setNames());
    for (const raw of ['L-secret-1', 'person-x', 'x@example.com', 'IDP-SESSION-X']) assert.ok(!dump.includes(raw), raw);
    assert.ok(isEnvelope(store.entries()[0]![1].value));
    assert.deepEqual(await index.byPerson('urn:uuid:person-x'), ['L-secret-1']);
  });

  it('with a provider, a plaintext, undecryptable or moved entry is no session and is deleted', async () => {
    const store = new MemorySessionStore();
    const keys = staticKeys();
    const plain = new StoreSessionIndex({ store, log: quiet });
    await plain.add({ localId: 'L-legacy', person: 'urn:uuid:legacy' });
    const sealed = new StoreSessionIndex({ store, cacheKeyProvider: keys });
    // A legacy entry is keyed by SHA-256, so the sealed index looks elsewhere; put it where it looks.
    const [, legacy] = store.entries()[0]!;
    const slot = slotKeyWith(keys.indexKey(), 'L-legacy');
    store.set(slot, legacy);
    assert.equal(await sealed.containsAsync('L-legacy'), false);
    assert.equal(store.get(slot), undefined, 'deleted');

    await sealed.add({ localId: 'L-2', person: 'urn:uuid:two' });
    const other = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', keys.indexKey()) });
    assert.equal(await other.containsAsync('L-2'), false, 'another key');
    assert.equal(store.get(slotKeyWith(keys.indexKey(), 'L-2')), undefined);

    await sealed.add({ localId: 'L-3', person: 'urn:uuid:three' });
    await sealed.add({ localId: 'L-4', person: 'urn:uuid:four' });
    const s3 = slotKeyWith(keys.indexKey(), 'L-3');
    const s4 = slotKeyWith(keys.indexKey(), 'L-4');
    store.set(s4, store.get(s3)!);
    assert.equal(await sealed.containsAsync('L-4'), false, 'an entry copied to another slot does not open');
    assert.equal(await sealed.containsAsync('L-3'), true);
  });

  it('rotation: entries written under an older kid stay readable; new ones use the current kid', async () => {
    const store = new MemorySessionStore();
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const ik = randomBytes(32);
    const before = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik) });
    await before.add({ localId: 'L-old', person: 'urn:uuid:r' });
    const afterRotation = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2 }, 'k2', ik) });
    await afterRotation.add({ localId: 'L-new', person: 'urn:uuid:r' });
    assert.deepEqual((await afterRotation.byPerson('urn:uuid:r')).sort(), ['L-new', 'L-old']);
    const kids = store.entries().map(([, e]) => (e.value as { kid: string }).kid).sort();
    assert.deepEqual(kids, ['k1', 'k2']);
  });

  it('a callback provider (a key-management service) may answer with promises', async () => {
    const key = randomBytes(32);
    const ik = randomBytes(32);
    const kms = {
      current: async () => ({ kid: 'kms-1', key }),
      byId: async (kid: string) => (kid === 'kms-1' ? key : undefined),
      indexKey: async () => ik,
    };
    const index = new StoreSessionIndex({ store: new MemorySessionStore(), cacheKeyProvider: kms });
    await index.add({ localId: 'L-k', idpSession: 'S-k' });
    assert.deepEqual(await index.byIdpSession('S-k'), ['L-k']);
  });

  it('a store without compareAndSet still works (get-check-set)', async () => {
    const inner = new MemorySessionStore();
    const store = {
      get: (s: string) => inner.get(s), set: (s: string, e: never) => inner.set(s, e), delete: (s: string) => inner.delete(s),
      addMember: (n: string, m: string) => inner.addMember(n, m), removeMember: (n: string, m: string) => inner.removeMember(n, m), members: (n: string) => inner.members(n),
    };
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    await index.add({ localId: 'L-n', person: 'urn:uuid:n' });
    assert.deepEqual(await index.byPerson('urn:uuid:n'), ['L-n']);
    assert.equal((await index.takeAsync('L-n'))?.localId, 'L-n');
    assert.deepEqual(await index.byPerson('urn:uuid:n'), []);
  });

  it('re-tracking a session under another person moves it', async () => {
    const index = new StoreSessionIndex({ store: new MemorySessionStore(), cacheKeyProvider: staticKeys() });
    await index.add({ localId: 'L-m', person: 'urn:uuid:a' });
    await index.add({ localId: 'L-m', person: 'urn:uuid:b' });
    assert.deepEqual(await index.byPerson('urn:uuid:a'), []);
    assert.deepEqual(await index.byPerson('urn:uuid:b'), ['L-m']);
  });
});

describe('token cache: lifetimes at the read', () => {
  before(() => mock.timers.enable({ apis: ['Date'], now: Date.parse('2027-01-01T00:00:00Z') }));
  after(() => mock.timers.reset());

  for (const kind of ['memory', 'store'] as const) {
    const make = (o: { idleTimeout?: number; absoluteLifetime?: number } = {}) => (kind === 'memory'
      ? new MemorySessionIndex(100, o)
      : new StoreSessionIndex({ store: new MemorySessionStore(), cacheKeyProvider: staticKeys(), ...o }));
    const has = async (index: MemorySessionIndex | StoreSessionIndex, id: string): Promise<boolean> => (index instanceof MemorySessionIndex
      ? index.contains(id)
      : index.containsAsync(id));

    it(`${kind}: no idle timeout by default, so a session nobody touched is still found`, async () => {
      const index = make();
      await index.add({ localId: 'L-quiet', person: 'urn:uuid:q' });
      mock.timers.tick(25 * 24 * HOUR);
      assert.deepEqual(await index.byPerson('urn:uuid:q'), ['L-quiet']);
      assert.equal(await has(index, 'L-quiet'), true);
    });

    it(`${kind}: an idle timeout, when set, is checked at the read, and use keeps a session alive`, async () => {
      const index = make({ idleTimeout: 24 * HOUR });
      await index.add({ localId: 'L-busy', person: 'urn:uuid:i' });
      await index.add({ localId: 'L-idle', person: 'urn:uuid:i' });
      for (let h = 0; h < 30; h++) {
        mock.timers.tick(HOUR);
        assert.equal(await has(index, 'L-busy'), true, `hour ${h}`);
      }
      assert.equal(await has(index, 'L-idle'), false);
    });

    it(`${kind}: absolute lifetime (30 days default) ends a session however busy`, async () => {
      const index = make();
      await index.add({ localId: 'L-a', person: 'urn:uuid:a' });
      for (let d = 0; d < 29; d++) {
        for (let h = 0; h < 24; h += 12) {
          mock.timers.tick(12 * HOUR);
          assert.equal(await has(index, 'L-a'), true);
        }
      }
      mock.timers.tick(24 * HOUR);
      assert.equal(await has(index, 'L-a'), false);
    });

    it(`${kind}: 0 turns each lifetime off`, async () => {
      const index = make({ idleTimeout: 0, absoluteLifetime: 0 });
      await index.add({ localId: 'L-forever', person: 'urn:uuid:f' });
      mock.timers.tick(90 * 24 * HOUR);
      assert.equal(await has(index, 'L-forever'), true);
    });

    it(`${kind}: a lookup never names a session past its lifetime, and deletes it`, async () => {
      const index = make({ idleTimeout: 24 * HOUR });
      await index.add({ localId: 'L-old', person: 'urn:uuid:o', idpSession: 'S-old' });
      mock.timers.tick(25 * HOUR);
      assert.deepEqual(await index.byPerson('urn:uuid:o'), []);
      assert.deepEqual(await index.byIdpSession('S-old'), []);
      if (index instanceof MemorySessionIndex) assert.equal(index.size, 0);
    });

    it(`${kind}: an entry past its own expiresAt is never named`, async () => {
      const index = make();
      await index.add({ localId: 'L-x', person: 'urn:uuid:x', expiresAt: new Date(Date.now() + MINUTE) });
      mock.timers.tick(2 * MINUTE);
      assert.deepEqual(await index.byPerson('urn:uuid:x'), []);
    });
  }

  it('lastUsedAt is written back at most once a minute', async () => {
    const store = new MemorySessionStore();
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    await index.add({ localId: 'L-w', person: 'urn:uuid:w' });
    const version = () => store.entries()[0]![1].version;
    const first = version();
    assert.match(first, /^[A-Za-z0-9_-]{22}\.1$/);
    const gen = first.slice(0, 22);
    for (let i = 0; i < 10; i++) {
      mock.timers.tick(5_000);
      await index.containsAsync('L-w');
    }
    assert.equal(version(), first, '50 seconds: no write');
    mock.timers.tick(10_000);
    await index.containsAsync('L-w');
    assert.equal(version(), `${gen}.2`, 'a minute: one write, in the same generation');
    await index.containsAsync('L-w');
    assert.equal(version(), `${gen}.2`);
  });
});

describe('token cache: revocation on Shared Signals through a shared store', () => {
  let t: Transmitter;
  before(async () => { t = await startTransmitter(); });
  after(async () => { await t.close(); });

  const user = (person: string) => ({ format: 'iss_sub', iss: t.url, sub: `urn:uuid:${person}` });
  const cases: Array<{ name: string; type: string; subject: () => object; gone: string[]; extended?: boolean }> = [
    { name: 'CAEP session-revoked by session', type: EVENT.sessionRevoked, subject: () => ({ format: 'complex', user: user('alice'), session: { format: 'opaque', id: 'IDP-alice-1' } }), gone: ['L-alice-1'] },
    { name: 'CAEP session-revoked by subject only', type: EVENT.sessionRevoked, subject: () => user('alice'), gone: ['L-alice-1', 'L-alice-2'] },
    { name: 'CAEP credential-change', type: EVENT.credentialChange, subject: () => user('alice'), gone: ['L-alice-1', 'L-alice-2'], extended: true },
    { name: 'CAEP token-claims-change', type: EVENT.tokenClaimsChange, subject: () => user('alice'), gone: ['L-alice-1', 'L-alice-2'], extended: true },
    { name: 'RISC sessions-revoked', type: EVENT.sessionsRevoked, subject: () => user('alice'), gone: ['L-alice-1', 'L-alice-2'] },
    { name: 'RISC account-disabled', type: EVENT.accountDisabled, subject: () => user('alice'), gone: ['L-alice-1', 'L-alice-2'] },
    { name: 'RISC account-purged', type: EVENT.accountPurged, subject: () => user('alice'), gone: ['L-alice-1', 'L-alice-2'] },
    { name: 'RISC credential-compromise by email', type: EVENT.credentialCompromise, subject: () => ({ format: 'email', email: 'ALICE@example.com' }), gone: ['L-alice-1', 'L-alice-2'] },
    { name: 'RISC identifier-changed', type: EVENT.identifierChanged, subject: () => ({ format: 'email', email: 'alice@example.com' }), gone: ['L-alice-1', 'L-alice-2'], extended: true },
    { name: 'CAEP credential-change with the default endOn (ends nothing)', type: EVENT.credentialChange, subject: () => user('alice'), gone: [] },
    { name: 'CAEP token-claims-change with the default endOn (ends nothing)', type: EVENT.tokenClaimsChange, subject: () => user('alice'), gone: [] },
    { name: 'RISC identifier-changed with the default endOn (ends nothing)', type: EVENT.identifierChanged, subject: () => ({ format: 'email', email: 'alice@example.com' }), gone: [] },
    { name: 'CAEP assurance-level-change (ends nothing)', type: EVENT.assuranceLevelChange, subject: () => user('alice'), gone: [] },
  ];

  for (const c of cases) {
    it(`${c.name}${c.extended ? ' (endOn: EXTENDED_ENDING_EVENTS)' : ''} removes exactly ${c.gone.length ? c.gone.join(', ') : 'nothing'}, seen from another process`, async () => {
      const store = new MemorySessionStore();
      const keys = staticKeys();
      const here = new StoreSessionIndex({ store, cacheKeyProvider: keys });
      const there = new StoreSessionIndex({ store, cacheKeyProvider: keys });
      const ended: string[] = [];
      const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: here, onEndSessions: (ids) => { ended.push(...ids); }, pollIntervalMs: 60_000, addSubjects: false, log: quiet, ...(c.extended ? { endOn: EXTENDED_ENDING_EVENTS } : {}) });
      await r.start();
      r.stop();
      const all = ['L-alice-1', 'L-alice-2', 'L-bob-1'];
      await there.add({ localId: 'L-alice-1', person: 'urn:uuid:alice', email: 'alice@example.com', idpSession: 'IDP-alice-1' });
      await there.add({ localId: 'L-alice-2', person: 'urn:uuid:alice', email: 'alice@example.com', idpSession: 'IDP-alice-2' });
      await there.add({ localId: 'L-bob-1', person: 'urn:uuid:bob', email: 'bob@example.com', idpSession: 'IDP-bob-1' });
      queueSet(t, c.type, c.subject());
      await r.pollOnce();
      await r.pollOnce(); // acknowledges
      assert.deepEqual(ended.sort(), [...c.gone].sort());
      for (const id of all) assert.equal(await there.containsAsync(id), !c.gone.includes(id), id);
    });
  }

  it('the default ending and requested events are exactly the earlier ones', () => {
    assert.deepEqual([...DEFAULT_ENDING_EVENTS], [EVENT.sessionRevoked, EVENT.accountDisabled, EVENT.accountPurged, EVENT.credentialCompromise, EVENT.sessionsRevoked]);
    assert.deepEqual([...DEFAULT_EVENTS_REQUESTED], [
      EVENT.sessionRevoked, EVENT.credentialChange, EVENT.assuranceLevelChange, EVENT.tokenClaimsChange,
      EVENT.accountDisabled, EVENT.accountEnabled, EVENT.accountPurged, EVENT.credentialCompromise,
      EVENT.sessionsRevoked, EVENT.accountCredentialChangeRequired,
    ]);
    assert.deepEqual([...EXTENDED_ENDING_EVENTS], [...DEFAULT_ENDING_EVENTS, EVENT.credentialChange, EVENT.tokenClaimsChange, EVENT.identifierChanged]);
  });

  it('with no receiver configured nothing is removed (the default)', async () => {
    const index = new MemorySessionIndex();
    index.add({ localId: 'L-1', person: 'urn:uuid:alice' });
    queueSet(t, EVENT.accountDisabled, user('alice'));
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(index.contains('L-1'), true);
    // Drain the queued SET so a later receiver on this transmitter does not see it.
    const r = new SignalsReceiver({ transmitter: t.url, onEndSessions: () => {}, pollIntervalMs: 60_000, addSubjects: false, log: quiet });
    await r.start();
    r.stop();
    await r.pollOnce();
    await r.pollOnce();
  });

  it('concurrency: revocation racing sign-ins of the same person in another process', async () => {
    const store = new MemorySessionStore();
    const keys = staticKeys();
    const here = new StoreSessionIndex({ store, cacheKeyProvider: keys });
    const there = new StoreSessionIndex({ store, cacheKeyProvider: keys });
    const ended = new Set<string>();
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: here, onEndSessions: (ids) => { ids.forEach((i) => ended.add(i)); }, pollIntervalMs: 60_000, addSubjects: false, log: quiet });
    await r.start();
    r.stop();
    for (let round = 0; round < 10; round++) {
      const before = Array.from({ length: 10 }, (_, i) => `R${round}-before-${i}`);
      for (const id of before) await there.add({ localId: id, person: `urn:uuid:carol${round}` });
      queueSet(t, EVENT.accountDisabled, user(`carol${round}`));
      const gate = barrier();
      const during = Array.from({ length: 10 }, (_, i) => `R${round}-during-${i}`);
      const tasks = [
        (async () => { await gate.wait(); await r.pollOnce(); })(),
        ...during.map((id) => (async () => { await gate.wait(); await tick(); await there.add({ localId: id, person: `urn:uuid:carol${round}` }); })()),
      ];
      gate.open();
      await Promise.all(tasks);
      await r.pollOnce();
      // Every session that existed before the event is gone; one created during it either ended or is
      // tracked and findable, never lost in between.
      for (const id of before) assert.equal(await there.containsAsync(id), false, id);
      const left = new Set(await here.byPerson(`urn:uuid:carol${round}`));
      for (const id of during) assert.ok(ended.has(id) !== left.has(id), `${id}: ended ${ended.has(id)}, tracked ${left.has(id)}`);
    }
  });
});

describe('token cache: concurrency over one shared store', () => {
  it('two processes adding, removing, re-tracking and looking up at once lose nothing and keep nothing extra', async () => {
    const store = new MemorySessionStore();
    const keys = staticKeys();
    const a = new StoreSessionIndex({ store, cacheKeyProvider: keys });
    const b = new StoreSessionIndex({ store, cacheKeyProvider: keys });
    for (let round = 0; round < 15; round++) {
      const keep = new Set<string>();
      const gate = barrier();
      const tasks: Promise<unknown>[] = [];
      for (let p = 0; p < 8; p++) {
        const person = `urn:uuid:r${round}p${p}`;
        for (let k = 0; k < 6; k++) {
          const id = `${round}-${p}-${k}`;
          const [w, other] = k % 2 ? [a, b] : [b, a];
          tasks.push((async () => {
            await gate.wait();
            await w.add({ localId: id, person, idpSession: `s-${id}` });
            await tick();
            await other.byPerson(person);
            if (k % 3 === 0) await other.remove(id);
            else keep.add(id);
            await w.byIdpSession(`s-${id}`);
          })());
        }
      }
      gate.open();
      await Promise.all(tasks);
      for (let p = 0; p < 8; p++) {
        const want = [...keep].filter((id) => id.startsWith(`${round}-${p}-`)).sort();
        assert.deepEqual((await a.byPerson(`urn:uuid:r${round}p${p}`)).sort(), want);
        assert.deepEqual((await b.byPerson(`urn:uuid:r${round}p${p}`)).sort(), want);
      }
    }
  });

  it('concurrent takeAsync() of one session in two processes hands it to exactly one', async () => {
    const store = new MemorySessionStore();
    const keys = staticKeys();
    const a = new StoreSessionIndex({ store, cacheKeyProvider: keys });
    const b = new StoreSessionIndex({ store, cacheKeyProvider: keys });
    for (let round = 0; round < 50; round++) {
      await a.add({ localId: `T-${round}`, person: 'urn:uuid:t' });
      const gate = barrier();
      const runs = [a, b, a, b].map(async (x) => { await gate.wait(); return x.takeAsync(`T-${round}`); });
      gate.open();
      const got = await Promise.all(runs);
      assert.equal(got.filter(Boolean).length, 1, `round ${round}`);
    }
  });
});

describe('token cache: the replay cache', () => {
  it('is handed slot keys, never assertion IDs, and still refuses a replay', async () => {
    const seen: string[] = [];
    const inner = new MemoryReplayCache();
    const recording: ReplayCache = { checkAndRecord: (id, until) => { seen.push(id); return inner.checkAndRecord(id, until); } };
    const until = new Date(Date.now() + HOUR);
    const plain = new HashedReplayCache(recording);
    assert.equal(await plain.checkAndRecord('https://idp _assertion-1', until), false);
    assert.equal(await plain.checkAndRecord('https://idp _assertion-1', until), true);
    assert.equal(seen[0], slotKeyWith(undefined, 'https://idp _assertion-1'));
    assert.ok(seen.every((s) => !s.includes('assertion-1')));
    const keys = staticKeys();
    const keyed = new HashedReplayCache(recording, keys);
    assert.equal(await keyed.checkAndRecord('https://idp _assertion-2', until), false);
    assert.equal(seen.at(-1), slotKeyWith(keys.indexKey(), 'https://idp _assertion-2'));
  });

  for (const withProvider of [false, true]) {
    it(`two service providers sharing one replay cache refuse a replay${withProvider ? ' (cacheKeyProvider on)' : ' (cacheKeyProvider off, the default)'}`, async () => {
      const seen: string[] = [];
      const inner = new MemoryReplayCache();
      const shared: ReplayCache = { checkAndRecord: async (id, until) => { seen.push(id); await tick(); return inner.checkAndRecord(id, until); } };
      const keys = staticKeys();
      const options = { replayCache: shared, legacyReplayKeys: false, ...(withProvider ? { cacheKeyProvider: keys } : {}) };
      const config = { entityId: SP_ENTITY, acsUrl: ACS, privateKey: SP_KEY, certificate: SP_CERT, idpMetadata: idpMetadata() };
      const one = await ServiceProvider.create(config, options);
      const two = await ServiceProvider.create(config, options);
      const request = one.login();
      const assertion = signedAssertion({ inResponseTo: request.id, nameId: 'alice', mail: 'alice@example.com', sessionIndex: 'idp-alice' });
      const body = { SAMLResponse: Buffer.from(responseXml({ inResponseTo: request.id, assertion: assertion.xml })).toString('base64') };
      const who = await one.acs({ method: 'POST', url: '/saml/acs', body }, { requestId: request.id });
      await assert.rejects(two.acs({ method: 'POST', url: '/saml/acs', body }, { requestId: request.id }), /accepted before/);
      assert.equal(seen.length, withProvider ? 3 : 2, 'with a provider: the keyless slot and the keyed one, then the replay stops at the keyless one');
      assert.ok(seen.every((id) => !id.includes(who.assertionId)), 'the store never saw the assertion ID');
    });
  }

  it('C1: a failing key provider refuses the assertion (fails closed), and once it recovers the same assertion is still a replay', async () => {
    const keys = staticKeys();
    let down = false;
    const flaky = {
      current: () => keys.current(),
      byId: (kid: string) => keys.byId(kid),
      indexKey: async () => {
        if (down) throw new Error('KMS outage at https://kms.internal');
        return keys.indexKey();
      },
    };
    const config = { entityId: SP_ENTITY, acsUrl: ACS, privateKey: SP_KEY, certificate: SP_CERT, idpMetadata: idpMetadata() };
    const sp = await ServiceProvider.create(config, { cacheKeyProvider: flaky });
    const request = sp.login();
    const assertion = signedAssertion({ inResponseTo: request.id, nameId: 'frank', mail: 'frank@example.com', sessionIndex: 'idp-frank' });
    const body = { SAMLResponse: Buffer.from(responseXml({ inResponseTo: request.id, assertion: assertion.xml })).toString('base64') };
    down = true;
    await assert.rejects(sp.acs({ method: 'POST', url: '/saml/acs', body }, { requestId: request.id }), (err: unknown) => {
      assert.ok(err instanceof CacheKeyUnavailableError, String(err));
      assert.ok(!String((err as Error).message).includes('kms'));
      return true;
    });
    down = false;
    await assert.rejects(sp.acs({ method: 'POST', url: '/saml/acs', body }, { requestId: request.id }), (err: unknown) => err instanceof SamlError && err.code === 'replay');
    // A fresh assertion with the provider up is accepted once, then refused.
    const request2 = sp.login();
    const a2 = signedAssertion({ inResponseTo: request2.id, nameId: 'frank', mail: 'frank@example.com', sessionIndex: 'idp-frank-2' });
    const body2 = { SAMLResponse: Buffer.from(responseXml({ inResponseTo: request2.id, assertion: a2.xml })).toString('base64') };
    assert.equal((await sp.acs({ method: 'POST', url: '/saml/acs', body: body2 }, { requestId: request2.id })).nameId, 'frank');
    down = true; // a replay is refused as a replay even while the provider is down: the keyless slot answers first
    await assert.rejects(sp.acs({ method: 'POST', url: '/saml/acs', body: body2 }, { requestId: request2.id }), (err: unknown) => err instanceof SamlError && err.code === 'replay');
  });

  it('with a provider, a concurrent replay is still accepted exactly once', async () => {
    const cache = new HashedReplayCache(new MemoryReplayCache(), staticKeys());
    const until = new Date(Date.now() + HOUR);
    for (let round = 0; round < 20; round++) {
      const gate = barrier();
      const runs = Array.from({ length: 16 }, async () => { await gate.wait(); return cache.checkAndRecord(`idp a-${round}`, until); });
      gate.open();
      const seen = await Promise.all(runs);
      assert.equal(seen.filter((x) => !x).length, 1, `round ${round}`);
    }
  });

  it('keeps its bound at the insert', () => {
    const cache = new HashedReplayCache(new MemoryReplayCache(2));
    const until = new Date(Date.now() + HOUR);
    cache.checkAndRecord('1', until);
    cache.checkAndRecord('2', until);
    assert.throws(() => cache.checkAndRecord('3', until), /cannot record another/);
  });
});

describe('token cache: key errors, unknown kids, versions, shared instances, eviction', () => {
  it('C1: a key provider that throws or rejects propagates CacheKeyUnavailableError, deletes nothing, and the entry is found once it recovers', async () => {
    const store = new MemorySessionStore();
    const keys = staticKeys();
    const failing = new Set<string>();
    const flaky = {
      current: () => {
        if (failing.has('current')) throw new Error('KMS https://kms.internal/secret-path timed out');
        return keys.current();
      },
      byId: async (kid: string) => {
        if (failing.has('byId')) throw new Error('KMS https://kms.internal/secret-path timed out');
        return keys.byId(kid);
      },
      indexKey: () => (failing.has('indexKey') ? Promise.reject(new Error('KMS https://kms.internal/secret-path timed out')) : keys.indexKey()),
    };
    const index = new StoreSessionIndex({ store, cacheKeyProvider: flaky });
    await index.add({ localId: 'L-c1', person: 'urn:uuid:c1', idpSession: 'S-c1' });
    const typed = (err: unknown) => {
      assert.ok(err instanceof CacheKeyUnavailableError, String(err));
      assert.ok(err instanceof SamlError);
      assert.equal(err.code, 'cache_key_unavailable');
      assert.ok(!everything(err).includes('kms.internal') && !String(err.message).includes('KMS'), 'no provider detail');
      assert.equal((err as Error).cause, undefined);
      return true;
    };
    for (const method of ['byId', 'indexKey']) {
      failing.add(method);
      await assert.rejects(index.containsAsync('L-c1'), typed);
      await assert.rejects(index.byPerson('urn:uuid:c1'), typed);
      await assert.rejects(index.byIdpSession('S-c1'), typed);
      await assert.rejects(index.takeAsync('L-c1'), typed);
      // remove() needs the index key for the slot, but never byId: a sign-out deletes without decrypting.
      if (method === 'indexKey') await assert.rejects(index.remove('L-c1'), typed);
      failing.delete(method);
      assert.equal(store.size, 1, `${method}: the entry is kept`);
      assert.deepEqual(await index.byPerson('urn:uuid:c1'), ['L-c1'], `${method}: found once it recovers, membership kept`);
      assert.equal(await index.containsAsync('L-c1'), true);
    }
    // A write: nothing is recorded and nothing existing is touched.
    failing.add('current');
    await assert.rejects(index.add({ localId: 'L-c1', person: 'urn:uuid:other' }), typed);
    await assert.rejects(index.add({ localId: 'L-new', person: 'urn:uuid:new' }), typed);
    failing.delete('current');
    assert.equal(store.size, 1);
    assert.deepEqual(await index.byPerson('urn:uuid:c1'), ['L-c1']);
    assert.deepEqual(await index.byPerson('urn:uuid:new'), []);
  });

  it('C1: only a tag failure or a malformed envelope deletes', async () => {
    const store = new MemorySessionStore();
    const keys = staticKeys();
    const index = new StoreSessionIndex({ store, cacheKeyProvider: keys });
    await index.add({ localId: 'L-t', person: 'urn:uuid:t' });
    const [slot, e] = store.entries()[0]!;
    const env = e.value as { ct: string };
    const ct = Buffer.from(env.ct, 'base64url');
    ct[ct.length - 1]! ^= 1;
    store.set(slot, { ...e, value: { ...e.value, ct: ct.toString('base64url') } as never });
    assert.equal(await index.containsAsync('L-t'), false);
    assert.equal(store.size, 0, 'a tag failure deletes');
    await index.add({ localId: 'L-m', person: 'urn:uuid:m' });
    const [slot2, e2] = store.entries()[0]!;
    store.set(slot2, { ...e2, value: { v: 1, kid: 'k1', nonce: 'short', ct: 'x' } });
    assert.equal(await index.containsAsync('L-m'), false);
    assert.equal(store.size, 0, 'a malformed envelope deletes');
  });

  it('C2: an unknown kid keeps the entry: contains() is false, lookups and takeAsync() throw, the process that knows the kid still reads it', async () => {
    const store = new MemorySessionStore();
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const ik = randomBytes(32);
    const a = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2 }, 'k2', ik) });
    const b = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik) });
    await a.add({ localId: 'L-k2', person: 'urn:uuid:k2', idpSession: 'S-k2' });
    assert.equal(await b.containsAsync('L-k2'), false);
    await assert.rejects(b.byPerson('urn:uuid:k2'), CacheKeyUnavailableError, 'a lookup reports the miss, not "no rows"');
    await assert.rejects(b.byIdpSession('S-k2'), CacheKeyUnavailableError);
    await assert.rejects(b.takeAsync('L-k2'), CacheKeyUnavailableError, 'takeAsync keeps the row and throws');
    assert.equal(store.size, 1, 'the entry survives');
    assert.equal(await a.containsAsync('L-k2'), true);
    assert.deepEqual(await a.byPerson('urn:uuid:k2'), ['L-k2'], 'and its membership');
  });

  it('C3: after delete and re-create, a compare-and-set against the old version fails and the new entry is untouched', async () => {
    const store = new MemorySessionStore();
    const keys = staticKeys();
    const index = new StoreSessionIndex({ store, cacheKeyProvider: keys });
    await index.add({ localId: 'L-v', person: 'urn:uuid:old' });
    const [slot, before] = store.entries()[0]!;
    await index.remove('L-v');
    await index.add({ localId: 'L-v', person: 'urn:uuid:new' });
    const now = store.get(slot)!;
    assert.notEqual(now.version, before.version);
    assert.equal(store.compareAndSet(slot, before.version, before), false);
    assert.deepEqual(store.get(slot), now);
    assert.deepEqual(await index.byPerson('urn:uuid:new'), ['L-v']);
    assert.deepEqual(await index.byPerson('urn:uuid:old'), []);
  });

  it('C3: a lastUsedAt write-back that read before a sign-out and a new sign-in does not restore the old entry', async () => {
    const inner = new MemorySessionStore();
    let gate: (() => void) | undefined;
    let paused: Promise<void> | undefined;
    const store = {
      get: (s: string) => inner.get(s), set: (s: string, e: never) => inner.set(s, e), delete: (s: string) => inner.delete(s),
      addMember: (n: string, m: string) => inner.addMember(n, m), removeMember: (n: string, m: string) => inner.removeMember(n, m), members: (n: string) => inner.members(n),
      compareAndSet: async (s: string, v: string | undefined, next: never) => {
        if (paused) await paused;
        return inner.compareAndSet(s, v, next);
      },
    };
    const keys = staticKeys();
    const index = new StoreSessionIndex({ store, cacheKeyProvider: keys });
    const other = new StoreSessionIndex({ store: inner, cacheKeyProvider: keys });
    mock.timers.enable({ apis: ['Date'], now: Date.parse('2027-02-01T00:00:00Z') });
    try {
      await index.add({ localId: 'L-r', person: 'urn:uuid:before' });
      mock.timers.tick(2 * MINUTE);
      paused = new Promise((r) => { gate = r; });
      const touching = index.containsAsync('L-r'); // reads the old version, waits at its compare-and-set
      await tick();
      await other.remove('L-r');
      await other.add({ localId: 'L-r', person: 'urn:uuid:after' });
      paused = undefined;
      gate!();
      assert.equal(await touching, true);
      assert.deepEqual(await other.byPerson('urn:uuid:after'), ['L-r']);
      assert.deepEqual(await other.byPerson('urn:uuid:before'), []);
    } finally {
      mock.timers.reset();
    }
  });

  it('C4: the memory index\'s key belongs to the index, so two receivers over one index read each other\'s sessions', async () => {
    const shared = new MemorySessionIndex();
    const one = new SignalsReceiver({ transmitter: 'https://t.example', sessionIndex: shared, onEndSessions: () => {}, log: quiet });
    const two = new SignalsReceiver({ transmitter: 'https://t.example', sessionIndex: shared, onEndSessions: () => {}, log: quiet });
    await one.track('L-one', login('erin', 'IDP-erin'));
    assert.deepEqual(await two.sessionIndex.byPerson('urn:uuid:erin'), ['L-one']);
    await two.untrack('L-one');
    assert.deepEqual(await one.sessionIndex.byPerson('urn:uuid:erin'), []);
  });

  it('C5: eviction at the bound decrypts nothing, and evicts the oldest', () => {
    const index = new MemorySessionIndex(50);
    for (let i = 0; i < 50; i++) index.add({ localId: `E-${i}`, person: `urn:uuid:e${i}`, idpSession: `S-${i}` });
    const spy = mock.method(crypto, 'createDecipheriv');
    syncBuiltinESMExports();
    try {
      for (let i = 50; i < 150; i++) index.add({ localId: `E-${i}`, person: `urn:uuid:e${i}`, idpSession: `S-${i}` });
      assert.equal(spy.mock.callCount(), 0, 'no decrypt while evicting');
    } finally {
      spy.mock.restore();
      syncBuiltinESMExports();
    }
    assert.equal(index.size, 50);
    assert.equal(index.contains('E-99'), false);
    assert.equal(index.contains('E-100'), true);
    assert.deepEqual(index.byIdpSession('S-0'), []);
    assert.deepEqual(index.byPerson('urn:uuid:e149'), ['E-149']);
  });

  it('C5: the spy sees a decrypt when one does happen (the check above can fail)', () => {
    const index = new MemorySessionIndex(5);
    index.add({ localId: 'E-x', person: 'urn:uuid:x' });
    const spy = mock.method(crypto, 'createDecipheriv');
    syncBuiltinESMExports();
    try {
      index.contains('E-x');
      assert.ok(spy.mock.callCount() >= 1);
    } finally {
      spy.mock.restore();
      syncBuiltinESMExports();
    }
  });
});

describe('token cache: the synchronous API stays synchronous', () => {
  it('MemorySessionIndex.contains and take answer at once, never with a promise', () => {
    const memory = new MemorySessionIndex();
    memory.add({ localId: 'L-s', person: 'urn:uuid:s' });
    const live = memory.contains('L-s');
    assert.equal(typeof live, 'boolean');
    assert.equal(live, true);
    const taken = memory.take('L-s');
    assert.ok(!(taken instanceof Promise));
    assert.equal(taken?.localId, 'L-s');
    assert.equal(memory.contains('L-s'), false);
  });

  it('StoreSessionIndex has only containsAsync and takeAsync, so nothing mistakes a promise for a live session', () => {
    const index = new StoreSessionIndex({ store: new MemorySessionStore(), cacheKeyProvider: staticKeys() });
    assert.equal((index as unknown as { contains?: unknown }).contains, undefined);
    assert.equal((index as unknown as { take?: unknown }).take, undefined);
  });

  it('decideSession asks containsAsync when the index has it, and denies an ended session', async () => {
    const config = { entityId: SP_ENTITY, acsUrl: ACS, privateKey: SP_KEY, certificate: SP_CERT, idpMetadata: idpMetadata() };
    const sp = await ServiceProvider.create(config);
    const index = new StoreSessionIndex({ store: new MemorySessionStore(), cacheKeyProvider: staticKeys() });
    const access = { action: 'read', resourceType: 'doc', resourceId: '1' };
    const who = login('dana', 'IDP-d');
    assert.equal((await sp.decideSession(index, 'L-d', who, access as never)).why, 'no signed-in session');
    await index.add({ localId: 'L-d', person: 'urn:uuid:dana' });
    assert.notEqual((await sp.decideSession(index, 'L-d', who, access as never)).why, 'no signed-in session');
    await index.remove('L-d');
    assert.equal((await sp.decideSession(index, 'L-d', who, access as never)).why, 'no signed-in session');
    const memory = new MemorySessionIndex();
    assert.equal((await sp.decideSession(memory, 'L-d', who, access as never)).why, 'no signed-in session');
    memory.add({ localId: 'L-d', person: 'urn:uuid:dana' });
    assert.notEqual((await sp.decideSession(memory, 'L-d', who, access as never)).why, 'no signed-in session');
  });
});

describe('token cache: redaction', () => {
  it('the resolved configuration never prints its private keys', () => {
    const config = resolveConfig({ entityId: 'https://sp', acsUrl: 'https://sp/acs', privateKey: SP_KEY, certificate: SP_CERT, idpMetadata: idpMetadata() });
    assert.match(config.privateKeyPem, /PRIVATE KEY/, 'still readable by name');
    assert.ok(!everything(config).includes('PRIVATE KEY'), 'no PEM private key in inspect, JSON or String');
    assert.match(JSON.stringify(config), /"privateKeyPem":"\[redacted\]"/);
    // As on develop: the members stay enumerable, so a spread or Object.keys still carries them.
    const spread = { ...config };
    assert.match(spread.privateKeyPem, /PRIVATE KEY/);
    assert.ok(Object.keys(config).includes('privateKeyPem'));
    assert.equal(Object.keys(config).includes('toJSON'), false, 'the redaction itself is not copied by a spread');
  });

  it('the indexes and stores print a size, never a session', async () => {
    const memory = new MemorySessionIndex();
    memory.add({ localId: 'L-hidden', person: 'urn:uuid:hidden', email: 'hidden@example.com', idpSession: 'IDP-hidden' });
    const store = new MemorySessionStore();
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    await index.add({ localId: 'L-hidden', person: 'urn:uuid:hidden' });
    const r = new SignalsReceiver({ transmitter: 'https://t.example', sessionIndex: memory, onEndSessions: () => {}, headers: () => ({ authorization: 'Bearer SECRET-TOKEN' }), log: quiet });
    const text = [memory, store, index, r].map(everything).join('\n');
    for (const raw of ['L-hidden', 'hidden@', 'IDP-hidden', 'SECRET-TOKEN']) assert.ok(!text.includes(raw), raw);
  });

  it('MemorySessionIndex.destroy() forgets every session', () => {
    const memory = new MemorySessionIndex();
    memory.add({ localId: 'L-1', person: 'urn:uuid:d' });
    memory.destroy();
    assert.equal(memory.size, 0);
  });
});

describe('token cache: review fixes', () => {
  let t: Transmitter;
  before(async () => { t = await startTransmitter(); });
  after(async () => { await t.close(); });
  const user = (person: string) => ({ format: 'iss_sub', iss: t.url, sub: `urn:uuid:${person}` });
  const receiver = (sessionIndex: StoreSessionIndex | MemorySessionIndex, ended: string[], extra: object = {}) =>
    new SignalsReceiver({ transmitter: t.url, sessionIndex, onEndSessions: (ids) => { ended.push(...ids); }, pollIntervalMs: 60_000, addSubjects: false, log: quiet, ...extra });

  it('S1: a process that holds only k1 does not acknowledge an event for a row under k2; the one that holds k2 applies and acknowledges it', async () => {
    const store = new MemorySessionStore();
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const ik = randomBytes(32);
    const a = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2 }, 'k2', ik) });
    const b = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik) });
    await a.add({ localId: 'L-s1', person: 'urn:uuid:s1' });
    const endedA: string[] = [];
    const endedB: string[] = [];
    const rb = receiver(b, endedB);
    await rb.start();
    rb.stop();
    const jti = queueSet(t, EVENT.accountDisabled, user('s1'));
    await rb.pollOnce();
    await rb.pollOnce();
    assert.ok(t.queue.has(jti), 'B neither acknowledged it nor reported it');
    assert.equal(t.acked.includes(jti), false);
    assert.equal(jti in t.setErrs, false, 'not in setErrs, which the transmitter drops');
    assert.deepEqual(endedB, []);
    assert.equal(store.size, 1);
    const ra = receiver(a, endedA);
    await ra.start();
    ra.stop();
    await ra.pollOnce();
    await ra.pollOnce();
    assert.deepEqual(endedA, ['L-s1']);
    assert.ok(t.acked.includes(jti) && !t.queue.has(jti), 'A applied and acknowledged it');
    assert.equal(store.size, 0);
  });

  it('S1: a store error is neither acknowledged nor reported, and the redelivery is applied', async () => {
    const inner = new MemorySessionStore();
    let broken = true;
    const store = {
      get: (s: string) => inner.get(s), set: (s: string, e: never) => inner.set(s, e), delete: (s: string) => inner.delete(s),
      compareAndSet: (s: string, v: string | undefined, n: never) => inner.compareAndSet(s, v, n),
      addMember: (n: string, m: string) => inner.addMember(n, m), removeMember: (n: string, m: string) => inner.removeMember(n, m),
      members: (n: string) => {
        if (broken) throw new Error('store connection reset');
        return inner.members(n);
      },
    };
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    broken = false;
    await index.add({ localId: 'L-se', person: 'urn:uuid:se' });
    broken = true;
    const ended: string[] = [];
    const r = receiver(index, ended);
    await r.start();
    r.stop();
    const jti = queueSet(t, EVENT.accountDisabled, user('se'));
    await r.pollOnce();
    await r.pollOnce();
    assert.ok(t.queue.has(jti));
    assert.equal(jti in t.setErrs, false);
    broken = false;
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended, ['L-se']);
    assert.ok(t.acked.includes(jti));
  });

  it('S1: a redelivered SET that was already applied is acknowledged and not applied again', async () => {
    const index = new MemorySessionIndex();
    const ended: string[] = [];
    const r = receiver(index, ended);
    await r.start();
    r.stop();
    index.add({ localId: 'L-d1', person: 'urn:uuid:dup' });
    const jti = queueSet(t, EVENT.accountDisabled, user('dup'));
    const token = t.queue.get(jti)!;
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended, ['L-d1']);
    // The transmitter did not see the acknowledgement and delivers it again; a new session of the person
    // signed in meanwhile must not be ended by the old event.
    index.add({ localId: 'L-d2', person: 'urn:uuid:dup' });
    t.queue.set(jti, token);
    const acked = t.acked.filter((j) => j === jti).length;
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended, ['L-d1'], 'not applied twice');
    assert.equal(t.acked.filter((j) => j === jti).length, acked + 1, 'acknowledged again');
    assert.equal(index.contains('L-d2'), true);
  });

  it('S2: an account event with a complex subject {user, session} ends every session of the user, not only that session', async () => {
    const index = new MemorySessionIndex();
    const ended: string[] = [];
    const r = receiver(index, ended);
    await r.start();
    r.stop();
    index.add({ localId: 'L-u1', person: 'urn:uuid:cx', idpSession: 'IDP-cx-1' });
    index.add({ localId: 'L-u2', person: 'urn:uuid:cx', idpSession: 'IDP-cx-2' });
    index.add({ localId: 'L-other', person: 'urn:uuid:someone', idpSession: 'IDP-o' });
    queueSet(t, EVENT.accountDisabled, { format: 'complex', user: user('cx'), session: { format: 'opaque', id: 'IDP-cx-1' } });
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended.sort(), ['L-u1', 'L-u2']);
    // session-revoked is still narrowed to the session it names.
    ended.length = 0;
    index.add({ localId: 'L-u3', person: 'urn:uuid:cx', idpSession: 'IDP-cx-3' });
    index.add({ localId: 'L-u4', person: 'urn:uuid:cx', idpSession: 'IDP-cx-4' });
    queueSet(t, EVENT.sessionRevoked, { format: 'complex', user: user('cx'), session: { format: 'opaque', id: 'IDP-cx-3' } });
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended, ['L-u3']);
  });
});

describe('token cache: review fixes, stores', () => {
  it('S3: at the bound an expired entry goes before a live one, even when it is not the oldest, without decrypting', () => {
    mock.timers.enable({ apis: ['Date'], now: Date.parse('2027-03-01T00:00:00Z') });
    try {
      const index = new MemorySessionIndex(3);
      index.add({ localId: 'L-oldest-live', person: 'urn:uuid:a' });
      index.add({ localId: 'L-expiring', person: 'urn:uuid:b', expiresAt: new Date(Date.now() + MINUTE) });
      index.add({ localId: 'L-live', person: 'urn:uuid:c' });
      mock.timers.tick(2 * MINUTE);
      const spy = mock.method(crypto, 'createDecipheriv');
      syncBuiltinESMExports();
      try {
        index.add({ localId: 'L-new', person: 'urn:uuid:d' });
        assert.equal(spy.mock.callCount(), 0, 'no decrypt');
      } finally {
        spy.mock.restore();
        syncBuiltinESMExports();
      }
      assert.equal(index.size, 3);
      assert.equal(index.contains('L-oldest-live'), true, 'the oldest live session stays');
      assert.equal(index.contains('L-live'), true);
      assert.equal(index.contains('L-new'), true);
    } finally {
      mock.timers.reset();
    }
  });

  it('S3: when a live entry has to go, onEvict is told its local id so the application ends that session', () => {
    const evicted: string[] = [];
    const index = new MemorySessionIndex(2, { onEvict: (id) => evicted.push(id) });
    index.add({ localId: 'L-1', person: 'urn:uuid:1' });
    index.add({ localId: 'L-2', person: 'urn:uuid:2' });
    index.add({ localId: 'L-3', person: 'urn:uuid:3' });
    assert.deepEqual(evicted, ['L-1']);
    assert.deepEqual(index.byPerson('urn:uuid:1'), []);
  });

  it('S4: an envelope whose base64url is padded, outside the alphabet or not canonical is malformed and deleted', async () => {
    for (const change of [(t: string) => `${t}=`, (t: string) => `${t.slice(0, 4)}+${t.slice(5)}`, (t: string) => ` ${t}`]) {
      const store = new MemorySessionStore();
      const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
      await index.add({ localId: 'L-b64', person: 'urn:uuid:b64' });
      const [slot, e] = store.entries()[0]!;
      const env = e.value as { ct: string; nonce: string };
      store.set(slot, { ...e, value: { ...e.value, ct: change(env.ct) } as never });
      assert.equal(await index.containsAsync('L-b64'), false, change.toString());
      assert.equal(store.size, 0);
    }
    // Non-canonical trailing bits: a 17-byte ct is 23 characters with 2 spare bits, so flipping the
    // last character's lowest bit decodes to the same bytes, yet is not what was written.
    const key = { kid: 'k1', key: randomBytes(32) };
    const env = seal(key, 'ns', 's', Buffer.from('x'));
    assert.equal(env.ct.length, 23);
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const tweaked = env.ct.slice(0, -1) + alphabet[alphabet.indexOf(env.ct.at(-1)!) ^ 1]!;
    assert.ok(Buffer.from(tweaked, 'base64url').equals(Buffer.from(env.ct, 'base64url')), 'the same bytes');
    assert.equal(openWith(key.key, 'ns', 's', { ...env, ct: tweaked }), undefined);
    assert.equal(openWith(key.key, 'ns', 's', env)?.toString(), 'x');
  });

  it('add links the membership before the write: a failure after the write still leaves the session findable', async () => {
    const inner = new MemorySessionStore();
    let written = false;
    let failed = false;
    const store = {
      get: (s: string) => inner.get(s), set: (s: string, e: never) => inner.set(s, e), delete: (s: string) => inner.delete(s),
      compareAndSet: (s: string, v: string | undefined, n: never) => {
        const ok = inner.compareAndSet(s, v, n);
        if (ok && n) written = true;
        return ok;
      },
      addMember: (n: string, m: string) => {
        if (written && !failed) {
          failed = true;
          throw new Error('connection lost');
        }
        inner.addMember(n, m);
      },
      removeMember: (n: string, m: string) => inner.removeMember(n, m), members: (n: string) => inner.members(n),
    };
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    await assert.rejects(index.add({ localId: 'L-link', person: 'urn:uuid:link' }), /connection lost/);
    assert.deepEqual(await index.byPerson('urn:uuid:link'), ['L-link'], 'a revocation still finds it');
  });

  it('remove and takeAsync throw when every compare-and-set attempt loses', async () => {
    const inner = new MemorySessionStore();
    let lose = false;
    const store = {
      get: (s: string) => inner.get(s), set: (s: string, e: never) => inner.set(s, e), delete: (s: string) => inner.delete(s),
      compareAndSet: (s: string, v: string | undefined, n: never) => (lose ? false : inner.compareAndSet(s, v, n)),
      addMember: (n: string, m: string) => inner.addMember(n, m), removeMember: (n: string, m: string) => inner.removeMember(n, m), members: (n: string) => inner.members(n),
    };
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    await index.add({ localId: 'L-lose', person: 'urn:uuid:lose' });
    lose = true;
    await assert.rejects(index.remove('L-lose'), /every attempt/);
    await assert.rejects(index.takeAsync('L-lose'), /every attempt/);
    lose = false;
    assert.equal(await index.containsAsync('L-lose'), true, 'nothing was removed');
  });

  it('the replay cache accepts a key provider that answers with a thenable that is not a Promise', async () => {
    const keys = staticKeys();
    const thenable = <T>(v: T) => ({ then: (ok: (x: T) => unknown) => ok(v) });
    const provider = { current: () => keys.current(), byId: (k: string) => keys.byId(k), indexKey: () => thenable(keys.indexKey()) as never };
    const seen: string[] = [];
    const inner = new MemoryReplayCache();
    const cache = new HashedReplayCache({ checkAndRecord: (id, u) => { seen.push(id); return inner.checkAndRecord(id, u); } }, provider);
    const until = new Date(Date.now() + HOUR);
    assert.equal(await cache.checkAndRecord('idp thenable-1', until), false);
    assert.equal(await cache.checkAndRecord('idp thenable-1', until), true);
    assert.ok(seen.includes(slotKeyWith(keys.indexKey(), 'idp thenable-1')), 'the keyed slot was recorded');
  });
});

describe('token cache: bounded redelivery and the legacy replay key', () => {
  let t: Transmitter;
  before(async () => { t = await startTransmitter(); });
  after(async () => { await t.close(); });
  const user = (person: string) => ({ format: 'iss_sub', iss: t.url, sub: `urn:uuid:${person}` });

  /** A store whose lookups fail while `broken` is true. */
  function flakyStore(): { store: MemorySessionStore & object; inner: MemorySessionStore; set: (b: boolean) => void } {
    const inner = new MemorySessionStore();
    let broken = false;
    const store = {
      get: (s: string) => inner.get(s), set: (s: string, e: never) => inner.set(s, e), delete: (s: string) => inner.delete(s),
      compareAndSet: (s: string, v: string | undefined, n: never) => inner.compareAndSet(s, v, n),
      addMember: (n: string, m: string) => inner.addMember(n, m), removeMember: (n: string, m: string) => inner.removeMember(n, m),
      members: (n: string) => {
        if (broken) throw new Error('store connection reset');
        return inner.members(n);
      },
    } as unknown as MemorySessionStore;
    return { store, inner, set: (b) => { broken = b; } };
  }

  function recordingLog(): { log: Pick<Console, 'info' | 'warn' | 'error'>; lines: string[] } {
    const lines: string[] = [];
    return { lines, log: { info() {}, warn: (m: string) => { lines.push(m); }, error: (m: string) => { lines.push(m); } } };
  }

  it('a SET whose removal fails stays unacknowledged for the window, whatever the deliveries; then it is refused, retry-listed, logged once, and applied on recovery', async () => {
    const { store, set } = flakyStore();
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    await index.add({ localId: 'L-rd', person: 'urn:uuid:rd' });
    let clock = Date.now();
    const ended: string[] = [];
    const { log, lines } = recordingLog();
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: index, onEndSessions: (ids) => { ended.push(...ids); }, pollIntervalMs: 60_000, addSubjects: false, log, now: () => clock });
    await r.start();
    r.stop();
    set(true);
    const jti = queueSet(t, EVENT.accountDisabled, user('rd'));
    for (let i = 0; i < 8; i++) {
      await r.pollOnce();
      clock += MINUTE;
    }
    await r.pollOnce();
    assert.ok(t.queue.has(jti), 'still waiting at the transmitter after nine deliveries inside the window');
    assert.equal(t.acked.includes(jti), false);
    assert.equal(jti in t.setErrs, false);
    assert.equal(r.retryListLength, 0);
    assert.deepEqual(lines, [], 'nothing logged inside the window');
    clock += 15 * MINUTE;
    await r.pollOnce(); // refused: put in setErrs, retry-listed
    await r.pollOnce(); // the setErrs reaches the transmitter
    assert.ok(jti in t.setErrs, 'refused after the window');
    assert.equal(t.acked.includes(jti), false);
    assert.equal(r.retryListLength, 1);
    await r.pollOnce();
    await r.pollOnce();
    assert.equal(lines.length, 1, `one log line: ${lines.join(' | ')}`);
    assert.ok(!lines[0]!.includes(jti) && !lines[0]!.includes('rd'), 'no identifiers in it');
    assert.deepEqual(ended, []);
    set(false);
    await r.pollOnce();
    assert.deepEqual(ended, ['L-rd'], 'applied from the retry list');
    assert.equal(r.retryListLength, 0, 'and it left the list');
    assert.equal(await index.containsAsync('L-rd'), false);
    assert.equal(lines.length, 1);
  });

  for (const [skew, ends] of [[undefined, ['L-before', 'L-30s']], [0, ['L-before']]] as const) {
    it(`an event applied again from the retry list ends only sessions created by its iat plus retryClockSkewMs (${skew ?? 'default 60000'})`, async () => {
      const { store, set } = flakyStore();
      const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
      await index.add({ localId: 'L-before', person: 'urn:uuid:iat' });
      const ended: string[] = [];
      const r = new SignalsReceiver({
        transmitter: t.url, sessionIndex: index, onEndSessions: (ids) => { ended.push(...ids); }, pollIntervalMs: 60_000, addSubjects: false, log: quiet,
        retryWindowMs: 0, ...(skew !== undefined ? { retryClockSkewMs: skew } : {}),
      });
      await r.start();
      r.stop();
      set(true);
      const base = Date.now();
      queueSet(t, EVENT.accountDisabled, user('iat'));
      await r.pollOnce();
      assert.equal(r.retryListLength, 1);
      // Sign-ins of the same person 30 s and 90 s after the event was issued.
      for (const [id, after] of [['L-30s', 30_000], ['L-90s', 90_000]] as const) {
        const now = mock.method(Date, 'now', () => base + after);
        try {
          await index.add({ localId: id, person: 'urn:uuid:iat' });
        } finally {
          now.mock.restore();
        }
      }
      set(false);
      await r.pollOnce();
      assert.deepEqual(ended.sort(), [...ends].sort());
      assert.equal(r.retryListLength, 0);
      for (const id of ['L-before', 'L-30s', 'L-90s']) {
        assert.equal(await index.containsAsync(id), !(ends as readonly string[]).includes(id), id);
      }
    });
  }

  it('with retryClockSkewMs 0, a session created later in the same second as the iat is still ended (iat is whole seconds)', async () => {
    const { store, set } = flakyStore();
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    const ended: string[] = [];
    const r = new SignalsReceiver({
      transmitter: t.url, sessionIndex: index, onEndSessions: (ids) => { ended.push(...ids); }, pollIntervalMs: 60_000, addSubjects: false, log: quiet,
      retryWindowMs: 0, retryClockSkewMs: 0,
    });
    await r.start();
    r.stop();
    const second = Math.floor(Date.now() / 1000) * 1000;
    const at = (ms: number) => mock.method(Date, 'now', () => second + ms);
    let now = at(100);
    try {
      queueSet(t, EVENT.accountDisabled, user('same-second'));
    } finally {
      now.mock.restore();
    }
    set(true);
    await r.pollOnce();
    assert.equal(r.retryListLength, 1);
    now = at(900);
    try {
      await index.add({ localId: 'L-same-second', person: 'urn:uuid:same-second' });
    } finally {
      now.mock.restore();
    }
    now = at(1000);
    try {
      await index.add({ localId: 'L-next-second', person: 'urn:uuid:same-second' });
    } finally {
      now.mock.restore();
    }
    set(false);
    await r.pollOnce();
    assert.deepEqual(ended, ['L-same-second']);
    assert.equal(await index.containsAsync('L-next-second'), true);
  });

  it('partial removal 1: when the second removal fails, onEndSessions is told the first before the SET is retried, and the redelivery reports only the second', async () => {
    const inner = new MemorySessionStore();
    let deletes = 0;
    let failSecond = false;
    const store = {
      get: (s: string) => inner.get(s), set: (s: string, e: never) => inner.set(s, e), delete: (s: string) => inner.delete(s),
      compareAndSet: (s: string, v: string | undefined, n: never) => {
        if (n === undefined && failSecond && ++deletes === 2) throw new Error('store connection reset');
        return inner.compareAndSet(s, v, n);
      },
      addMember: (n: string, m: string) => inner.addMember(n, m), removeMember: (n: string, m: string) => inner.removeMember(n, m),
      members: (n: string) => inner.members(n),
    } as unknown as MemorySessionStore;
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    await index.add({ localId: 'L-p1', person: 'urn:uuid:partial' });
    await index.add({ localId: 'L-p2', person: 'urn:uuid:partial' });
    const calls: string[][] = [];
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: index, onEndSessions: (ids) => { calls.push([...ids]); }, pollIntervalMs: 60_000, addSubjects: false, log: quiet });
    await r.start();
    r.stop();
    failSecond = true;
    const jti = queueSet(t, EVENT.accountDisabled, user('partial'));
    await r.pollOnce();
    assert.deepEqual(calls, [['L-p1']], 'told about the one removed before the failure');
    assert.equal(await index.containsAsync('L-p2'), true);
    failSecond = false;
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(calls, [['L-p1'], ['L-p2']], 'the redelivery reports only the second');
    assert.ok(t.acked.includes(jti));
    assert.equal(jti in t.setErrs, false);
  });

  it('partial removal 2: a pass goes on past an entry it cannot read, removes the one it can, and raises once', async () => {
    const store = new MemorySessionStore();
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const ik = randomBytes(32);
    const other = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2 }, 'k2', ik) });
    const mine = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik) });
    await other.add({ localId: 'L-unknown-kid', person: 'urn:uuid:pr2' });
    await mine.add({ localId: 'L-readable', person: 'urn:uuid:pr2' });
    await assert.rejects(mine.byPerson('urn:uuid:pr2'), (err: unknown) => err instanceof CacheKeyUnavailableError && JSON.stringify(err.readable) === '["L-readable"]');
    const calls: string[][] = [];
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: mine, onEndSessions: (ids) => { calls.push([...ids]); }, pollIntervalMs: 60_000, addSubjects: false, log: quiet });
    await r.start();
    r.stop();
    const jti = queueSet(t, EVENT.accountDisabled, user('pr2'));
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(calls, [['L-readable']], 'the readable one is removed in the same pass');
    assert.equal(await other.containsAsync('L-unknown-kid'), true, 'the unreadable one is kept');
    assert.equal(await other.containsAsync('L-readable'), false);
    assert.ok(t.queue.has(jti) && !t.acked.includes(jti) && !(jti in t.setErrs), 'raised: retried, not acknowledged');
    const ra = new SignalsReceiver({ transmitter: t.url, sessionIndex: other, onEndSessions: (ids) => { calls.push([...ids]); }, pollIntervalMs: 60_000, addSubjects: false, log: quiet });
    await ra.start();
    ra.stop();
    await ra.pollOnce();
    await ra.pollOnce();
    assert.deepEqual(calls, [['L-readable'], ['L-unknown-kid']]);
    assert.ok(t.acked.includes(jti));
  });

  it('partial removal 3: a re-apply is bounded by the earlier of the iat and the first failure, so a session created between them survives', async () => {
    const { store, set } = flakyStore();
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    const real = Date.now();
    const at = async (ms: number, id: string) => {
      const now = mock.method(Date, 'now', () => real + ms);
      try {
        await index.add({ localId: id, person: 'urn:uuid:pr3' });
      } finally {
        now.mock.restore();
      }
    };
    await at(-200_000, 'L-old');
    let clock = real - 120_000; // the SET first fails two minutes before its own iat
    const ended: string[] = [];
    const r = new SignalsReceiver({
      transmitter: t.url, sessionIndex: index, onEndSessions: (ids) => { ended.push(...ids); }, pollIntervalMs: 60_000, addSubjects: false, log: quiet,
      retryWindowMs: 1000, retryClockSkewMs: 0, now: () => clock,
    });
    await r.start();
    r.stop();
    set(true);
    queueSet(t, EVENT.accountDisabled, user('pr3'));
    await r.pollOnce();
    clock += 5000;
    await r.pollOnce();
    assert.equal(r.retryListLength, 1);
    await at(-60_000, 'L-between');
    set(false);
    await r.pollOnce();
    assert.deepEqual(ended, ['L-old']);
    assert.equal(await index.containsAsync('L-between'), true);
  });

  it('E: a SET dropped from the first-failure map is past the window when it fails again: refused and retry-listed at once', async () => {
    t.queue.clear();
    const { store, set } = flakyStore();
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    await index.add({ localId: 'L-ea', person: 'urn:uuid:ea' });
    const clock = Date.now();
    const r = new SignalsReceiver({
      transmitter: t.url, sessionIndex: index, onEndSessions: () => {}, pollIntervalMs: 60_000, addSubjects: false, log: quiet,
      failureTrackSize: 1, now: () => clock,
    });
    await r.start();
    r.stop();
    set(true);
    const a = queueSet(t, EVENT.accountDisabled, user('ea'));
    await r.pollOnce(); // A fails: inside its window
    assert.equal(r.retryListLength, 0);
    const b = queueSet(t, EVENT.accountDisabled, user('eb'));
    const tokenA = t.queue.get(a)!;
    t.queue.delete(a);
    await r.pollOnce(); // B fails and pushes A out of the map
    t.queue.delete(b);
    t.queue.set(a, tokenA);
    await r.pollOnce(); // A is delivered again and fails: no new window, though the clock has not moved
    await r.pollOnce();
    assert.ok(a in t.setErrs, 'A refused');
    assert.equal(r.retryListLength, 1, 'and retry-listed');
    set(false);
    await r.pollOnce();
    assert.equal(r.retryListLength, 0);
    assert.equal(await index.containsAsync('L-ea'), false);
  });

  it('B: each poll tries at most retryBudget retry-list events, the next poll goes on after them, and running out is logged once', async () => {
    t.queue.clear();
    const inner = new MemorySessionStore();
    let broken = false;
    const asked: string[] = [];
    const store = {
      get: (s: string) => inner.get(s), set: (s: string, e: never) => inner.set(s, e), delete: (s: string) => inner.delete(s),
      compareAndSet: (s: string, v: string | undefined, n: never) => inner.compareAndSet(s, v, n),
      addMember: (n: string, m: string) => inner.addMember(n, m), removeMember: (n: string, m: string) => inner.removeMember(n, m),
      members: (n: string) => {
        asked.push(n);
        if (broken) throw new Error('store connection reset');
        return inner.members(n);
      },
    } as unknown as MemorySessionStore;
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    const { log, lines } = recordingLog();
    const r = new SignalsReceiver({
      transmitter: t.url, sessionIndex: index, onEndSessions: () => {}, pollIntervalMs: 60_000, addSubjects: false, log,
      retryWindowMs: 0, retryBudget: 2,
    });
    await r.start();
    r.stop();
    broken = true;
    for (const p of ['bb1', 'bb2', 'bb3', 'bb4', 'bb5']) queueSet(t, EVENT.accountDisabled, user(p));
    await r.pollOnce();
    assert.equal(r.retryListLength, 5);
    const order = [...asked];
    assert.equal(order.length, 5);
    asked.length = 0;
    await r.pollOnce();
    assert.deepEqual(asked, order.slice(0, 2), 'exactly the budget, from the front');
    asked.length = 0;
    await r.pollOnce();
    assert.deepEqual(asked, order.slice(2, 4), 'the next poll starts after them');
    assert.equal(lines.filter((l) => /more than one poll applies/.test(l)).length, 1, 'logged once');
    broken = false;
  });

  it('a sign-out of a row this process cannot read succeeds, and the row is gone', async () => {
    const store = new MemorySessionStore();
    const ik = randomBytes(32);
    const k1 = randomBytes(32);
    const other = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2: randomBytes(32) }, 'k2', ik) });
    const mine = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik) });
    await other.add({ localId: 'L-foreign', person: 'urn:uuid:foreign' });
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: mine, onEndSessions: () => {}, addSubjects: false, log: quiet });
    await r.untrack('L-foreign');
    assert.equal(store.size, 0);
  });

  it('a session whose age cannot be read is counted as covered when an event is applied again', async () => {
    t.queue.clear();
    const base = new MemorySessionIndex();
    base.add({ localId: 'L-ageless', person: 'urn:uuid:ageless' });
    let broken = true;
    const index = {
      add: (x: never) => base.add(x), remove: (id: string) => base.remove(id), take: (id: string) => base.take(id), contains: (id: string) => base.contains(id),
      byEmail: (e: string) => base.byEmail(e), byIdpSession: (s: string) => base.byIdpSession(s),
      byPerson: (p: string) => {
        if (broken) throw new Error('index down');
        return base.byPerson(p);
      },
      trackedSince: () => { throw new Error('cannot read its age'); },
    };
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: index, onEndSessions: (ids) => { ended.push(...ids); }, pollIntervalMs: 60_000, addSubjects: false, log: quiet, retryWindowMs: 0 });
    await r.start();
    r.stop();
    queueSet(t, EVENT.accountDisabled, user('ageless'));
    await r.pollOnce();
    assert.equal(r.retryListLength, 1);
    broken = false;
    await r.pollOnce();
    assert.deepEqual(ended, ['L-ageless']);
    assert.equal(r.retryListLength, 0);
  });

  it('a SET issued longer ago than the window, never seen before, is refused at once and applied later from the retry list', async () => {
    t.queue.clear();
    const { store, set } = flakyStore();
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    await index.add({ localId: 'L-old-iat', person: 'urn:uuid:old-iat' });
    const clock = Date.now() + 20 * MINUTE; // the SET's iat is twenty minutes old by this clock
    const r = new SignalsReceiver({
      transmitter: t.url, sessionIndex: index, onEndSessions: () => {}, pollIntervalMs: 60_000, addSubjects: false, log: quiet, now: () => clock,
    });
    await r.start();
    r.stop();
    set(true);
    const jti = queueSet(t, EVENT.accountDisabled, user('old-iat'));
    await r.pollOnce();
    assert.equal(r.retryListLength, 1, 'retry-listed on its first failure');
    await r.pollOnce();
    assert.ok(jti in t.setErrs, 'refused at once, no fresh window');
    set(false);
    await r.pollOnce();
    assert.equal(r.retryListLength, 0);
    assert.equal(await index.containsAsync('L-old-iat'), false);
  });

  it('a sign-out succeeds while the key provider cannot look up a kid: the row is gone and no Remove Subject is sent', async () => {
    t.queue.clear();
    const store = new MemorySessionStore();
    const keys = staticKeys();
    let down = false;
    const provider = {
      current: () => keys.current(), indexKey: () => keys.indexKey(),
      byId: (kid: string) => {
        if (down) throw new Error('KMS outage');
        return keys.byId(kid);
      },
    };
    const index = new StoreSessionIndex({ store, cacheKeyProvider: provider });
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: index, onEndSessions: () => {}, pollIntervalMs: 60_000, log: quiet });
    await r.start();
    r.stop();
    await r.track('L-kms', login('kms', 'idp-kms'));
    await r.pollOnce(); // the Add Subject calls go out
    const before = t.subjects.filter((c) => !c.add).length;
    down = true;
    await r.untrack('L-kms');
    await r.pollOnce();
    assert.equal(store.size, 0, 'the row is gone');
    assert.equal(t.subjects.filter((c) => !c.add).length, before, 'no Remove Subject');
  });

  it('a sign-out while the index key is unavailable resolves, logs one fixed warning, and sends no Remove Subject', async () => {
    t.queue.clear();
    const store = new MemorySessionStore();
    const keys = staticKeys();
    let down = false;
    const provider = {
      current: () => keys.current(), byId: (kid: string) => keys.byId(kid),
      indexKey: () => {
        if (down) throw new Error('KMS outage');
        return keys.indexKey();
      },
    };
    const index = new StoreSessionIndex({ store, cacheKeyProvider: provider });
    const { log, lines } = recordingLog();
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: index, onEndSessions: () => {}, pollIntervalMs: 60_000, log });
    await r.start();
    r.stop();
    await r.track('L-ik', login('ik', 'idp-ik'));
    await r.pollOnce();
    const before = t.subjects.filter((c) => !c.add).length;
    lines.length = 0;
    down = true;
    await r.untrack('L-ik');
    down = false;
    await r.pollOnce();
    assert.equal(lines.length, 1, lines.join(' | '));
    assert.ok(!lines[0]!.includes('L-ik') && !lines[0]!.includes('KMS'));
    assert.equal(t.subjects.filter((c) => !c.add).length, before, 'no Remove Subject');
  });

  it('remove() resolves and the row is gone when the key fails only after the delete', async () => {
    const store = new MemorySessionStore();
    const keys = staticKeys();
    let calls = 0;
    let failAfter = Infinity;
    const provider = {
      current: () => keys.current(), byId: (kid: string) => keys.byId(kid),
      indexKey: () => {
        if (++calls > failAfter) throw new Error('KMS outage');
        return keys.indexKey();
      },
    };
    const index = new StoreSessionIndex({ store, cacheKeyProvider: provider });
    await index.add({ localId: 'L-late', person: 'urn:uuid:late' });
    calls = 0;
    failAfter = 1; // the slot is named; unlinking the memberships after the delete fails
    await index.remove('L-late');
    assert.equal(store.size, 0, 'the row is gone');
    assert.ok(calls > 1, 'the key was asked for again after the delete');
  });

  it('an account-wide event naming only an IdP session ends every session of its owner; an unknown owner ends only that session; session-revoked ends only it', async () => {
    t.queue.clear();
    const index = new MemorySessionIndex();
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: index, onEndSessions: (ids) => { ended.push(...ids); }, pollIntervalMs: 60_000, addSubjects: false, log: quiet });
    await r.start();
    r.stop();
    const onlySession = (id: string) => ({ format: 'complex', session: { format: 'opaque', id } });
    index.add({ localId: 'L-S', person: 'urn:uuid:sid-owner', idpSession: 'IDP-S' });
    index.add({ localId: 'L-T', person: 'urn:uuid:sid-owner', idpSession: 'IDP-T' });
    index.add({ localId: 'L-bystander', person: 'urn:uuid:someone-else', idpSession: 'IDP-X' });
    queueSet(t, EVENT.sessionRevoked, onlySession('IDP-S'));
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended, ['L-S'], 'session-revoked narrows to the named session');
    ended.length = 0;
    index.add({ localId: 'L-S', person: 'urn:uuid:sid-owner', idpSession: 'IDP-S' });
    queueSet(t, EVENT.accountDisabled, onlySession('IDP-S'));
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended.sort(), ['L-S', 'L-T'], 'every session of the owner');
    assert.equal(index.contains('L-bystander'), true);
    ended.length = 0;
    index.add({ localId: 'L-anon', idpSession: 'IDP-anon' });
    index.add({ localId: 'L-anon-2', idpSession: 'IDP-anon-2' });
    queueSet(t, EVENT.accountDisabled, onlySession('IDP-anon'));
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended, ['L-anon'], 'no known owner: only that session');
    assert.equal(index.contains('L-anon-2'), true);
  });

  /** Two processes over one store: `other` holds k2 (and k1), `mine` holds only k1. */
  function twoProcesses(): { store: MemorySessionStore; other: StoreSessionIndex; mine: StoreSessionIndex; reseal: StoreSessionIndex } {
    const store = new MemorySessionStore();
    const ik = randomBytes(32);
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const k3 = randomBytes(32);
    return {
      store,
      other: new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2 }, 'k2', ik) }),
      reseal: new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2, k3 }, 'k3', ik) }),
      mine: new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik) }),
    };
  }

  async function touchAt(index: StoreSessionIndex, id: string, at: number): Promise<void> {
    const now = mock.method(Date, 'now', () => at);
    try {
      assert.equal(await index.containsAsync(id), true);
    } finally {
      now.mock.restore();
    }
  }

  it('unreadable b: past the bound the retry deletes the captured unreadable entry whose sign-in marker is unchanged, after a touch and a re-seal', async () => {
    t.queue.clear();
    const { store, other, reseal, mine } = twoProcesses();
    await other.add({ localId: 'L-u', person: 'urn:uuid:ur-b' });
    await mine.add({ localId: 'L-r', person: 'urn:uuid:ur-b' });
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: mine, onEndSessions: (ids) => { ended.push(...ids); }, pollIntervalMs: 60_000, addSubjects: false, log: quiet, retryWindowMs: 0 });
    await r.start();
    r.stop();
    queueSet(t, EVENT.accountDisabled, user('ur-b'));
    await r.pollOnce();
    assert.deepEqual(ended, ['L-r'], 'the readable one is removed and reported');
    assert.equal(r.retryListLength, 1, 'the unreadable one keeps the event on the retry list');
    const [[slot, first]] = store.entries();
    await touchAt(other, 'L-u', Date.now() + 2 * MINUTE); // a touch
    await touchAt(reseal, 'L-u', Date.now() + 4 * MINUTE); // a re-seal under a key mine does not hold either
    const resealed = store.get(slot!)!;
    assert.notEqual(resealed.version, first!.version, 'the row was written twice');
    assert.equal((resealed.value as { kid?: string }).kid, 'k3');
    await r.pollOnce();
    assert.equal(r.retryListLength, 0);
    assert.equal(store.size, 0, 'the captured entry is deleted');
  });

  it('unreadable c: past the bound an entry of a newer sign-in, or one not captured, is kept', async () => {
    t.queue.clear();
    const { store, other, mine } = twoProcesses();
    await other.add({ localId: 'L-u', person: 'urn:uuid:ur-c' });
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: mine, onEndSessions: () => {}, pollIntervalMs: 60_000, addSubjects: false, log: quiet, retryWindowMs: 0 });
    await r.start();
    r.stop();
    queueSet(t, EVENT.accountDisabled, user('ur-c'));
    await r.pollOnce();
    assert.equal(r.retryListLength, 1);
    await other.add({ localId: 'L-u', person: 'urn:uuid:ur-c' }); // signed in again: same slot, new marker
    await other.add({ localId: 'L-u2', person: 'urn:uuid:ur-c' }); // not captured
    await r.pollOnce();
    assert.equal(r.retryListLength, 0, 'the event is settled');
    assert.equal(store.size, 2);
    assert.equal(await other.containsAsync('L-u'), true);
    assert.equal(await other.containsAsync('L-u2'), true);
  });

  it('uncaptured b: a list unreadable at the first failure keeps the event pending; the first listing read becomes the capture, and only that is deleted', async () => {
    t.queue.clear();
    const inner = new MemorySessionStore();
    let broken = false;
    const store = {
      get: (s: string) => inner.get(s), set: (s: string, e: never) => inner.set(s, e), delete: (s: string) => inner.delete(s),
      compareAndSet: (s: string, v: string | undefined, n: never) => inner.compareAndSet(s, v, n),
      addMember: (n: string, m: string) => inner.addMember(n, m), removeMember: (n: string, m: string) => inner.removeMember(n, m),
      members: (n: string) => {
        if (broken) throw new Error('store connection reset');
        return inner.members(n);
      },
    } as unknown as MemorySessionStore;
    const ik = randomBytes(32);
    const k1 = randomBytes(32);
    const other = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2: randomBytes(32) }, 'k2', ik) });
    const mine = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik) });
    await other.add({ localId: 'L-u1', person: 'urn:uuid:unc-b' });
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: mine, onEndSessions: () => {}, pollIntervalMs: 60_000, addSubjects: false, log: quiet, retryWindowMs: 0 });
    await r.start();
    r.stop();
    broken = true;
    queueSet(t, EVENT.accountDisabled, user('unc-b'));
    await r.pollOnce(); // the list cannot be read: refused, retry-listed, nothing captured
    await r.pollOnce();
    assert.equal(r.retryListLength, 1, 'pending while the list is unreadable');
    broken = false;
    await r.pollOnce(); // the first listing read becomes the capture
    assert.equal(r.retryListLength, 1, 'still pending: the listing is only the capture');
    assert.equal(await other.containsAsync('L-u1'), true);
    await other.add({ localId: 'L-u2', person: 'urn:uuid:unc-b' }); // after that listing
    await r.pollOnce();
    assert.equal(r.retryListLength, 0, 'settled');
    assert.equal(await other.containsAsync('L-u1'), false, 'the captured entry is deleted by its marker');
    assert.equal(await other.containsAsync('L-u2'), true, 'the later one is kept');
  });

  it('an account-wide event naming only an IdP session merges every lookup: readable sessions end, and the owner\'s unreadable row is captured and deleted on the next retry', async () => {
    t.queue.clear();
    const { store, other, mine } = twoProcesses();
    await mine.add({ localId: 'L-own', person: 'urn:uuid:merge', idpSession: 'IDP-M' });
    await mine.add({ localId: 'L-anon', idpSession: 'IDP-M' });
    await other.add({ localId: 'L-unr', person: 'urn:uuid:merge', idpSession: 'IDP-other' });
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: mine, onEndSessions: (ids) => { ended.push(...ids); }, pollIntervalMs: 60_000, addSubjects: false, log: quiet, retryWindowMs: 0 });
    await r.start();
    r.stop();
    queueSet(t, EVENT.accountDisabled, { format: 'complex', session: { format: 'opaque', id: 'IDP-M' } });
    await r.pollOnce();
    assert.deepEqual(ended.sort(), ['L-anon', 'L-own'], 'the readable sessions end and are reported');
    assert.equal(r.retryListLength, 1, 'the unreadable row keeps the event on the retry list');
    assert.equal(await other.containsAsync('L-unr'), true);
    await r.pollOnce();
    assert.equal(r.retryListLength, 0);
    assert.equal(await other.containsAsync('L-unr'), false, 'deleted by its marker');
    assert.equal(store.size, 0);
  });

  it('D: an event past its retry deadline is dropped unapplied and logged once; one inside its deadline is applied', async () => {
    t.queue.clear();
    const { store, set } = flakyStore();
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    await index.add({ localId: 'L-dA', person: 'urn:uuid:dl-a' });
    await index.add({ localId: 'L-dB', person: 'urn:uuid:dl-b' });
    const start = Date.now();
    let clock = start;
    const { log, lines } = recordingLog();
    const r = new SignalsReceiver({
      transmitter: t.url, sessionIndex: index, onEndSessions: () => {}, pollIntervalMs: 60_000, addSubjects: false, log,
      retryWindowMs: 0, absoluteLifetime: 1000, now: () => clock,
    });
    await r.start();
    r.stop();
    set(true);
    queueSet(t, EVENT.accountDisabled, user('dl-a'));
    await r.pollOnce(); // A: deadline start + 0 + 1000 + 60000
    clock = start + 30_000;
    queueSet(t, EVENT.accountDisabled, user('dl-b'));
    await r.pollOnce(); // B: deadline start + 30000 + 61000
    assert.equal(r.retryListLength, 2);
    set(false);
    clock = start + 61_001;
    await r.pollOnce();
    await r.pollOnce();
    assert.equal(r.retryListLength, 0);
    assert.equal(await index.containsAsync('L-dA'), true, 'A was dropped, not applied');
    assert.equal(await index.containsAsync('L-dB'), false, 'B, inside its deadline, was applied');
    assert.equal(lines.filter((l) => /past their retry deadline/.test(l)).length, 1, 'one line');
  });

  it('a bare opaque subject is the subject identifier: it ends the person\'s sessions, never a session of that id', async () => {
    t.queue.clear();
    const index = new MemorySessionIndex();
    const ended: string[] = [];
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: index, onEndSessions: (ids) => { ended.push(...ids); }, pollIntervalMs: 60_000, addSubjects: false, log: quiet });
    await r.start();
    r.stop();
    const seed = () => {
      index.add({ localId: 'L-o1', person: 'urn:uuid:opq', idpSession: 'IDP-o1' });
      index.add({ localId: 'L-o2', person: 'urn:uuid:opq', idpSession: 'IDP-o2' });
    };
    seed();
    queueSet(t, EVENT.accountDisabled, { format: 'opaque', id: 'IDP-o1' });
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended, [], 'an opaque id equal to a session id ends nothing');
    queueSet(t, EVENT.accountDisabled, { format: 'opaque', id: 'urn:uuid:opq' });
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended.sort(), ['L-o1', 'L-o2']);
    ended.length = 0;
    seed();
    queueSet(t, EVENT.accountDisabled, { format: 'complex', user: { format: 'opaque', id: 'urn:uuid:opq' } });
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended.sort(), ['L-o1', 'L-o2'], 'a complex subject whose user is opaque');
  });

  it('unreadable d: removeUnreadable does not delete a row that changed between the read and the delete', async () => {
    const inner = new MemorySessionStore();
    let swap: (() => void) | undefined;
    const store = {
      get: (s: string) => inner.get(s), set: (s: string, e: never) => inner.set(s, e), delete: (s: string) => inner.delete(s),
      compareAndSet: (s: string, v: string | undefined, n: never) => {
        if (n === undefined && swap) {
          const f = swap;
          swap = undefined;
          f(); // a new sign-in lands between this delete's read and its write
        }
        return inner.compareAndSet(s, v, n);
      },
      addMember: (n: string, m: string) => inner.addMember(n, m), removeMember: (n: string, m: string) => inner.removeMember(n, m),
      members: (n: string) => inner.members(n),
    } as unknown as MemorySessionStore;
    const ik = randomBytes(32);
    const k1 = randomBytes(32);
    const other = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2: randomBytes(32) }, 'k2', ik) });
    const mine = new StoreSessionIndex({ store, cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', ik) });
    await other.add({ localId: 'L-d', person: 'urn:uuid:ur-d' });
    let found: { slot: string; marker: string } | undefined;
    await assert.rejects(mine.byPerson('urn:uuid:ur-d'), (err: unknown) => {
      found = (err as CacheKeyUnavailableError).unreadable?.[0];
      return err instanceof CacheKeyUnavailableError;
    });
    const [slot, entry] = inner.entries()[0]!;
    swap = () => inner.set(slot, { ...entry, version: 'newer-sign-in.1' });
    assert.equal(await mine.removeUnreadable(found!.slot, found!.marker), false);
    assert.equal(inner.get(slot)!.version, 'newer-sign-in.1', 'kept');
  });

  it('the retry list is bounded: the oldest is dropped, and that is logged', async () => {
    t.queue.clear();
    const { store, set } = flakyStore();
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    const { log, lines } = recordingLog();
    const r = new SignalsReceiver({ transmitter: t.url, sessionIndex: index, onEndSessions: () => {}, pollIntervalMs: 60_000, addSubjects: false, log, retryWindowMs: 0, retryListSize: 2 });
    await r.start();
    r.stop();
    set(true);
    for (const p of ['b1', 'b2', 'b3']) queueSet(t, EVENT.accountDisabled, user(p));
    await r.pollOnce();
    assert.equal(r.retryListLength, 2);
    assert.equal(lines.filter((l) => /full; the oldest was dropped/.test(l)).length, 1);
    set(false);
  });

  it('a throwing onEndSessions: the index removals are done first, the SET is acknowledged, and one line is logged', async () => {
    const index = new StoreSessionIndex({ store: new MemorySessionStore(), cacheKeyProvider: staticKeys() });
    await index.add({ localId: 'L-cb', person: 'urn:uuid:cb' });
    const { log, lines } = recordingLog();
    let sawIndex: boolean | undefined;
    const r = new SignalsReceiver({
      transmitter: t.url, sessionIndex: index, pollIntervalMs: 60_000, addSubjects: false, log,
      onEndSessions: async () => {
        sawIndex = await index.containsAsync('L-cb');
        throw new Error('app store down for L-cb');
      },
    });
    await r.start();
    r.stop();
    const jti = queueSet(t, EVENT.accountDisabled, user('cb'));
    await r.pollOnce();
    await r.pollOnce();
    assert.equal(sawIndex, false, 'removed from the index before the application was called');
    assert.ok(t.acked.includes(jti), 'acknowledged');
    assert.equal(jti in t.setErrs, false);
    assert.equal(r.retryListLength, 0);
    assert.equal(lines.length, 1);
    assert.ok(!lines[0]!.includes('L-cb') && !lines[0]!.includes(jti));
  });

  it('a shared replay cache is also checked and recorded under the raw key an earlier version used (legacyReplayKeys, on by default)', async () => {
    const config = { entityId: SP_ENTITY, acsUrl: ACS, privateKey: SP_KEY, certificate: SP_CERT, idpMetadata: idpMetadata() };
    // An earlier version recorded `${idpEntityId} ${assertionId}` as it is.
    const seen: string[] = [];
    const first = new MemoryReplayCache();
    const recording: ReplayCache = { checkAndRecord: (id, until) => { seen.push(id); return first.checkAndRecord(id, until); } };
    const one = await ServiceProvider.create(config, { replayCache: recording });
    const request = one.login();
    const assertion = signedAssertion({ inResponseTo: request.id, nameId: 'lg', mail: 'lg@example.com', sessionIndex: 'idp-lg' });
    const body = { SAMLResponse: Buffer.from(responseXml({ inResponseTo: request.id, assertion: assertion.xml })).toString('base64') };
    const who = await one.acs({ method: 'POST', url: '/saml/acs', body }, { requestId: request.id });
    const raw = seen.find((id) => id.endsWith(` ${who.assertionId}`));
    assert.ok(raw, 'recorded under the raw key too');
    const older = new MemoryReplayCache();
    older.checkAndRecord(raw!, new Date(Date.now() + HOUR));
    const two = await ServiceProvider.create(config, { replayCache: older });
    await assert.rejects(two.acs({ method: 'POST', url: '/saml/acs', body }, { requestId: request.id }), (err: unknown) => err instanceof SamlError && err.code === 'replay');
    const olderAgain = new MemoryReplayCache();
    olderAgain.checkAndRecord(raw!, new Date(Date.now() + HOUR));
    const off = await ServiceProvider.create(config, { replayCache: olderAgain, legacyReplayKeys: false });
    const who3 = await off.acs({ method: 'POST', url: '/saml/acs', body }, { requestId: request.id });
    assert.equal(who3.assertionId, who.assertionId, 'with legacyReplayKeys false the raw key is not read');
  });

  it('a version count at 2^53 - 1 starts a fresh generation rather than an inexact count', async () => {
    const store = new MemorySessionStore();
    const index = new StoreSessionIndex({ store, cacheKeyProvider: staticKeys() });
    await index.add({ localId: 'L-v', person: 'urn:uuid:v' });
    const [slot, entry] = [...store.entries()][0]!;
    store.set(slot, { ...entry, version: `gen.${Number.MAX_SAFE_INTEGER}` });
    await index.add({ localId: 'L-v', person: 'urn:uuid:v' });
    const version = store.get(slot)!.version;
    assert.notEqual(version.split('.')[0], 'gen');
    assert.ok(version.endsWith('.1'));
  });

  it('the memory index warns once when it evicts a live session, counts every eviction, and calls onEvict', () => {
    const { log, lines } = recordingLog();
    const evicted: string[] = [];
    const index = new MemorySessionIndex(2, { log, onEvict: (id) => { evicted.push(id); } });
    for (const id of ['e1', 'e2', 'e3', 'e4']) index.add({ localId: id, person: `urn:uuid:${id}` });
    assert.deepEqual(evicted, ['e1', 'e2']);
    assert.equal(index.evicted, 2);
    assert.equal(lines.length, 1);
  });
});
