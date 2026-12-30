// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Which of the application's own sessions belong to which person, and to which identity provider
// session. A Shared Signals event names the identity provider's view of things — a person by their
// subject, a session by the identity provider's session id (SAML's SessionIndex) — and this is the
// table that turns that into the application's sessions to end.
//
// Neither built-in index holds a raw value as a key: the application's session id, the person, the
// email address and the identity provider session are each looked up by a slot key (cache.ts). An
// entry is an AES-256-GCM envelope: always in MemorySessionIndex (a random key made with it), and in
// StoreSessionIndex when the application gives it a cacheKeyProvider. A secondary index (person,
// email, IdP session) is a hint: every entry it names is opened and checked before it is answered.

import { randomBytes } from 'node:crypto';
import { CacheKeyUnavailableError } from '../errors.ts';
import type { SamlLogin } from '../response.ts';
import {
  DEFAULT_ABSOLUTE_LIFETIME_MS, LAST_USED_RESOLUTION_MS, askProvider, RandomCacheKeyProvider, isEnvelope, lifetimesOf, openWith, pastLifetime, seal, slotKeyWith,
  type CacheKeyProvider, type CacheLifetimes, type Envelope,
} from '../cache.ts';

const INSPECT = Symbol.for('nodejs.util.inspect.custom');

/** What one of the application's sessions is known by, read from the SAML login that started it. */
export interface TrackedSession {
  /** The application's own session id (its cookie's session, its database row). */
  localId: string;
  /** The person's subject at the identity provider (e.g. `urn:uuid:…`), or undefined if the assertion did not carry it. */
  person?: string | undefined;
  /** The person's email address, for events whose subject is an `email`. Compared without case. */
  email?: string | undefined;
  /** The identity provider's session id: the assertion's SessionIndex. */
  idpSession?: string | undefined;
  /** When the application's session ends anyway; the index forgets it then. */
  expiresAt?: Date | undefined;
}

/**
 * Where the receiver looks up sessions. The default is one process's memory; an application that runs
 * several processes gives every one of them the same index, so that an event one process receives
 * ends a session another process created. {@link StoreSessionIndex} over a shared
 * {@link SessionStore} (a database table, Redis) is that, with hashed keys and, with a
 * `cacheKeyProvider`, encrypted entries.
 */
export interface SessionIndex {
  add(session: TrackedSession): void | Promise<void>;
  remove(localId: string): void | Promise<void>;
  byPerson(person: string): string[] | Promise<string[]>;
  byEmail(email: string): string[] | Promise<string[]>;
  byIdpSession(idpSession: string): string[] | Promise<string[]>;
  /** Whether `localId` is still tracked. An expired session, or one past its lifetimes, is absent. Synchronous. */
  contains?(localId: string): boolean;
  /** The tracked session, removed. Used when a sign-out queues Remove Subject. Synchronous. */
  take?(localId: string): TrackedSession | undefined;
  /** {@link contains} for an index over an asynchronous store; used instead of `contains` when present. */
  containsAsync?(localId: string): Promise<boolean>;
  /** {@link take} for an index over an asynchronous store; used instead of `take` when present. */
  takeAsync?(localId: string): Promise<TrackedSession | undefined>;
  /**
   * When `localId` was tracked, in milliseconds since the epoch, or undefined when it is not. The
   * receiver uses it so an event applied again later ends only sessions that existed when it was issued;
   * an index without it has every session it finds ended.
   */
  trackedSince?(localId: string): number | undefined | Promise<number | undefined>;
  /**
   * The tracked session, left tracked, or undefined when it is not. The receiver uses it to find who
   * owns a session an account-wide event names by its identity provider session alone.
   */
  sessionOf?(localId: string): TrackedSession | undefined | Promise<TrackedSession | undefined>;
  /**
   * Deletes an entry this process cannot read, by its slot key, only while it still carries the sign-in
   * `marker` it had when a lookup reported it ({@link CacheKeyUnavailableError.unreadable}). Answers
   * whether it was deleted. The receiver uses it, past the redelivery bound, for entries it captured at
   * an event's first failure.
   */
  removeUnreadable?(slot: string, marker: string): Promise<boolean>;
}

/** The index's defaults: no idle timeout (a revocation always finds a session nobody touched), a 30-day absolute lifetime. */
const INDEX_LIFETIMES: Required<CacheLifetimes> = { idleTimeout: 0, absoluteLifetime: DEFAULT_ABSOLUTE_LIFETIME_MS };

/** Lifetimes of a built-in index's entries. */
export interface SessionIndexOptions extends CacheLifetimes {
  /** The namespace in every entry's authenticated data. Default `saml2-sp/session-index`. */
  namespace?: string;
  /**
   * {@link MemorySessionIndex} only: called with a session's local id when the index is full of live
   * sessions and has to forget one. That session can no longer be found by a revocation, so end it in
   * the application's session store too. Without it, nothing is decrypted to evict; `contains()` (and
   * `decideSession()`) then answer false for the forgotten session.
   */
  onEvict?: (localId: string) => void;
  /**
   * {@link MemorySessionIndex} only: where the first eviction of a live session is logged as a warning
   * (once per index; {@link MemorySessionIndex.evicted} counts them all). Default console.
   */
  log?: Pick<Console, 'warn'>;
}

/** What an entry holds once opened. Times are milliseconds since the epoch. */
interface EntryData {
  localId: string;
  person?: string | undefined;
  email?: string | undefined;
  idpSession?: string | undefined;
  expiresAt?: number | undefined;
  createdAt: number;
  lastUsedAt: number;
}

type Kind = 'p' | 'e' | 's';
const FIELD: Record<Kind, 'person' | 'email' | 'idpSession'> = { p: 'person', e: 'email', s: 'idpSession' };
const DEFAULT_NAMESPACE = 'saml2-sp/session-index';

function dataFrom(session: TrackedSession, now: number): EntryData {
  if (typeof session?.localId !== 'string' || !session.localId) throw new Error('a tracked session needs a localId');
  return {
    localId: session.localId,
    person: session.person ?? undefined,
    email: session.email?.toLowerCase(),
    idpSession: session.idpSession ?? undefined,
    expiresAt: session.expiresAt ? session.expiresAt.getTime() : undefined,
    createdAt: now,
    lastUsedAt: now,
  };
}

function parseData(plain: Uint8Array | undefined): EntryData | undefined {
  if (!plain) return undefined;
  try {
    const d = JSON.parse(Buffer.from(plain).toString('utf8')) as EntryData;
    return d && typeof d.localId === 'string' && typeof d.createdAt === 'number' && typeof d.lastUsedAt === 'number' ? d : undefined;
  } catch {
    return undefined;
  }
}

function trackedOf(d: EntryData): TrackedSession {
  return {
    localId: d.localId,
    person: d.person,
    email: d.email,
    idpSession: d.idpSession,
    expiresAt: d.expiresAt === undefined ? undefined : new Date(d.expiresAt),
  };
}

function ended(d: EntryData, now: number): boolean {
  return d.expiresAt !== undefined && d.expiresAt <= now;
}

function memberships(d: EntryData): Array<[Kind, string]> {
  const out: Array<[Kind, string]> = [];
  if (d.person) out.push(['p', d.person]);
  if (d.email) out.push(['e', d.email]);
  if (d.idpSession) out.push(['s', d.idpSession]);
  return out;
}

const setName = (indexKey: Uint8Array | undefined, kind: Kind, value: string): string => `${kind}:${slotKeyWith(indexKey, `${kind}\u0000${value}`)}`;

function describe(name: string, detail: string): Record<string | symbol, () => string> {
  const text = `${name} { ${detail} }`;
  return { toString: () => text, toJSON: () => text, [INSPECT]: () => text };
}

/**
 * One process's memory, bounded: when it is full, sessions past their lifetimes go first, then the
 * oldest live one (see `onEvict`). Neither is decrypted to decide: each slot keeps its deadline (a
 * time, no identifier) beside its envelope. Every entry is sealed
 * under a random key made when the index is built and never leaving it; every key is a slot key.
 * `absoluteLifetime` (default 30 days) and `idleTimeout` (default off) are checked at every read, and an
 * entry past either is deleted there. `lastUsedAt` is written back by {@link contains} at most once a minute.
 */
export class MemorySessionIndex implements SessionIndex {
  // Each slot's envelope, and beside it the names of the sets it is in: HMACs, no identifier. The Map's
  // order is the insertion order, so the oldest is evicted in O(1) and without opening anything.
  readonly #entries = new Map<string, { env: Envelope; sets: string[]; deadline: number }>();
  /** No entry's deadline is earlier than this; a sweep for expired entries runs only once it has passed. */
  #nextDeadline = Infinity;
  readonly #onEvict: ((localId: string) => void) | undefined;
  readonly #log: Pick<Console, 'warn'>;
  #evicted = 0;
  readonly #sets = new Map<string, Set<string>>();
  readonly #keys = new RandomCacheKeyProvider();
  readonly #max: number;
  readonly #life: Required<CacheLifetimes>;
  readonly #ns: string;

  constructor(max = 100_000, options: SessionIndexOptions = {}) {
    this.#max = max;
    this.#life = lifetimesOf(options, INDEX_LIFETIMES);
    this.#ns = options.namespace ?? DEFAULT_NAMESPACE;
    this.#onEvict = options.onEvict;
    this.#log = options.log ?? console;
  }

  /** How many live sessions were forgotten because the index was full. */
  get evicted(): number {
    return this.#evicted;
  }

  #slot(localId: string): string {
    return slotKeyWith(this.#keys.indexKey(), localId);
  }

  /** When an entry stops being a session: its own end, its absolute lifetime, or its idle timeout. */
  #deadline(d: EntryData): number {
    let t = d.expiresAt ?? Infinity;
    if (this.#life.absoluteLifetime > 0) t = Math.min(t, d.createdAt + this.#life.absoluteLifetime);
    if (this.#life.idleTimeout > 0) t = Math.min(t, d.lastUsedAt + this.#life.idleTimeout);
    return t;
  }

  /** At the bound: every entry past its deadline goes, from the plaintext deadlines only. */
  #sweep(now: number): void {
    if (now < this.#nextDeadline) return;
    let next = Infinity;
    for (const [slot, e] of [...this.#entries]) {
      if (e.deadline <= now) this.#drop(slot);
      else next = Math.min(next, e.deadline);
    }
    this.#nextDeadline = next;
  }

  /** The slot's entry, opened. One whose tag does not authenticate, or that is malformed, is dropped. */
  #open(slot: string): EntryData | undefined {
    const e = this.#entries.get(slot);
    if (!e) return undefined;
    const key = this.#keys.byId(e.env.kid);
    if (!key) return undefined; // a kid this index does not hold: a miss, never a deletion
    const d = parseData(openWith(key, this.#ns, slot, e.env));
    if (!d) this.#drop(slot);
    return d;
  }

  #write(slot: string, d: EntryData): void {
    const sets = memberships(d).map(([kind, value]) => setName(this.#keys.indexKey(), kind, value));
    const deadline = this.#deadline(d);
    this.#nextDeadline = Math.min(this.#nextDeadline, deadline);
    this.#entries.set(slot, { env: seal(this.#keys.current(), this.#ns, slot, Buffer.from(JSON.stringify(d), 'utf8')), sets, deadline });
    for (const name of sets) {
      let set = this.#sets.get(name);
      if (!set) this.#sets.set(name, (set = new Set()));
      set.add(slot);
    }
  }

  /** Forgets a slot and its memberships, from the names kept beside it: nothing is decrypted. */
  #drop(slot: string): void {
    const e = this.#entries.get(slot);
    if (!e) return;
    this.#entries.delete(slot);
    for (const name of e.sets) {
      const set = this.#sets.get(name);
      if (!set) continue;
      set.delete(slot);
      if (!set.size) this.#sets.delete(name);
    }
  }

  add(session: TrackedSession): void {
    const d = dataFrom(session, Date.now());
    const slot = this.#slot(d.localId);
    this.#drop(slot);
    // The bound is kept at the insert: expired entries first, then the oldest live one.
    if (this.#entries.size >= this.#max) this.#sweep(d.createdAt);
    while (this.#entries.size >= this.#max) {
      const oldest = this.#entries.keys().next().value!;
      if (this.#evicted++ === 0) {
        this.#log.warn('saml2-sp: the session index is full of live sessions and forgot the oldest; a revocation can no longer find it. Raise its size, or pass onEvict to end such sessions in the application; later evictions are counted in evicted, not logged');
      }
      if (this.#onEvict) {
        const live = this.#open(oldest);
        this.#drop(oldest);
        if (live) this.#onEvict(live.localId);
      } else {
        this.#drop(oldest);
      }
    }
    this.#write(slot, d);
  }

  remove(localId: string): void {
    this.#drop(this.#slot(localId));
  }

  /** True while the session is tracked, has not expired and is within its lifetimes. Otherwise it is dropped. */
  contains(localId: string): boolean {
    const now = Date.now();
    const slot = this.#slot(localId);
    const d = this.#open(slot);
    if (!d || d.localId !== localId) return false;
    if (ended(d, now) || pastLifetime(this.#life, d.createdAt, d.lastUsedAt, now)) {
      this.#drop(slot);
      return false;
    }
    if (now - d.lastUsedAt >= LAST_USED_RESOLUTION_MS) {
      // Rewritten in place: the Map keeps the slot's position, so use does not change the eviction order.
      const sets = this.#entries.get(slot)!.sets;
      const next = { ...d, lastUsedAt: now };
      this.#entries.set(slot, { env: seal(this.#keys.current(), this.#ns, slot, Buffer.from(JSON.stringify(next), 'utf8')), sets, deadline: this.#deadline(next) });
    }
    return true;
  }

  trackedSince(localId: string): number | undefined {
    const d = this.#open(this.#slot(localId));
    return d && d.localId === localId ? d.createdAt : undefined;
  }

  sessionOf(localId: string): TrackedSession | undefined {
    const d = this.#open(this.#slot(localId));
    return d && d.localId === localId ? trackedOf(d) : undefined;
  }

  /** The tracked session, and it is no longer tracked. */
  take(localId: string): TrackedSession | undefined {
    const slot = this.#slot(localId);
    const d = this.#open(slot);
    this.#drop(slot);
    return d && d.localId === localId ? trackedOf(d) : undefined;
  }

  #find(kind: Kind, value: string): string[] {
    const now = Date.now();
    const set = this.#sets.get(setName(this.#keys.indexKey(), kind, value));
    if (!set) return [];
    const out: string[] = [];
    for (const slot of [...set]) {
      const d = this.#open(slot);
      if (!d || d[FIELD[kind]] !== value) continue;
      if (ended(d, now) || pastLifetime(this.#life, d.createdAt, d.lastUsedAt, now)) {
        this.#drop(slot);
        continue;
      }
      out.push(d.localId);
    }
    return out;
  }

  byPerson(person: string): string[] {
    return this.#find('p', person);
  }

  byEmail(email: string): string[] {
    return this.#find('e', email.toLowerCase());
  }

  byIdpSession(idpSession: string): string[] {
    return this.#find('s', idpSession);
  }

  /** How many sessions are held. */
  get size(): number {
    return this.#entries.size;
  }

  /** Forgets every session and fills the index's keys with zeros (best effort). The index cannot be used again. */
  destroy(): void {
    this.#entries.clear();
    this.#sets.clear();
    this.#keys.destroy();
  }

  [INSPECT](): string {
    return describe('MemorySessionIndex', `size: ${this.#entries.size}`)[INSPECT]!();
  }

  toJSON(): string {
    return this[INSPECT]();
  }

  toString(): string {
    return this[INSPECT]();
  }
}

/** A provider-less entry: the fields as they are. */
interface PlainEntry extends EntryData {
  v: 0;
}

/**
 * An entry as a {@link SessionStore} holds it. `version` is `<generation>.<count>`: a slot written
 * into while empty gets a fresh random 128-bit generation, and each later write of it counts up within
 * that generation. So a writer that read a version before the slot was deleted and written again can
 * never compare-and-set over the new entry.
 */
export interface StoredEntry {
  version: string;
  /** An {@link Envelope}, or (no `cacheKeyProvider`) the entry's fields with `v: 0`. */
  value: Envelope | ({ v: 0 } & Record<string, unknown>);
}

/**
 * A key-value store an application shares between its processes (a database table, Redis), for
 * {@link StoreSessionIndex}. Every key it is handed is already a slot key. `compareAndSet` makes
 * concurrent writers safe: it replaces the slot only if its version is still `expectedVersion`
 * (`undefined` = the slot is empty), and `next` undefined deletes. Without it the index falls back to
 * get-check-set, which can lose a concurrent update.
 */
export interface SessionStore {
  get(slot: string): StoredEntry | undefined | Promise<StoredEntry | undefined>;
  set(slot: string, entry: StoredEntry): void | Promise<void>;
  delete(slot: string): void | Promise<void>;
  compareAndSet?(slot: string, expectedVersion: string | undefined, next: StoredEntry | undefined): boolean | Promise<boolean>;
  /** Adds `member` to the set `name` (a secondary index). */
  addMember(name: string, member: string): void | Promise<void>;
  removeMember(name: string, member: string): void | Promise<void>;
  members(name: string): string[] | Promise<string[]>;
}

/**
 * A {@link SessionStore} in one process's memory, with compareAndSet. For tests, and as the shape a
 * shared store takes: two indexes over one MemorySessionStore behave as two processes over one database.
 */
export class MemorySessionStore implements SessionStore {
  readonly #slots = new Map<string, StoredEntry>();
  readonly #sets = new Map<string, Set<string>>();

  get(slot: string): StoredEntry | undefined {
    const e = this.#slots.get(slot);
    return e && structuredClone(e);
  }

  set(slot: string, entry: StoredEntry): void {
    this.#slots.set(slot, structuredClone(entry));
  }

  delete(slot: string): void {
    this.#slots.delete(slot);
  }

  compareAndSet(slot: string, expectedVersion: string | undefined, next: StoredEntry | undefined): boolean {
    if (this.#slots.get(slot)?.version !== expectedVersion) return false;
    if (next) this.#slots.set(slot, structuredClone(next));
    else this.#slots.delete(slot);
    return true;
  }

  addMember(name: string, member: string): void {
    let s = this.#sets.get(name);
    if (!s) this.#sets.set(name, (s = new Set()));
    s.add(member);
  }

  removeMember(name: string, member: string): void {
    const s = this.#sets.get(name);
    if (!s) return;
    s.delete(member);
    if (!s.size) this.#sets.delete(name);
  }

  members(name: string): string[] {
    return [...(this.#sets.get(name) ?? [])];
  }

  /** How many slots are held. */
  get size(): number {
    return this.#slots.size;
  }

  /** Every slot and its stored entry, for inspection in tests. */
  entries(): Array<[string, StoredEntry]> {
    return [...this.#slots].map(([k, v]) => [k, structuredClone(v)]);
  }

  /** Every set name, for inspection in tests. */
  setNames(): string[] {
    return [...this.#sets.keys()];
  }

  [INSPECT](): string {
    return describe('MemorySessionStore', `size: ${this.#slots.size}`)[INSPECT]!();
  }

  toJSON(): string {
    return this[INSPECT]();
  }

  toString(): string {
    return this[INSPECT]();
  }
}

export interface StoreSessionIndexOptions extends SessionIndexOptions {
  /** Where the entries are kept; give every process the same one. */
  store: SessionStore;
  /**
   * The keys entries are sealed under and slot keys are made with. Opt-in: without one, entries are
   * stored as their fields (as an application's own index stored them), slot keys are SHA-256, and one
   * warning names this option. With one, an entry that does not open — a plaintext one included — is
   * deleted and is no session.
   */
  cacheKeyProvider?: CacheKeyProvider;
  /** Where the one warning goes. Default console. */
  log?: Pick<Console, 'warn'>;
}

let warnedPlaintext = false;

/** What {@link StoreSessionIndex} read from a slot; see its `#read`. */
type Read = { version: string; d?: EntryData } | undefined;

/** The version after `version`: the next count in its generation, or a fresh generation for an empty slot. */
function nextVersion(version: string | undefined): string {
  const dot = version?.lastIndexOf('.') ?? -1;
  const count = dot > 0 ? Number(version!.slice(dot + 1)) : NaN;
  // A count about to leave the safe integers starts a fresh generation, so `count + 1` is always exact.
  if (!version || !Number.isSafeInteger(count) || count >= Number.MAX_SAFE_INTEGER) return `${randomBytes(16).toString('base64url')}.1`;
  return `${version.slice(0, dot)}.${count + 1}`;
}
const CAS_ATTEMPTS = 16;

/**
 * The sign-in marker of a stored row: the generation part of its version. Every sign-in (add) writes a
 * fresh one, and a touch or a re-seal keeps it; it is clear metadata, read without decrypting. A version
 * without a generation (`<count>` alone) is its own marker.
 */
export function signInMarker(version: string): string {
  const dot = version.lastIndexOf('.');
  return dot > 0 ? version.slice(0, dot) : version;
}

/**
 * A {@link SessionIndex} over an application's shared {@link SessionStore}. Every method resolves; it
 * has `containsAsync` and `takeAsync` and no synchronous `contains` or `take`, so no caller can mistake
 * a pending answer for a live session.
 */
export class StoreSessionIndex implements SessionIndex {
  readonly #store: SessionStore;
  readonly #keys: CacheKeyProvider | undefined;
  readonly #life: Required<CacheLifetimes>;
  readonly #ns: string;

  constructor(options: StoreSessionIndexOptions) {
    if (!options?.store) throw new Error('StoreSessionIndex needs a store');
    this.#store = options.store;
    this.#keys = options.cacheKeyProvider;
    this.#life = lifetimesOf(options, INDEX_LIFETIMES);
    this.#ns = options.namespace ?? DEFAULT_NAMESPACE;
    if (!this.#keys && !warnedPlaintext) {
      warnedPlaintext = true;
      (options.log ?? console).warn('saml2-sp-nodejs: StoreSessionIndex has no cacheKeyProvider, so its entries are stored unencrypted (their keys are still hashed); set cacheKeyProvider to encrypt them');
    }
  }

  async #indexKey(): Promise<Uint8Array | undefined> {
    const keys = this.#keys;
    return keys ? askProvider(() => keys.indexKey()) : undefined;
  }

  async #slot(localId: string): Promise<string> {
    return slotKeyWith(await this.#indexKey(), localId);
  }

  /**
   * The slot's entry, opened. Undefined: the slot is empty, or held an entry that is malformed or whose
   * tag did not authenticate, which is deleted (if nobody rewrote it meanwhile). `d` undefined: a miss
   * that keeps the entry, because it is not this process's to judge: a kid this provider does not hold
   * (another process may already be on a newer key), or an envelope read without a provider. A provider
   * that throws (a key-management outage) rejects the read and deletes nothing.
   */
  async #read(slot: string): Promise<Read> {
    const e = await this.#store.get(slot);
    if (!e) return undefined;
    let d: EntryData | undefined;
    if (this.#keys) {
      if (isEnvelope(e.value)) {
        const keys = this.#keys;
        const kid = e.value.kid;
        const key = await askProvider(() => keys.byId(kid));
        if (!key) return { version: e.version };
        d = parseData(openWith(key, this.#ns, slot, e.value));
      }
    } else if (isEnvelope(e.value)) {
      return { version: e.version };
    } else {
      d = parseData(Buffer.from(JSON.stringify(e.value), 'utf8'));
    }
    if (!d) {
      await this.#cas(slot, e.version, undefined);
      return undefined;
    }
    return { version: e.version, d };
  }

  /** What a raw row holds, or undefined when it cannot be opened for any reason. Changes nothing. */
  async #tryOpen(slot: string, e: StoredEntry): Promise<EntryData | undefined> {
    try {
      if (this.#keys) {
        if (!isEnvelope(e.value)) return undefined;
        const keys = this.#keys;
        const kid = e.value.kid;
        const key = await askProvider(() => keys.byId(kid));
        return key ? parseData(openWith(key, this.#ns, slot, e.value)) : undefined;
      }
      if (isEnvelope(e.value)) return undefined;
      return parseData(Buffer.from(JSON.stringify(e.value), 'utf8'));
    } catch {
      // Not opened: its memberships are left to pruning.
      return undefined;
    }
  }

  async #value(slot: string, d: EntryData): Promise<StoredEntry['value']> {
    if (!this.#keys) return { v: 0, ...d };
    const keys = this.#keys;
    return seal(await askProvider(() => keys.current()), this.#ns, slot, Buffer.from(JSON.stringify(d), 'utf8'));
  }

  /** Writes `next` if the slot is still at `version`. Without compareAndSet: get-check-set. */
  async #cas(slot: string, version: string | undefined, next: StoredEntry | undefined): Promise<boolean> {
    if (this.#store.compareAndSet) return this.#store.compareAndSet(slot, version, next);
    const now = await this.#store.get(slot);
    if (now?.version !== version) return false;
    if (next) await this.#store.set(slot, next);
    else await this.#store.delete(slot);
    return true;
  }

  async #link(slot: string, d: EntryData): Promise<void> {
    const ik = await this.#indexKey();
    for (const [kind, value] of memberships(d)) await this.#store.addMember(setName(ik, kind, value), slot);
  }

  async #unlink(slot: string, d: EntryData): Promise<void> {
    const ik = await this.#indexKey();
    for (const [kind, value] of memberships(d)) await this.#store.removeMember(setName(ik, kind, value), slot);
  }

  async #dropIf(slot: string, e: { version: string; d: EntryData }): Promise<void> {
    if (await this.#cas(slot, e.version, undefined)) await this.#unlink(slot, e.d);
  }

  async add(session: TrackedSession): Promise<void> {
    const d = dataFrom(session, Date.now());
    const slot = await this.#slot(d.localId);
    for (let i = 0; i < CAS_ATTEMPTS; i++) {
      const old = await this.#read(slot);
      // A sign-in starts a fresh generation, its marker, even over an entry of the same session.
      const next: StoredEntry = { version: nextVersion(undefined), value: await this.#value(slot, d) };
      // Linked BEFORE the write, so a crash between the two leaves at most a membership naming an empty
      // slot (pruned later), never a session no lookup can find; and again after it, in case a lookup
      // pruned the membership while the slot was still empty.
      await this.#link(slot, d);
      if (await this.#cas(slot, old?.version, next)) {
        await this.#link(slot, d);
        if (old?.d) {
          for (const [kind, value] of memberships(old.d)) {
            if (d[FIELD[kind]] !== value) await this.#store.removeMember(setName(await this.#indexKey(), kind, value), slot);
          }
        }
        return;
      }
    }
    throw new Error('the session index changed under every attempt to record a session');
  }

  async remove(localId: string): Promise<void> {
    const slot = await this.#slot(localId);
    for (let i = 0; i < CAS_ATTEMPTS; i++) {
      // The raw row, never decrypted to decide: a sign-out deletes the slot by its version even when
      // this process cannot open it (a kid it does not hold, a key provider that is down).
      const e = await this.#store.get(slot);
      if (!e) return;
      if (await this.#cas(slot, e.version, undefined)) {
        // Its memberships are unlinked when the row opens; otherwise the next lookup that finds the slot
        // empty prunes them.
        const d = await this.#tryOpen(slot, e);
        if (d) {
          try {
            await this.#unlink(slot, d);
          } catch {
            // The row is already gone; a membership left behind is pruned by the next lookup.
          }
        }
        return;
      }
    }
    throw new Error('the session index changed under every attempt to remove a session');
  }

  async containsAsync(localId: string): Promise<boolean> {
    const now = Date.now();
    const slot = await this.#slot(localId);
    const e = await this.#read(slot);
    if (!e?.d || e.d.localId !== localId) return false;
    if (ended(e.d, now) || pastLifetime(this.#life, e.d.createdAt, e.d.lastUsedAt, now)) {
      await this.#dropIf(slot, { version: e.version, d: e.d });
      return false;
    }
    if (now - e.d.lastUsedAt >= LAST_USED_RESOLUTION_MS) {
      // At most once a minute, and only if nobody wrote the slot meanwhile: a lost race loses nothing.
      await this.#cas(slot, e.version, { version: nextVersion(e.version), value: await this.#value(slot, { ...e.d, lastUsedAt: now }) });
    }
    return true;
  }

  async trackedSince(localId: string): Promise<number | undefined> {
    const e = await this.#read(await this.#slot(localId));
    // A row under a kid this process does not hold: not "untracked".
    if (e && !e.d) throw new CacheKeyUnavailableError();
    return e?.d && e.d.localId === localId ? e.d.createdAt : undefined;
  }

  async sessionOf(localId: string): Promise<TrackedSession | undefined> {
    const e = await this.#read(await this.#slot(localId));
    if (e && !e.d) throw new CacheKeyUnavailableError();
    return e?.d && e.d.localId === localId ? trackedOf(e.d) : undefined;
  }

  async takeAsync(localId: string): Promise<TrackedSession | undefined> {
    const slot = await this.#slot(localId);
    for (let i = 0; i < CAS_ATTEMPTS; i++) {
      const e = await this.#read(slot);
      if (!e) return undefined;
      // A kid this process does not hold: the row is kept, and the caller is told rather than handed
      // "nothing tracked".
      if (!e.d) throw new CacheKeyUnavailableError();
      if (await this.#cas(slot, e.version, undefined)) {
        await this.#unlink(slot, e.d);
        return e.d.localId === localId ? trackedOf(e.d) : undefined;
      }
    }
    throw new Error('the session index changed under every attempt to take a session');
  }

  /**
   * Removes a membership that names no matching entry, then looks again: an add of the same session
   * that wrote in between keeps its membership.
   */
  async #prune(name: string, slot: string, kind: Kind, value: string): Promise<void> {
    await this.#store.removeMember(name, slot);
    const again = await this.#read(slot);
    if (again && (!again.d || again.d[FIELD[kind]] === value)) await this.#store.addMember(name, slot);
  }

  async #find(kind: Kind, value: string): Promise<string[]> {
    const now = Date.now();
    const name = setName(await this.#indexKey(), kind, value);
    const out: string[] = [];
    const unreadable: Array<{ slot: string; marker: string }> = [];
    for (const slot of await this.#store.members(name)) {
      let e: Read;
      try {
        e = await this.#read(slot);
      } catch (err) {
        // A provider that failed for this row: as unreadable as a kid this process does not hold.
        if (!(err instanceof CacheKeyUnavailableError)) throw err;
        const raw = await this.#store.get(slot);
        if (raw) unreadable.push({ slot, marker: signInMarker(raw.version) });
        continue;
      }
      // A row under a kid this process does not hold: not "no rows". The lookup goes on past it, keeping
      // the row and its membership, and fails ONCE at the end, carrying the ids it could read and the
      // slots and sign-in markers of those it could not, so a revocation ends what it can and is retried
      // rather than acknowledged as matching nobody.
      if (e && !e.d) {
        unreadable.push({ slot, marker: signInMarker(e.version) });
        continue;
      }
      if (!e?.d || e.d[FIELD[kind]] !== value) {
        await this.#prune(name, slot, kind, value);
        continue;
      }
      if (ended(e.d, now) || pastLifetime(this.#life, e.d.createdAt, e.d.lastUsedAt, now)) {
        await this.#dropIf(slot, { version: e.version, d: e.d });
        continue;
      }
      out.push(e.d.localId);
    }
    if (unreadable.length) throw new CacheKeyUnavailableError(out, unreadable);
    return out;
  }

  async removeUnreadable(slot: string, marker: string): Promise<boolean> {
    for (let i = 0; i < CAS_ATTEMPTS; i++) {
      const e = await this.#store.get(slot);
      // Gone, or a newer sign-in: kept.
      if (!e || signInMarker(e.version) !== marker) return false;
      // By compare-and-set on the version read: a row that changed meanwhile is read again, never
      // deleted blindly. Its memberships are pruned by the next lookup that finds the slot empty.
      if (await this.#cas(slot, e.version, undefined)) return true;
    }
    throw new Error('the session index changed under every attempt to remove a session');
  }

  byPerson(person: string): Promise<string[]> {
    return this.#find('p', person);
  }

  byEmail(email: string): Promise<string[]> {
    return this.#find('e', email.toLowerCase());
  }

  byIdpSession(idpSession: string): Promise<string[]> {
    return this.#find('s', idpSession);
  }

  [INSPECT](): string {
    return describe('StoreSessionIndex', `encrypted: ${!!this.#keys}`)[INSPECT]!();
  }

  toJSON(): string {
    return this[INSPECT]();
  }

  toString(): string {
    return this[INSPECT]();
  }
}

/** The attribute iya-sts (and AD FS) carry the person's subject in by default. */
export const DEFAULT_SUBJECT_ATTRIBUTE = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier';
const MAIL_ATTRIBUTES = ['urn:oid:0.9.2342.19200300.100.1.3', 'mail', 'email', 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress'];

/** What a SAML login says about the session, for the index. */
export function trackedFrom(localId: string, login: SamlLogin, options: { subjectAttribute?: string; expiresAt?: Date } = {}): TrackedSession {
  const attr = options.subjectAttribute ?? DEFAULT_SUBJECT_ATTRIBUTE;
  const person = login.attributes[attr]?.[0];
  const email = MAIL_ATTRIBUTES.map((n) => login.attributes[n]?.[0]).find(Boolean)
    ?? (login.nameIdFormat === 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' ? login.nameId : undefined);
  return {
    localId,
    person,
    email,
    idpSession: login.sessionIndex,
    expiresAt: options.expiresAt ?? login.sessionNotOnOrAfter,
  };
}
