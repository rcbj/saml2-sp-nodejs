// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// How the service provider's own state is kept: the Shared Signals session index and the assertion
// replay cache. Three things, each from node:crypto and nothing written here:
//
//   slot keys     a store is never keyed by a raw value (an application session id, a person's subject,
//                 an email address, an assertion ID): the key is base64url(HMAC-SHA-256(indexKey, value)),
//                 or base64url(SHA-256(value)) when there is no key provider;
//   envelopes     an entry is { v: 1, kid, nonce, ct }: AES-256-GCM with a fresh 12-byte nonce per write
//                 and the 16-byte tag appended to ct. The additional authenticated data binds it to its
//                 store and its slot, so an entry copied to another slot does not open;
//   key providers where the keys come from. The in-memory stores make their own random key when they are
//                 built (RandomCacheKeyProvider); a shared or persistent store is given one by the
//                 application (StaticCacheKeyProvider, or any object with these three methods, which may
//                 call a key-management service). Entries are written under current() and read under
//                 their own kid, so a rotation leaves older entries readable until they expire.
//
// JavaScript cannot reliably wipe memory: a string is immutable and the collector may copy anything.
// The key Buffers this module owns are filled with zeros by destroy(), as a best effort and no more.

import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from 'node:crypto';
import { CacheKeyUnavailableError } from './errors.ts';

const INSPECT = Symbol.for('nodejs.util.inspect.custom');
const AAD_LABEL = 'iya-token-cache/v1';

/** One encryption key and its identifier. */
export interface CacheKey {
  kid: string;
  /** 32 bytes, for AES-256-GCM. */
  key: Uint8Array;
}

/**
 * Where a store's keys come from. Each method may answer at once or with a promise (a key-management
 * service). `indexKey()` must be the same in every process that shares the store, and stable across
 * restarts for a persistent one: it is what the slot keys are made with.
 */
export interface CacheKeyProvider {
  /** The key new entries are written under. */
  current(): CacheKey | Promise<CacheKey>;
  /** The key an entry written under `kid` is read with, or undefined if it is no longer held. */
  byId(kid: string): Uint8Array | undefined | Promise<Uint8Array | undefined>;
  /** The HMAC key for slot keys and secondary indexes. */
  indexKey(): Uint8Array | Promise<Uint8Array>;
}

/** What an encrypted entry is when it is stored. Base64url strings, so it serialises as JSON. */
export interface Envelope {
  v: 1;
  kid: string;
  nonce: string;
  ct: string;
}

function redacted(name: string): { toString(): string; toJSON(): string } & Record<symbol, () => string> {
  const text = `${name} [redacted]`;
  return { toString: () => text, toJSON: () => text, [INSPECT]: () => text };
}

function installRedaction(target: object, name: string): void {
  const r = redacted(name);
  for (const [k, v] of [['toString', r.toString], ['toJSON', r.toJSON], [INSPECT, r[INSPECT]]] as const) {
    Object.defineProperty(target, k, { value: v, enumerable: false });
  }
}

function asKey(material: Uint8Array | string, what: string): Buffer {
  const b = typeof material === 'string' ? Buffer.from(material, 'base64url') : Buffer.from(material);
  if (b.length !== 32) throw new Error(`${what} must be 32 bytes`);
  return b;
}

/**
 * The default for the in-memory stores: a random 32-byte encryption key and a random 32-byte index key,
 * made when the provider is built, held only in this process's memory, never exported and never written
 * to a log. Every restart makes new ones, which is what an in-memory store loses anyway.
 */
export class RandomCacheKeyProvider implements CacheKeyProvider {
  readonly #kid = randomBytes(8).toString('base64url');
  readonly #key = randomBytes(32);
  readonly #index = randomBytes(32);

  constructor() {
    installRedaction(this, 'RandomCacheKeyProvider');
  }

  current(): CacheKey {
    return { kid: this.#kid, key: this.#key };
  }

  byId(kid: string): Uint8Array | undefined {
    return kid === this.#kid ? this.#key : undefined;
  }

  indexKey(): Uint8Array {
    return this.#index;
  }

  /** Fills both keys with zeros (best effort). Every entry sealed under them can no longer be read. */
  destroy(): void {
    this.#key.fill(0);
    this.#index.fill(0);
  }
}

/**
 * Keys the application holds, for a shared or persistent store: every process that shares the store is
 * given the same ones. `keys` maps each kid to a 32-byte key (bytes, or base64url text); `currentKid`
 * names the one new entries are written under. Keep a retired kid in `keys` until the entries written
 * under it have expired.
 */
export class StaticCacheKeyProvider implements CacheKeyProvider {
  readonly #keys = new Map<string, Buffer>();
  readonly #current: string;
  readonly #index: Buffer;

  constructor(keys: Record<string, Uint8Array | string>, currentKid: string, indexKey: Uint8Array | string) {
    for (const [kid, k] of Object.entries(keys)) this.#keys.set(kid, asKey(k, `cache key ${kid}`));
    if (!this.#keys.has(currentKid)) throw new Error(`currentKid ${currentKid} is not one of the keys`);
    this.#current = currentKid;
    this.#index = asKey(indexKey, 'the index key');
    installRedaction(this, 'StaticCacheKeyProvider');
  }

  current(): CacheKey {
    return { kid: this.#current, key: this.#keys.get(this.#current)! };
  }

  byId(kid: string): Uint8Array | undefined {
    return this.#keys.get(kid);
  }

  indexKey(): Uint8Array {
    return this.#index;
  }

  /** Fills every key this provider copied with zeros (best effort). */
  destroy(): void {
    for (const k of this.#keys.values()) k.fill(0);
    this.#index.fill(0);
  }
}

/**
 * Calls a key provider's method. Whatever it throws or rejects with becomes a
 * {@link CacheKeyUnavailableError}: the caller propagates it and deletes nothing.
 */
export async function askProvider<T>(call: () => T | Promise<T>): Promise<T> {
  try {
    return await call();
  } catch {
    throw new CacheKeyUnavailableError();
  }
}

/** The slot key for `value`: HMAC-SHA-256 under `indexKey`, or SHA-256 when there is none. */
export function slotKeyWith(indexKey: Uint8Array | undefined, value: string): string {
  return indexKey
    ? createHmac('sha256', indexKey).update(value, 'utf8').digest('base64url')
    : createHash('sha256').update(value, 'utf8').digest('base64url');
}

function lengthPrefixed(parts: string[]): Buffer {
  const out: Buffer[] = [];
  for (const p of parts) {
    const b = Buffer.from(p, 'utf8');
    const len = Buffer.alloc(4);
    len.writeUInt32BE(b.length);
    out.push(len, b);
  }
  return Buffer.concat(out);
}

/** The additional authenticated data of an entry: the label, the store's namespace, the hashed slot key, the kid. */
export function aadFor(namespace: string, slot: string, kid: string): Buffer {
  return lengthPrefixed([AAD_LABEL, namespace, slot, kid]);
}

/** Seals `plaintext` under `key` for one slot of one store. */
export function seal(key: CacheKey, namespace: string, slot: string, plaintext: Uint8Array): Envelope {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key.key, nonce);
  cipher.setAAD(aadFor(namespace, slot, key.kid));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return { v: 1, kid: key.kid, nonce: nonce.toString('base64url'), ct: ct.toString('base64url') };
}

/**
 * Base64url without padding, decoded strictly: only `A-Z a-z 0-9 - _`, and the bytes must encode back
 * to the same text. Node's decoder skips anything else, so a changed character could otherwise decode to
 * the same bytes. Undefined for anything else, which makes the envelope malformed.
 */
export function strictBase64url(text: string): Buffer | undefined {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) return undefined;
  const bytes = Buffer.from(text, 'base64url');
  return bytes.toString('base64url') === text ? bytes : undefined;
}

/** Whether `value` has an envelope's shape. A legacy plaintext entry does not. */
export function isEnvelope(value: unknown): value is Envelope {
  const e = value as Envelope;
  return !!e && typeof e === 'object' && e.v === 1 && typeof e.kid === 'string' && typeof e.nonce === 'string' && typeof e.ct === 'string';
}

/**
 * Opens an envelope with `key` (looked up by its kid). Undefined when it does not authenticate: a wrong
 * key, a kid no longer held, a different slot or store, or bytes that were changed. Never throws.
 */
export function openWith(key: Uint8Array | undefined, namespace: string, slot: string, env: Envelope): Buffer | undefined {
  if (!key) return undefined;
  try {
    const nonce = strictBase64url(env.nonce);
    const all = strictBase64url(env.ct);
    if (!nonce || !all || nonce.length !== 12 || all.length < 16) return undefined;
    const decipher = createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAAD(aadFor(namespace, slot, env.kid));
    decipher.setAuthTag(all.subarray(all.length - 16));
    return Buffer.concat([decipher.update(all.subarray(0, all.length - 16)), decipher.final()]);
  } catch {
    return undefined;
  }
}

/** One minute: `lastUsedAt` is written back no more often than this. */
export const LAST_USED_RESOLUTION_MS = 60_000;
/** The default idle timeout: off. Set one (for example 24 h) with `idleTimeout`. */
export const DEFAULT_IDLE_TIMEOUT_MS = 0;
/** The default absolute lifetime: 30 days. */
export const DEFAULT_ABSOLUTE_LIFETIME_MS = 30 * 24 * 3600_000;

/** Lifetimes checked at every read. `0` turns one off. */
export interface CacheLifetimes {
  /** Milliseconds since the entry was last used; `0` = off. The session index's default is off. */
  idleTimeout?: number;
  /** Milliseconds since the entry was created. Default 30 days; `0` = off. */
  absoluteLifetime?: number;
}

export function lifetimesOf(o: CacheLifetimes = {}, defaults: Required<CacheLifetimes> = { idleTimeout: DEFAULT_IDLE_TIMEOUT_MS, absoluteLifetime: DEFAULT_ABSOLUTE_LIFETIME_MS }): Required<CacheLifetimes> {
  const one = (v: number | undefined, d: number, name: string): number => {
    if (v === undefined) return d;
    if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) throw new Error(`${name} must be a number of milliseconds, 0 or more`);
    return v;
  };
  return {
    idleTimeout: one(o.idleTimeout, defaults.idleTimeout, 'idleTimeout'),
    absoluteLifetime: one(o.absoluteLifetime, defaults.absoluteLifetime, 'absoluteLifetime'),
  };
}

/** Whether an entry created at `createdAt` and last used at `lastUsedAt` is past either lifetime at `now`. */
export function pastLifetime(l: Required<CacheLifetimes>, createdAt: number, lastUsedAt: number, now: number): boolean {
  if (l.absoluteLifetime > 0 && now - createdAt >= l.absoluteLifetime) return true;
  if (l.idleTimeout > 0 && now - lastUsedAt >= l.idleTimeout) return true;
  return false;
}
