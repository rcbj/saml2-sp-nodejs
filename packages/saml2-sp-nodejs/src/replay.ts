// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import { askProvider, slotKeyWith, type CacheKeyProvider } from './cache.ts';

/**
 * Remembers which assertions have been accepted, so none is accepted twice (SAML Profiles 4.1.4.5).
 * Give the service provider one shared by every process when the application runs more than one.
 */
export interface ReplayCache {
  /**
   * Records `id` as used until `expiresAt`, and answers whether it had ALREADY been recorded. Must be
   * atomic: two concurrent calls with one id must not both answer false.
   */
  checkAndRecord(id: string, expiresAt: Date): boolean | Promise<boolean>;
}

/**
 * What the service provider hands its replay cache: never the assertion ID itself, but its slot key.
 * Without a `cacheKeyProvider` that is SHA-256 of the ID. With one there are two slots per assertion,
 * SHA-256 and HMAC-SHA-256 under the provider's index key, and an assertion is a replay if either was
 * recorded. The SHA-256 slot is recorded first and needs no key, so a provider that throws or rejects
 * still leaves the assertion recorded: the check then fails closed with a
 * {@link CacheKeyUnavailableError}, and the same assertion is refused as a replay once the provider
 * recovers. Every process sharing a replay cache must share the provider too (or none). An entry holds
 * nothing but an expiry, so there is nothing to encrypt.
 *
 * With `legacyRawKeys` the id is ALSO checked and recorded as it is, after the hashed slots, which is
 * how an application replay cache shared with processes of an earlier version is keyed: a replay is
 * caught whichever version saw the assertion first.
 */
export class HashedReplayCache implements ReplayCache {
  readonly #inner: ReplayCache;
  readonly #keys: CacheKeyProvider | undefined;
  readonly #legacy: boolean;

  constructor(inner: ReplayCache, cacheKeyProvider?: CacheKeyProvider, options: { legacyRawKeys?: boolean } = {}) {
    this.#inner = inner;
    this.#keys = cacheKeyProvider;
    this.#legacy = options.legacyRawKeys === true;
  }

  checkAndRecord(id: string, expiresAt: Date): boolean | Promise<boolean> {
    const plain = slotKeyWith(undefined, id);
    const keys = this.#keys;
    if (!keys && !this.#legacy) return this.#inner.checkAndRecord(plain, expiresAt);
    return (async () => {
      // The SHA-256 slot first: it needs no key, so a provider that fails leaves the assertion recorded.
      if (await this.#inner.checkAndRecord(plain, expiresAt)) return true;
      if (keys) {
        const ik = await askProvider(() => keys.indexKey());
        // Recorded under both; a replay recorded only under the keyed slot (an older process) still counts.
        if (await this.#inner.checkAndRecord(slotKeyWith(ik, id), expiresAt)) return true;
      }
      return this.#legacy ? await this.#inner.checkAndRecord(id, expiresAt) : false;
    })();
  }
}

/**
 * The default: one process's memory, at most `max` live entries. Expired entries are dropped as new ones
 * arrive, and when every slot holds a live assertion the next one is REFUSED rather than forgetting one
 * that could still be replayed.
 */
export class MemoryReplayCache implements ReplayCache {
  readonly #entries = new Map<string, number>();
  readonly #max: number;

  constructor(max = 10_000) {
    this.#max = max;
  }

  checkAndRecord(id: string, expiresAt: Date): boolean {
    const now = Date.now();
    const until = this.#entries.get(id);
    if (until !== undefined && until > now) return true;
    if (this.#entries.size >= this.#max) {
      for (const [k, v] of this.#entries) if (v <= now) this.#entries.delete(k);
      if (this.#entries.size >= this.#max) {
        throw new Error(`the replay cache holds ${this.#max} live assertions and cannot record another`);
      }
    }
    this.#entries.set(id, expiresAt.getTime());
    return false;
  }
}
