// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import { slotKeyWith, type CacheKeyProvider } from './cache.ts';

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
 * What the service provider hands its replay cache: never the assertion ID itself, but its slot key,
 * HMAC-SHA-256 under the `cacheKeyProvider`'s index key, or SHA-256 when there is none. Every process
 * sharing a replay cache must therefore share the provider too (or none). The entry holds nothing else
 * but an expiry, so there is nothing to encrypt.
 */
export class HashedReplayCache implements ReplayCache {
  readonly #inner: ReplayCache;
  readonly #keys: CacheKeyProvider | undefined;

  constructor(inner: ReplayCache, cacheKeyProvider?: CacheKeyProvider) {
    this.#inner = inner;
    this.#keys = cacheKeyProvider;
  }

  checkAndRecord(id: string, expiresAt: Date): boolean | Promise<boolean> {
    if (!this.#keys) return this.#inner.checkAndRecord(slotKeyWith(undefined, id), expiresAt);
    const ik = this.#keys.indexKey();
    return ik instanceof Promise
      ? ik.then((k) => this.#inner.checkAndRecord(slotKeyWith(k, id), expiresAt))
      : this.#inner.checkAndRecord(slotKeyWith(ik, id), expiresAt);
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
