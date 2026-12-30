# The service provider's own state: session index and replay cache

A SAML service provider holds no tokens. What this library keeps is two stores: the **Shared Signals session index**, which maps a person, an email address and an identity provider session (the assertion's `SessionIndex`) to the application's own session ids, and the **replay cache**, which remembers each accepted assertion until it could no longer be presented. The application's own session store (express-session, a database) is the application's, and is not changed here.

Both stores work with nothing configured and need no external service, account, key-management service or shared store. A key provider for a shared store is the only opt-in.

## Defaults

| Feature | Default | Option |
|---|---|---|
| Entries of the in-memory session index encrypted (AES-256-GCM, a random 32-byte key made when the index is built, held only in memory, never exported or logged) | **on** | none needed |
| Slot keys: no store is keyed by a raw value. The session id, person, email, IdP session and assertion ID are each HMAC-SHA-256 under an index key, or SHA-256 without one | **on** | none needed |
| `idleTimeout`: a tracked session unused this long is gone | **off**, so a revocation always finds a session the application never touches | `idleTimeout` (milliseconds), `0` = off |
| `absoluteLifetime`: a tracked session older than this is gone | **30 days** | `absoluteLifetime` (milliseconds), `0` = off |
| Compare-and-set on every write of the built-in stores; `lastUsedAt` written back at most once a minute | **on** | none needed |
| Revocation on CAEP and RISC events | on **when the application has configured a `SignalsReceiver`**, for the same five event types as before; with no receiver nothing changes | `endOn` |
| Ending sessions also on `credential-change`, `token-claims-change`, `identifier-changed` | **off** | `endOn: EXTENDED_ENDING_EVENTS` |
| Redaction of key providers, indexes, stores and the resolved configuration's private keys in `util.inspect`, `JSON.stringify` and `String()` (the configuration's members stay enumerable, so `{ ...config }` is as before) | **on** | none needed |
| Redelivery of a SET whose sessions could not be removed: unacknowledged for 15 minutes, then refused and kept on a retry list in memory | **on** | `retryWindowMs`, `retryListSize` (10,000), `retryBudget` (100), `retryBudgetMs` (2000), `failureTrackSize` (10,000) |
| An event on the retry list is dropped unapplied at its retry deadline: first failure + `retryWindowMs` + `absoluteLifetime` (30 days when off) + 60 s | **on** | `absoluteLifetime` |
| An event applied from the retry list ends only sessions created by the SET's `iat` plus a clock-skew tolerance | **60 seconds** | `retryClockSkewMs`, `0` = none |
| Encrypted entries in a shared store (`StoreSessionIndex`) | **off**: entries are stored as fields, keys still hashed, one warning | `cacheKeyProvider` |
| A shared replay cache also read and written under the earlier raw key, for a rolling upgrade | **on** | `legacyReplayKeys: false` on `ServiceProvider` |
| Replay-cache slot keys under a shared HMAC key | **off**: SHA-256 of the assertion ID, which needs nothing shared | `cacheKeyProvider` on `ServiceProvider` |

## The session index

`SignalsReceiver` uses a `MemorySessionIndex` unless it is given a `sessionIndex`:

```ts
const signals = new SignalsReceiver({
  transmitter, tls, onEndSessions,
  idleTimeout: 8 * 3600_000,        // default 0 = off
  absoluteLifetime: 7 * 86_400_000, // default 30 days; 0 = off
});
```

- **Lifetimes are checked at every read.** No timer runs. A session past its `expiresAt`, its absolute lifetime or (when set) its idle timeout is deleted at whichever read finds it, and is no session: `contains()` answers false and a lookup does not name it. `contains()` is what counts as use: it writes `lastUsedAt` back at most once a minute. There is no idle timeout by default because only `contains()` counts as use: an application that never calls it would otherwise lose revocation for every session left alone for a day. Keep the application's own session lifetime within `absoluteLifetime`.
- **The bound is kept at the insert**: `new MemorySessionIndex(max)` (default 100,000). When it is full, sessions past their deadline go first, then the oldest live one, and nothing is decrypted to decide: each slot keeps its deadline (a time) and the names of the sets it is in (HMACs) beside its envelope. A sweep for expired sessions runs only once the earliest deadline has passed. A live session that has to go can no longer be found by a revocation, so pass `onEvict: (localId) => …` to end it in the application's session store too (that one entry is then opened to read its local id); without `onEvict`, `contains()` and `decideSession()` answer false for it.
- **The key belongs to the index**, not to a receiver or a service provider: everything given the same `MemorySessionIndex` reads the same sessions.
- **`destroy()`** forgets every session and fills the index's keys with zeros.

### Several processes: `StoreSessionIndex`

For an application with several processes, give each one a `StoreSessionIndex` over one shared `SessionStore` (a database table, Redis), and the same `cacheKeyProvider`:

```ts
import { StaticCacheKeyProvider, StoreSessionIndex } from 'saml2-sp-nodejs';

const cacheKeyProvider = new StaticCacheKeyProvider(
  { '2027-01': process.env.CACHE_KEY_2027_01!, '2026-12': process.env.CACHE_KEY_2026_12! }, // 32 bytes, base64url
  '2027-01',                       // new entries are written under this kid
  process.env.CACHE_INDEX_KEY!,    // 32 bytes, base64url; never rotate it while entries must stay findable
);
const sessionIndex = new StoreSessionIndex({ store: myRedisStore, cacheKeyProvider });
const signals = new SignalsReceiver({ transmitter, tls, onEndSessions, sessionIndex });
```

A `SessionStore` has `get`, `set`, `delete`, `addMember`, `removeMember`, `members` and, optionally, `compareAndSet(slot, expectedVersion, next)`: replace the slot only if its version is still `expectedVersion` (`undefined` meaning empty), and delete it when `next` is undefined. Every key handed to the store is already a slot key. Each entry carries a version `<generation>.<count>`: a slot written while empty gets a fresh random 128-bit generation, and each later write counts up within it, so a writer that read a version before a sign-out and a new sign-in can never compare-and-set over the new entry. **Without `compareAndSet` the index falls back to get-check-set**, which can lose an update made by another process at the same moment; implement it (a Lua script, a conditional `UPDATE … WHERE version = ?`) for a store that several processes write. `MemorySessionStore` is the shape, in one process's memory.

- **Without a `cacheKeyProvider`** the entries are stored as their fields with `v: 0`, the keys are SHA-256, and one warning names `cacheKeyProvider`.
- **With one**, every entry is an envelope `{ v: 1, kid, nonce, ct }`: AES-256-GCM, a fresh 12-byte nonce per write, the 16-byte tag at the end of `ct`, all base64url. The authenticated data is the 4-byte big-endian length and bytes of each of `iya-token-cache/v1`, the namespace (`saml2-sp/session-index`, or `namespace`), the slot key and the kid. An entry whose tag does not authenticate (another key under the same kid, a copy moved to another slot, changed bytes) or that is malformed (a plaintext entry included) is deleted and is no session; nothing is thrown at the application. Base64url is decoded strictly: only `A-Z a-z 0-9 - _`, no padding, and the bytes must encode back to the same text, or the envelope is malformed. An entry under a kid the provider does not hold is **kept**, because during a rolling rotation another process may already hold that key: `containsAsync()` answers false, while a lookup (`byPerson`, `byEmail`, `byIdpSession`) and `takeAsync()` reject with `CacheKeyUnavailableError` rather than answer "no sessions". A provider that throws or rejects (a key-management outage), from `current()`, `byId()` or `indexKey()`, makes that read or write reject with **`CacheKeyUnavailableError`** (a `SamlError` with code `cache_key_unavailable`) and deletes nothing. Its message is fixed and carries nothing from the provider, and the provider's error is not attached. The same call succeeds once the provider recovers. A `remove()` or `takeAsync()` that loses every compare-and-set attempt rejects rather than return quietly.
- **Rotation**: entries are written under `current()` and read by their own kid. Keep a retired kid in the provider until the entries written under it have expired.
- **A key-management service**: any object with `current()`, `byId(kid)` and `indexKey()` will do, and each may return a promise. The library has no dependency on any such service.

An application's own `SessionIndex` (the interface with `add`, `remove`, `byPerson`, `byEmail`, `byIdpSession`, and the synchronous `contains` and `take`) still works, and keeps its entries as it always has. `MemorySessionIndex.contains()` and `take()` stay synchronous. `StoreSessionIndex` has `containsAsync()` and `takeAsync()` instead, and no synchronous `contains` or `take`, so no caller can take a pending promise for a live session. `decideSession()` and the receiver use the async ones when an index has them. The receiver logs one warning that a `StoreSessionIndex` with a `cacheKeyProvider` keeps them encrypted.

## Revocation on Shared Signals

**A SET is acknowledged only once it has been applied.** For each event the receiver first removes the sessions it names from the index, then calls `onEndSessions` with them. If a lookup or a removal fails (a store error, `CacheKeyUnavailableError`, a row under a kid this process does not hold), the receiver neither acknowledges the SET nor reports it in `setErrs` (which a transmitter drops), so it is delivered again, and a process that can apply it will. That lasts `retryWindowMs` (default 15 minutes) from the first failure, however many times it is delivered. After it, the SET is reported in `setErrs` and its events go on a retry list in memory (`retryListSize`, default 10,000; when it is full the oldest is dropped, and that is logged). The list is applied again at the start of every later poll, at most `retryBudget` events (default 100) and `retryBudgetMs` (default 2 seconds) per poll; each SET tried moves to the back, so the next poll goes on after it, and running out of the budget is logged once. An event leaves the list once applied. The receiver remembers the first failures of `failureTrackSize` SETs (default 10,000); a SET it had to forget is past the window when it fails again, so it is refused and retry-listed at once rather than given a new window. So is a SET whose `iat` is older than `retryWindowMs` by the receiver's clock, the first time it fails. An event applied from the list removes only sessions created at or before the SET's `iat` plus `retryClockSkewMs` (default 60 seconds; `0` = none; `iat` is whole seconds, so a session's creation time is rounded down to whole seconds before the comparison), so a later sign-in is not ended by an old event. The tolerance is there because the transmitter's and the application's clocks can differ, and signing a re-sign-in out once more is the safer error than missing a revocation. Each SET refused this way is logged once, with fixed text. `retryListLength` says how many events are waiting, and `now` replaces the clock.

**A partial removal is still reported.** When one removal fails after others succeeded, `onEndSessions` is first called with the sessions already removed (they have left the index, so a redelivery would not find them), and then the SET goes the redelivery way above. A lookup in a `StoreSessionIndex` goes on past an entry it cannot read (an unknown kid, a key provider that is down): it removes every entry that does open, and fails once at the end with `CacheKeyUnavailableError`, whose `readable` lists the sessions it could read. An event on the retry list is bounded by the earlier of the SET's `iat` and the time the SET first failed, so a skewed or missing `iat` cannot widen what a late re-apply ends.

**Entries this process cannot read, under a person.** Within the bound, such an entry is never deleted: the removal fails (after reporting the sessions it did remove), the SET is not acknowledged, and it is delivered again. When the event first fails, the receiver records the slot key and the sign-in marker of each entry it could not read. Past the bound, the retry deletes only those captured entries, and only while they still carry the same marker, by compare-and-set; an entry of a newer sign-in (a new marker, or a slot not captured) is kept and does not hold the event back, and readable entries follow the cut-off above. When the person's list could not be read at the first failure, nothing is captured and the event stays on the retry list; the first listing a later delivery or retry reads becomes the capture, and the rule above applies from the next retry. An event also leaves the retry list, unapplied, at its **retry deadline**: its first failure plus `retryWindowMs`, plus the sessions' `absoluteLifetime` (default 30 days; 30 days when it is off), plus 60 seconds. Every poll drops the items past their deadline before applying the rest, and logs one fixed line when it drops any. With your own `sessionIndex`, the receiver does not read its lifetime; set the receiver's `absoluteLifetime` to the index's, or events may leave the retry list before the sessions they name expire. The list's bound (`retryListSize`, oldest dropped and logged) stays as well. The marker is the generation part of a `StoreSessionIndex` row's version: every sign-in (`add`) writes a fresh one, a touch or a re-seal keeps it, and it is read from the row's clear metadata without decrypting. A version with no generation part is its own marker, so any later write makes it count as changed and keeps it.

**A sign-out never fails on a key problem.** `untrack()` of a session whose row this process cannot open (a kid it does not hold, a key provider that failed) deletes the row by its version without decrypting it, and sends no Remove Subject for it. `StoreSessionIndex.remove()` asks the provider for keys only after the row is deleted, to unlink its memberships; if that fails, the failure is ignored and a later lookup prunes them. If the index key itself is unavailable at sign-out, the slot cannot be named: `untrack()` still resolves, logs one fixed warning, and the entry expires with its lifetime. In every case nothing is sent for the session, since nothing in it can be read. A session whose age cannot be read when an event is applied again from the retry list is counted as covered by it.

**A failing `onEndSessions` is the application's.** The sessions are already out of the index by then, so the receiver logs it once, with fixed text, and acknowledges the SET. Only a SET that fails verification is reported. A redelivery of a SET already applied is acknowledged and not applied again (the receiver remembers the last 10,000 jtis). Only CAEP `session-revoked` is narrowed by the IdP session a complex subject names; every other event names all of the person's sessions. A bare opaque subject (`{ format: 'opaque', id }`), and a complex subject whose `user` is opaque, is the subject identifier: it names the person, never a session. The email address a session is tracked under is the one the identity provider asserts in its assertion's mail attribute, taken as asserted. An account-wide event whose subject names only an IdP session ends every session of each person who owns one of that session's local sessions, and only that session's own when no owner is known.

With a receiver configured, these events end the sessions they name, through the index, so every process sharing it sees the removal. The default list, `DEFAULT_ENDING_EVENTS`, is unchanged:

| Event | Ends | Default |
|---|---|---|
| CAEP `session-revoked` | the local sessions started from the IdP session it names; every session of the person when it names no session | on |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | every session of the person | on |
| CAEP `credential-change` | every session of the person (they sign in again) | opt-in |
| CAEP `token-claims-change` | every session of the person (the next sign-in carries the new claims) | opt-in |
| RISC `identifier-changed` | every session tracked under the old identifier | opt-in |

The opt-in three are in `EXTENDED_ENDING_EVENTS`:

```ts
const signals = new SignalsReceiver({
  transmitter, tls, onEndSessions,
  endOn: EXTENDED_ENDING_EVENTS,
  eventsRequested: [...DEFAULT_EVENTS_REQUESTED, EVENT.identifierChanged],
});
```

See [Handling CAEP and RISC events](signals.md) for each type.

## The replay cache

`ServiceProvider` hands its replay cache (the default `MemoryReplayCache`, or the application's `replayCache`) the slot key of `"<IdP entityID> <assertion ID>"`, never the ID itself: SHA-256 of it. With a `cacheKeyProvider` each assertion is recorded under two slots, first SHA-256 and then HMAC-SHA-256 under the provider's index key, and it is a replay if either was already recorded, so a `MemoryReplayCache` holds half as many assertions.

**The replay check fails closed.** If the provider throws or rejects, the SHA-256 slot has already been recorded, `acs()` rejects with `CacheKeyUnavailableError`, and the assertion is not accepted. Once the provider recovers, the same assertion is refused as a replay. A replay of an assertion already accepted is refused even while the provider is down, because the keyless slot answers first. An entry holds only an expiry, so there is nothing to encrypt. `MemoryReplayCache` keeps its bound at the insert: when every slot holds a live assertion it refuses the next one rather than forget one that could still be replayed.

```ts
const sp = await ServiceProvider.fromFile('saml.json', {}, { replayCache: myRedisReplayCache, cacheKeyProvider });
```

Every process sharing a replay cache must use the same `cacheKeyProvider`, or none.

**`legacyReplayKeys`** (default on): an application `replayCache` is also checked and recorded under `"<IdP entityID> <assertion ID>"` as it is, after the hashed slots, which is how processes of earlier versions key it. A replay is then caught during a rolling upgrade whichever process saw the assertion first. Set it `false` once every process sharing the cache runs this version, and the cache holds hashes only. The default `MemoryReplayCache` is never shared, and ignores it.

## Upgrading

A persistent shared `sessionIndex` of the application's own is unaffected (it is the application's). A shared replay cache is read under the earlier keys too while `legacyReplayKeys` is on (the default), so processes can be upgraded one at a time; turn it off once all of them are.

## Wiping and dumps

JavaScript cannot reliably wipe memory: strings are immutable and the garbage collector may copy anything. `RandomCacheKeyProvider.destroy()`, `StaticCacheKeyProvider.destroy()` and `MemorySessionIndex.destroy()` fill the key Buffers they own with zeros, as a best effort. The library changes nothing about the host process. An application that wants no core dumps sets that up itself, for example `ulimit -c 0` in the service's start script or `LimitCORE=0` in its systemd unit.
