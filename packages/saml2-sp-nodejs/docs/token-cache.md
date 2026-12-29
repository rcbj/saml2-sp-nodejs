# The service provider's own state: session index and replay cache

A SAML service provider holds no tokens. What this library keeps is two stores: the **Shared Signals session index**, which maps a person, an email address and an identity provider session (the assertion's `SessionIndex`) to the application's own session ids, and the **replay cache**, which remembers each accepted assertion until it could no longer be presented. The application's own session store (express-session, a database) is the application's, and is not changed here.

Both stores work with nothing configured and need no external service, account, key-management service or shared store. A key provider for a shared store is the only opt-in.

## Defaults

| Feature | Default | Option |
|---|---|---|
| Entries of the in-memory session index encrypted (AES-256-GCM, a random 32-byte key made when the index is built, held only in memory, never exported or logged) | **on** | none needed |
| Slot keys: no store is keyed by a raw value. The session id, person, email, IdP session and assertion ID are each HMAC-SHA-256 under an index key, or SHA-256 without one | **on** | none needed |
| `idleTimeout`: a tracked session unused this long is gone | **24 hours** | `idleTimeout` (milliseconds), `0` = off |
| `absoluteLifetime`: a tracked session older than this is gone | **30 days** | `absoluteLifetime` (milliseconds), `0` = off |
| Compare-and-set on every write of the built-in stores; `lastUsedAt` written back at most once a minute | **on** | none needed |
| Revocation on CAEP and RISC events | on **when the application has configured a `SignalsReceiver`**; with no receiver nothing changes | `endOn` |
| Redaction of key providers, indexes, stores and the resolved configuration's private keys in `util.inspect`, `JSON.stringify` and `String()` | **on** | none needed |
| Encrypted entries in a shared store (`StoreSessionIndex`) | **off**: entries are stored as fields, keys still hashed, one warning | `cacheKeyProvider` |
| Replay-cache slot keys under a shared HMAC key | **off**: SHA-256 of the assertion ID, which needs nothing shared | `cacheKeyProvider` on `ServiceProvider` |

## The session index

`SignalsReceiver` uses a `MemorySessionIndex` unless it is given a `sessionIndex`:

```ts
const signals = new SignalsReceiver({
  transmitter, tls, onEndSessions,
  idleTimeout: 8 * 3600_000,        // default 24 h; 0 = off
  absoluteLifetime: 7 * 86_400_000, // default 30 days; 0 = off
});
```

- **Lifetimes are checked at the read.** No timer runs. `contains()` (and `ServiceProvider.decideSession()`, which calls it) answers false for a session past its `expiresAt`, its idle timeout or its absolute lifetime, and deletes it. `contains()` is what counts as use: it writes `lastUsedAt` back at most once a minute. A revocation lookup still names a session past its lifetimes once, and then forgets it, so the application ends a session that outlived the index rather than missing it.
- **The bound is kept at the insert**: `new MemorySessionIndex(max)` (default 100,000). When it is full, sessions past their lifetimes go first, then the oldest.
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

A `SessionStore` has `get`, `set`, `delete`, `addMember`, `removeMember`, `members` and, optionally, `compareAndSet(slot, expectedVersion, next)`: replace the slot only if its version is still `expectedVersion` (`undefined` meaning empty), and delete it when `next` is undefined. Every key handed to the store is already a slot key. Each entry carries a version that goes up by one on every write. **Without `compareAndSet` the index falls back to get-check-set**, which can lose an update made by another process at the same moment; implement it (a Lua script, a conditional `UPDATE … WHERE version = ?`) for a store that several processes write. `MemorySessionStore` is the shape, in one process's memory.

- **Without a `cacheKeyProvider`** the entries are stored as their fields with `v: 0`, the keys are SHA-256, and one warning names `cacheKeyProvider`.
- **With one**, every entry is an envelope `{ v: 1, kid, nonce, ct }`: AES-256-GCM, a fresh 12-byte nonce per write, the 16-byte tag at the end of `ct`, all base64url. The authenticated data is the 4-byte big-endian length and bytes of each of `iya-token-cache/v1`, the namespace (`saml2-sp/session-index`, or `namespace`), the slot key and the kid. An entry that does not open (another key, a kid no longer held, a copy moved to another slot, a plaintext entry) is deleted and is no session; nothing is thrown at the application.
- **Rotation**: entries are written under `current()` and read by their own kid. Keep a retired kid in the provider until the entries written under it have expired.
- **A key-management service**: any object with `current()`, `byId(kid)` and `indexKey()` will do, and each may return a promise. The library has no dependency on any such service.

An application's own `SessionIndex` (the interface with `add`, `remove`, `byPerson`, `byEmail`, `byIdpSession`) still works, and keeps its entries as it always has. The receiver logs one warning that a `StoreSessionIndex` with a `cacheKeyProvider` keeps them encrypted.

## Revocation on Shared Signals

With a receiver configured, these events end the sessions they name, through the index, so every process sharing it sees the removal (`DEFAULT_ENDING_EVENTS`):

| Event | Ends |
|---|---|
| CAEP `session-revoked` | the local sessions started from the IdP session it names; every session of the person when it names no session |
| CAEP `credential-change` | every session of the person (they sign in again) |
| CAEP `token-claims-change` | every session of the person (the next sign-in carries the new claims) |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | every session of the person |
| RISC `identifier-changed` | every session tracked under the old identifier |

`identifier-changed` is now also in `DEFAULT_EVENTS_REQUESTED`. `endOn` replaces the list. See [Handling CAEP and RISC events](signals.md) for each type.

## The replay cache

`ServiceProvider` hands its replay cache (the default `MemoryReplayCache`, or the application's `replayCache`) the slot key of `"<IdP entityID> <assertion ID>"`, never the ID itself. An entry holds only an expiry, so there is nothing to encrypt. `MemoryReplayCache` keeps its bound at the insert: when every slot holds a live assertion it refuses the next one rather than forget one that could still be replayed.

```ts
const sp = await ServiceProvider.fromFile('saml.json', {}, { replayCache: myRedisReplayCache, cacheKeyProvider });
```

Every process sharing a replay cache must use the same `cacheKeyProvider`, or none.

## Upgrading

The slot keys changed. A persistent shared `sessionIndex` of the application's own is unaffected (it is the application's). A shared replay cache sees new keys: an assertion accepted just before the upgrade, and still within its validity (minutes), is not recognised by a process running the new version. Upgrade every process together, or wait out the assertion lifetime.

## Wiping and dumps

JavaScript cannot reliably wipe memory: strings are immutable and the garbage collector may copy anything. `RandomCacheKeyProvider.destroy()`, `StaticCacheKeyProvider.destroy()` and `MemorySessionIndex.destroy()` fill the key Buffers they own with zeros, as a best effort. The library changes nothing about the host process. An application that wants no core dumps sets that up itself, for example `ulimit -c 0` in the service's start script or `LimitCORE=0` in its systemd unit.
