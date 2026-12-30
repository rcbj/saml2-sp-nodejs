# saml2-sp-nodejs

A **SAML 2.0 service provider** for server-side Node.js applications: signed AuthnRequests, and Responses received on **HTTP-POST**, **HTTP-Redirect** or **HTTP-Artifact**, validated strictly, with encrypted assertions decrypted. Written in TypeScript, usable from JavaScript (ESM, or `require()` on Node 24.22.1+). Runtime dependencies: [`xml-crypto`](https://github.com/node-saml/xml-crypto), [`xml-encryption`](https://github.com/auth0/node-xml-encryption), [`jose`](https://github.com/panva/jose), [`@xmldom/xmldom`](https://github.com/xmldom/xmldom), and, optionally, [`iya-pep`](https://github.com/rcbj/iya-pep-nodejs): an optional peer dependency pinned to a commit, which you install to enable the embedded PEP and which is loaded only when a `pep` section is present (without it a `pep` section is refused). The algorithms those libraries do not support yet are `node:crypto` ([Which library does the cryptography](../../docs/algorithms.md#which-library-does-the-cryptography)); everything else is `node:zlib` and `node:https`.

**Documentation:** <https://rcbj.github.io/saml2-sp-nodejs/> (guide, Shared Signals handlers, API reference)

```sh
npm install saml2-sp-nodejs
```

It speaks no web framework. The three calls take and return plain values, so it fits Express, Fastify, Koa or `node:http` alike. See the [server-side guide](docs/guide.md) for a walkthrough.

## Quick look

```ts
import { ServiceProvider, SamlError } from 'saml2-sp-nodejs';

const sp = await ServiceProvider.fromFile('saml.json');

// GET /login: a signed AuthnRequest. Keep request.id with the browser until it comes back.
const request = sp.login({ relayState: '/' });
// request.binding === 'redirect' → redirect to request.url
// request.binding === 'post'     → send request.html (a form that posts itself)

// GET|POST /saml/acs: whichever binding the Response came on.
try {
  const who = await sp.acs({ method: req.method, url: req.url, body }, { requestId });
  // who.nameId, who.attributes, who.sessionIndex, who.encrypted, ...
} catch (err) {
  if (err instanceof SamlError) console.warn(err.code, err.message);
}

// GET /saml/metadata: this service provider's metadata, for the identity provider.
res.end(sp.metadata());
```

From JavaScript it is the same without the types:

```js
const { ServiceProvider } = await import('saml2-sp-nodejs');   // or require('saml2-sp-nodejs') on Node 24.22.1+
```

## The configuration

```json
{
  "entityId": "https://app.example.com/saml/metadata",
  "acsUrl": "https://app.example.com/saml/acs",
  "privateKey": "keys/sp.key",
  "certificate": "keys/sp.crt",
  "idpMetadata": "keys/idp-metadata.xml"
}
```

| Setting | Default | |
|---|---|---|
| `entityId` | required | This service provider's entityID. |
| `acsUrl` | required | The assertion consumer service, where the browser comes back. |
| `privateKey`, `certificate` | required | The key every request is signed with, and its certificate: RSA (2048 bits or more), EC P-256/P-384/P-521, ML-DSA-44/65/87, SLH-DSA-SHA2-128s or SLH-DSA-SHAKE-128s (see [Signed by the library](../../docs/algorithms.md#signed-by-the-library)). An RSA key also decrypts unless `decryptionKey` is set. A file path, relative to the configuration file, or the PEM itself. |
| `signatureAlgorithm` | from the key | The XML Signature method, a URI or its name (`rsa-sha384`, `ecdsa-sha512`, `ml-dsa-65`). Must fit the key. |
| `decryptionKey`, `decryptionCertificate` | the RSA `privateKey` | The key encrypted assertions are decrypted with, and its certificate (published as the encryption key): RSA (2048 bits or more), EC P-256/P-384/P-521, or ML-KEM-512/768/1024. Both or neither. iya-sts refuses metadata with an EC encryption key until rcbj/iya-sts#2710. |
| `allowCbcEncryption` | `false` | Decrypt AES-CBC content (unauthenticated) as well as AES-GCM, and advertise it. |
| `signMetadata` | `false` | Sign the metadata with `privateKey`. |
| `idpMetadata` | required | The identity provider's metadata: a file path, an `https` URL (plain `http` only to a loopback host), or the XML. Its entityID, endpoints and signing certificates are read from it. |
| `requestBinding` | `redirect` | The AuthnRequest's binding: `redirect` (query-string signature) or `post` (enveloped signature). |
| `responseBinding` | `post` | The binding the Response is asked for on: `post`, `artifact` or `redirect`. |
| `wantAssertionsSigned` | `true` | Refuse an assertion that is not signed itself, even inside a signed Response. |
| `wantAssertionsEncrypted` | `false` | Refuse an assertion that is not an `EncryptedAssertion`. |
| `idpCa` | — | PEM certificate(s) to trust for TLS to the identity provider (the metadata URL, artifact resolution), in addition to node's own store. |
| `idpEntityId` | — | For metadata that is an aggregate: which identity provider. |
| `nameIdFormat` | — | The `NameIDPolicy` Format to ask for. |
| `clockSkewSeconds` | `60` | How far the two clocks may disagree. |
| `allowUnsolicited` | `false` | Accept a Response no request asked for (identity-provider-initiated sign-in). |
| `signals` | `true` | CAEP and RISC. `"signals": false` turns them off: the service provider still signs in, and the application does not start a receiver or contact a transmitter. |
| `pep` | absent | An embedded PEP. Off unless this object is present. `name` and `assertionKey` are required; `mode` defaults to `local`. [Using the iya-sts Remote PEP](https://rcbj.github.io/saml2-sp-nodejs/remote-pep.html). |
| `ssf.clientCertificate`, `ssf.clientKey` | — | The receiver's TLS client identity. Give both, or neither to present the SP key pair. A PEM or a path relative to the configuration file. The key is PKCS#8. |
| `ssf.addSubjects` | `true` | Queue Add Subject on `track` and Remove Subject when the last local session for that person ends. The application's opaque subject is added too, when the PEP wants policy events, and is never removed. |

`ServiceProvider.create(config, { baseDir })` takes the same members as an object.

## What it checks

Every Response, whichever binding brought it:

- **No DOCTYPE**, and no two elements sharing an ID, which is how a signature is made to point at the wrong element.
- **Signatures against the identity provider's own certificates, from its metadata**, never against a certificate the message carries. The methods, and the key each needs, are under [Signature algorithms](../../docs/algorithms.md#signature-algorithms). A signature must be an enveloped signature of its own parent: one reference, to the parent's ID, with only the enveloped and canonicalization transforms.
- **What was signed is what is read.** Once a signature verifies, the element is parsed from the XML that was signed, never from the document it arrived in, so a forged element placed beside the signed one is not seen.
- **The Response**: Version 2.0, the identity provider as Issuer, `Destination` equal to the ACS (required when the Response is signed), `InResponseTo` one of the requests this browser has outstanding, status `Success` (otherwise a `status` error with the codes).
- **Exactly one assertion**, decrypted if it is encrypted, signed by default.
- **The assertion**: the identity provider as Issuer; a bearer `SubjectConfirmation` whose `Recipient` is the ACS, whose `InResponseTo` matches, which has not expired and has no `NotBefore`; `Conditions` in their time window; this service provider in every `AudienceRestriction`; an `AuthnStatement`, with its `SessionNotOnOrAfter` not passed.
- **Once only**: the assertion's ID is remembered until it could no longer be presented, under a hash of the ID, never the ID itself. The default `MemoryReplayCache` is one process's. Give `ServiceProvider` a shared `replayCache` when the application runs several (and, optionally, a `cacheKeyProvider` for HMAC slot keys; [Session index and replay cache](docs/token-cache.md)).

## The three response bindings

| Binding | What happens at the ACS |
|---|---|
| **HTTP-POST** | The Response arrives in the `SAMLResponse` form field; its signature is inside the XML. |
| **HTTP-Artifact** | The browser brings a `SAMLart`; `acs()` sends a **signed** `ArtifactResolve` over SOAP to the identity provider's `ArtifactResolutionService` (TLS, verified) and validates the Response it gets back. The Response never passes through the browser. |
| **HTTP-Redirect** | The Response arrives DEFLATEd in the query. A query signature is verified over the parameters exactly as they arrived. **The SAML Web Browser SSO profile (Profiles 4.1.2) forbids an identity provider to send a Response this way**, because a signed Response rarely fits in a URL. It is accepted for the identity providers that do; prefer POST or Artifact. |

The AuthnRequest goes on HTTP-Redirect or HTTP-POST. SAML has no artifact binding an identity provider accepts a request on in practice, and **no encrypted AuthnRequest**: a request is signed, and TLS keeps it confidential.

## Signature and encryption algorithms

What this library verifies, what it signs, and what it encrypts or decrypts is in [Signature and encryption algorithms](../../docs/algorithms.md).

## Shared Signals: CAEP and RISC

`SignalsReceiver` makes the application a Shared Signals receiver (OpenID SSF 1.0, poll delivery per RFC 8936). It has **one stream** at the identity provider, carrying CAEP session events and RISC account events about **every person** who uses the application. Each event is turned into the application's own sessions to end.

`ServiceProvider` does not start a receiver. Constructing `SignalsReceiver` is the opt-in; a caller who does that has chosen to receive events. The default is on (`"signals"` omitted or `true`, and the resolved configuration then omits the property, so test `config.signals !== false`). `"signals": false` is how to turn CAEP and RISC off when the identity provider does not implement them: the service provider still signs in, and the application does not start a receiver or contact a transmitter.

```ts
import { EVENT, ServiceProvider, SignalsReceiver } from 'saml2-sp-nodejs';

const sp = await ServiceProvider.fromFile('saml.json');
const signals = new SignalsReceiver({
  transmitter: 'https://idp.example.com',
  // Mutual TLS. Prefer the receiver's own certificate (ssf.clientCertificate / ssf.clientKey).
  // Without that pair, present the SP key pair. No token, no secret.
  tls: { ca: sp.config.idpCa,
         cert: sp.config.ssfClientCertificate ?? sp.config.certificate.toString(),
         key: sp.config.ssfClientKey ?? sp.config.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string },
  onEndSessions: (localIds, event) => { for (const id of localIds) sessionStore.destroy(id); },
});
signals.on(EVENT.credentialChange, (event) => console.log('credential changed:', event.payload.credential_type));
signals.on('*', (event) => console.log(event.type, event.subject));
await signals.start();

// at the ACS, after the session is created:
await signals.track(session.id, who);
// at sign-out:
await signals.untrack(session.id);
```

- **One stream, found or created.** `start()` reads `/.well-known/ssf-configuration`. It reuses the application's poll stream (`GET` on the configuration endpoint lists the caller's streams) or creates one, then polls.
- **Every SET is verified before anything acts on it**: the signature against the transmitter's JWKS (any algorithm under [Signature algorithms](../../docs/algorithms.md#signature-algorithms); the key is chosen by `kid`, never from the token, and must fit the algorithm), `iss`, `aud` (the stream's), `typ` and `jti`. A SET is acknowledged only once handled. One it refuses is reported in `setErrs` and changes nothing. One whose sessions could not be removed from the index is left to be delivered again for `retryWindowMs` (15 minutes), then refused and applied again from memory until its retry deadline ([Revocation on Shared Signals](docs/token-cache.md#revocation-on-shared-signals)). With your own `sessionIndex`, the receiver does not read its lifetime; set the receiver's `absoluteLifetime` to the index's, or events may leave the retry list before the sessions they name expire.
- **Matching events to sessions.** `track()` records three things from the SAML login:
  - the person's subject, read from `subjectAttribute`, which defaults to iya-sts's (and AD FS's) `nameidentifier` claim and holds `urn:uuid:…`;
  - their email address, as the identity provider asserts it (IdP-asserted; it is not verified here);
  - the IdP session, the assertion's `SessionIndex`, which is the session id a CAEP event names.

  A `session-revoked` naming an IdP session ends only the local sessions started from it. An account event (`account-disabled`, `account-purged`, `credential-compromise`, `sessions-revoked`) ends all of the person's local sessions; `endOn: EXTENDED_ENDING_EVENTS` adds `credential-change`, `token-claims-change` and `identifier-changed`. `endOn` changes which types end sessions; every event also goes to the `on(type)` handlers.
- **Handlers, one per event type.** `on(EVENT.x, handler)` for any of CAEP's eight and RISC's fourteen types (`EVENT`, `CAEP_EVENTS`, `RISC_EVENTS`), or `'*'` for all. Handlers run after the SET is verified and before it is acknowledged. One that throws is logged, and the SET is still acknowledged. **[Handling CAEP and RISC events](docs/signals.md)** lists every type, its members, its default and a handler for each.
- **Several processes.** The default `MemorySessionIndex` is one process's memory, its entries encrypted under a random key of its own and keyed by hashes, with `absoluteLifetime` (30 days) and, when set, `idleTimeout` (off by default) checked at the read. Give every process a `StoreSessionIndex` over one shared store (a table, Redis), with a `cacheKeyProvider` to encrypt its entries, and run the receiver in one of them, so an event ends sessions wherever they were created. **[Session index and replay cache](docs/token-cache.md)** lists every option and default.
- **Authentication.** Use `tls.cert`/`tls.key` (mutual TLS), or `headers()` to supply an `authorization` header for a transmitter that wants a token.

## Concurrency: what may be shared

A web application serves many people at once. On Node that means many requests interleaving at every `await` on one thread (and, with `worker_threads` or a cluster, several of those). This is the contract:

| Object | Share it? |
|---|---|
| `ServiceProvider` | **Yes: one per application**, built once before the server listens, used by every request. Its configuration is fixed when it is built; a metadata refresh replaces the identity provider's description in one assignment. |
| `MemoryReplayCache` (the default) | Yes. `checkAndRecord` runs with no `await` inside, so two callbacks with one assertion can never both be accepted. It is one process's memory: with several processes, give every one the same `ReplayCache`, whose `checkAndRecord` must be atomic (an `INSERT` on a unique key, Redis `SET NX`). |
| `request.id` from `login()` | **No: per browser.** Keep it with that browser (a sealed cookie, a session row), never in a process-wide variable, and pass it back as `requestId` at the ACS. The library checks the Response answers one of them; mark each one answered once, so a second Response to the same request is refused. |
| `SamlLogin` | No: one person's sign-in. It belongs in that person's session. |
| `MemorySessionIndex` | Yes, within one process. Concurrent `add`, `remove`, `take` and lookups are safe; several processes need one shared `SessionIndex`. |
| `SignalsReceiver` | Yes: **one per application**, in one process. `start()` is re-entrant (concurrent calls share one start, and a running receiver is not started twice). `stop()` ends the poll loop even while a poll is in flight, and wins over a `start()` still in progress. `pollOnce()` joins a poll in flight. `track()` and `untrack()` may run concurrently: Remove Subject asks the session index again when it is sent, so a sign-out racing a new sign-in of the same person never unsubscribes someone who is still signed in. Its coordination is per process; run it in one process and give every process the same `sessionIndex`. |
| `sp.pep()` (the embedded PEP) | Yes: `decide` is safe from concurrent requests, each with its own subject. |

None of these objects may be passed between `worker_threads`: build one in each worker that needs it.

The test suite holds this: `test/concurrency.test.ts` (many sign-ins at once, one Response accepted once, the stores under concurrent use, the receiver's start, stop and subjects), and the demo's `demo/test/concurrency.test.ts` (many browsers at once through the demo).

## Errors

Every failure is a `SamlError` with a `code`: `config`, `metadata`, `binding`, `xml`, `signature`, `status`, `validation`, `replay`, `artifact`, `decryption` or `ssf` (the Shared Signals transmitter or stream). A `status` error carries the identity provider's `status` (`code`, `subCode`, `message`). Log the message; tell the person only that sign-in failed.

## The command line

```sh
npx saml2-sp-nodejs generate-keys --config saml.json   # a new RSA key and a self-signed certificate
npx saml2-sp-nodejs metadata --config saml.json --out sp-metadata.xml
```

`generate-keys` writes where the configuration's `privateKey` and `certificate` point (or `--key`/`--cert`), refuses to replace them without `--force`, and takes `--cn`, `--days` (1095) and `--bits` (3072). The certificate only carries the public key in metadata, so self-signed is the norm. After a new key, give the identity provider the new metadata.

## API

| | |
|---|---|
| `ServiceProvider.fromFile(path, overrides?, options?)` | Read a JSON configuration (paths relative to it) and load the IdP metadata. |
| `ServiceProvider.create(config, { baseDir?, replayCache?, cacheKeyProvider? })` | The same from an object. |
| `sp.login({ relayState?, forceAuthn?, isPassive?, subjectHint?, subjectHintFormat?, requestBinding?, responseBinding?, nonce? })` | A signed AuthnRequest: `{ id, binding, responseBinding, url, xml }`, plus `fields` and `html` for POST. `nonce` puts a CSP nonce on the auto-submit script. |
| `sp.acs({ method, url, body? }, { requestId? })` | Validate the Response; resolves to a `SamlLogin`. `body` is the raw form text or a parsed object. |
| `sp.metadata()` | This service provider's metadata. |
| `sp.refreshMetadata()` | Read the IdP metadata again (a key rollover). |
| `await sp.decide(login, access)` | One access for a validated sign-in. 200 only for a Permit; a Deny and Unavailable are 403. Does not throw. |
| `await sp.decideSession(sessions, localId, login, access)` | The same, after the session index. An untracked or expired session is a Deny and the engine is not asked. |
| `sp.pep()` | The embedded PEP, once a `pep` section has been started. |
| `usernameOf(login)` | The username attribute, else undefined. The PEP's subject id uses it, then the NameID. |
| `sp.idp`, `sp.config` | What was read. |
| `MemoryReplayCache`, `ReplayCache` | The default replay cache, and the interface for a shared one (`checkAndRecord(id, expiresAt)`). |
| `postFormHtml(action, fields, { nonce? })` | The auto-posting form page. |
| `SamlError` | Every failure. |

`SamlLogin`: `nameId`, `nameIdFormat`, `nameQualifier`, `spNameQualifier`, `sessionIndex`, `sessionNotOnOrAfter`, `authnInstant`, `authnContextClassRef`, `attributes` (Name → values), `attributeFriendlyNames`, `issuer`, `inResponseTo`, `relayState`, `binding`, `encrypted`, `responseId`, `assertionId`.

## License

MIT © 2026 Iya CyberSecurity Solutions, LLC. See [LICENSE](LICENSE).
