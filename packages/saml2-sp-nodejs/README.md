# saml2-sp-nodejs

A **SAML 2.0 service provider** for server-side Node.js applications: signed AuthnRequests, and Responses received on **HTTP-POST**, **HTTP-Redirect** or **HTTP-Artifact**, validated strictly, with encrypted assertions decrypted. Written in TypeScript, usable from JavaScript (ESM, or `require()` on Node 24.22.1+). Runtime dependencies: [`xml-crypto`](https://github.com/node-saml/xml-crypto), [`@xmldom/xmldom`](https://github.com/xmldom/xmldom), and, optionally, [`iya-pep`](https://github.com/rcbj/iya-pep-nodejs): an optional peer dependency pinned to a commit, which you install to enable the embedded PEP and which is loaded only when a `pep` section is present (without it a `pep` section is refused). Everything else is `node:crypto`, `node:zlib` and `node:https`.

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
| `privateKey`, `certificate` | required | The RSA key every request is signed with (and encrypted assertions decrypted with), and its certificate. A file path, relative to the configuration file, or the PEM itself. |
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
- **Signatures against the identity provider's own certificates, from its metadata**, never against a certificate the message carries. The methods, and the key each needs, are under [Signature algorithms](#signature-algorithms). A signature must be an enveloped signature of its own parent: one reference, to the parent's ID, with only the enveloped and canonicalization transforms.
- **What was signed is what is read.** Once a signature verifies, the element is parsed from the XML that was signed, never from the document it arrived in, so a forged element placed beside the signed one is not seen.
- **The Response**: Version 2.0, the identity provider as Issuer, `Destination` equal to the ACS (required when the Response is signed), `InResponseTo` one of the requests this browser has outstanding, status `Success` (otherwise a `status` error with the codes).
- **Exactly one assertion**, decrypted if it is encrypted, signed by default.
- **The assertion**: the identity provider as Issuer; a bearer `SubjectConfirmation` whose `Recipient` is the ACS, whose `InResponseTo` matches, which has not expired and has no `NotBefore`; `Conditions` in their time window; this service provider in every `AudienceRestriction`; an `AuthnStatement`, with its `SessionNotOnOrAfter` not passed.
- **Once only**: the assertion's ID is remembered until it could no longer be presented. The default `MemoryReplayCache` is one process's. Give `ServiceProvider` a shared `replayCache` when the application runs several.

## The three response bindings

| Binding | What happens at the ACS |
|---|---|
| **HTTP-POST** | The Response arrives in the `SAMLResponse` form field; its signature is inside the XML. |
| **HTTP-Artifact** | The browser brings a `SAMLart`; `acs()` sends a **signed** `ArtifactResolve` over SOAP to the identity provider's `ArtifactResolutionService` (TLS, verified) and validates the Response it gets back. The Response never passes through the browser. |
| **HTTP-Redirect** | The Response arrives DEFLATEd in the query. A query signature is verified over the parameters exactly as they arrived. **The SAML Web Browser SSO profile (Profiles 4.1.2) forbids an identity provider to send a Response this way**, because a signed Response rarely fits in a URL. It is accepted for the identity providers that do; prefer POST or Artifact. |

The AuthnRequest goes on HTTP-Redirect or HTTP-POST. SAML has no artifact binding an identity provider accepts a request on in practice, and **no encrypted AuthnRequest**: a request is signed, and TLS keeps it confidential.

## Signature algorithms

### Verified

Everything this library verifies, by its exact identifier. An algorithm not in these tables is refused. What it signs is under [Signed by the library](#signed-by-the-library).

#### JWS

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5, SHA-256 | Security Event Tokens | RSA key of 2048 bits or more |
| `RS384` | RSA PKCS#1 v1.5, SHA-384 | Security Event Tokens | RSA key of 2048 bits or more |
| `RS512` | RSA PKCS#1 v1.5, SHA-512 | Security Event Tokens | RSA key of 2048 bits or more |
| `PS256` | RSASSA-PSS, SHA-256 | Security Event Tokens | RSA key of 2048 bits or more; salt the hash length |
| `PS384` | RSASSA-PSS, SHA-384 | Security Event Tokens | RSA key of 2048 bits or more; salt the hash length |
| `PS512` | RSASSA-PSS, SHA-512 | Security Event Tokens | RSA key of 2048 bits or more; salt the hash length |
| `ES256` | ECDSA P-256, SHA-256 | Security Event Tokens | `crv` P-256; signature `r \|\| s`, 64 octets |
| `ES384` | ECDSA P-384, SHA-384 | Security Event Tokens | `crv` P-384; signature `r \|\| s`, 96 octets |
| `ES512` | ECDSA P-521, SHA-512 | Security Event Tokens | `crv` P-521; signature `r \|\| s`, 132 octets |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | Security Event Tokens | `crv` secp256k1; signature `r \|\| s`, 64 octets |
| `EdDSA` | EdDSA (RFC 8037) on Ed25519 or Ed448 | Security Event Tokens | the key's `crv` decides which; an OKP key on another curve is not a candidate |
| `Ed25519` | EdDSA on Ed25519, fully specified (RFC 9864) | Security Event Tokens | `crv` Ed25519 only |
| `ML-DSA-44` | ML-DSA (FIPS 204), pure, empty context | Security Event Tokens | AKP key (RFC 9964) whose `alg` is ML-DSA-44 |
| `ML-DSA-65` | ML-DSA (FIPS 204), pure, empty context | Security Event Tokens | AKP key whose `alg` is ML-DSA-65 |
| `ML-DSA-87` | ML-DSA (FIPS 204), pure, empty context | Security Event Tokens | AKP key whose `alg` is ML-DSA-87 |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205), pure | Security Event Tokens | AKP key whose `alg` is SLH-DSA-SHA2-128s; draft name |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205), pure | Security Event Tokens | AKP key whose `alg` is SLH-DSA-SHAKE-128s; draft name |
| `ML-DSA-44-ES256` | Composite: ML-DSA-44 and ECDSA P-256 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-65-ES256` | Composite: ML-DSA-65 and ECDSA P-256 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-65-ES384` | Composite: ML-DSA-65 and ECDSA P-384 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-87-ES384` | Composite: ML-DSA-87 and ECDSA P-384 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-44-Ed25519` | Composite: ML-DSA-44 and Ed25519 | Security Event Tokens | -07 and -03; draft name |
| `ML-DSA-65-Ed25519` | Composite: ML-DSA-65 and Ed25519 | Security Event Tokens | -03 name (dropped from -07) |
| `ML-DSA-87-Ed448` | Composite: ML-DSA-87 and Ed448 | Security Event Tokens | -03 name (dropped from -07) |

#### XML Signature

| Algorithm (SignatureMethod URI) | Kind | Verified on | Notes |
|---|---|---|---|
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | RSA PKCS#1 v1.5, SHA-256 (RFC 9231) | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | RSA PKCS#1 v1.5, SHA-384 (RFC 9231) | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | RSA PKCS#1 v1.5, SHA-512 (RFC 9231) | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | ECDSA, SHA-256 (RFC 9231) | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | EC certificate key on P-256, P-384 or P-521; SignatureValue raw `r \|\| s`, DER also read |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | ECDSA, SHA-384 (RFC 9231) | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | EC certificate key on P-256, P-384 or P-521; SignatureValue raw `r \|\| s`, DER also read |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | ML-DSA-44 (FIPS 204), pure, empty context | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | ML-DSA-44 certificate key (RFC 9881) |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | ML-DSA-65 (FIPS 204), pure, empty context | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | ML-DSA-65 certificate key (RFC 9881) |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | ML-DSA-87 (FIPS 204), pure, empty context | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | ML-DSA-87 certificate key (RFC 9881) |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | SLH-DSA-SHA2-128s (FIPS 205), pure, empty context | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | SLH-DSA-SHA2-128s certificate key (RFC 9909) |

- **XML keys.** The identity provider's certificates come from its metadata, never from the message. A metadata certificate may hold an RSA key (2048 bits or more), an EC key on P-256, P-384 or P-521, an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key, or an SLH-DSA-SHA2-128s key; each method runs only with a key of its own kind. Digests: SHA-256, SHA-384, SHA-512.
- **Bindings.** The HTTP-Redirect query signature (`SigAlg` and `Signature`, over the query parameters exactly as they arrived) follows the XML Signature rules, through the same code (`verifySignatureValue` in `src/xml-algorithms.ts`): the same nine methods and nothing else (rsa-sha1 and unknown URIs refused); the key type bound to the method (an rsa-sha* query verifies only with an RSA key, ecdsa-sha* only with an EC key on P-256, P-384 or P-521, each ML-DSA and SLH-DSA method only with a key of exactly that parameter set); RSA keys of 2048 bits or more; ECDSA raw `r || s`, DER also read. The key is the identity provider's metadata certificate, never one from the message. `packages/saml2-sp-nodejs/test/redirect-binding.test.ts` covers it.
- **The `http://www.w3.org/2026/08/xmldsig-more#` URIs** are those of draft-eastlake-rfc9231bis-xmlsec-uris-11, an individual draft whose URIs may change.
- **Composites** (draft-ietf-jose-pq-composite-sigs): the -07 encoding (ECDSA public key `0x04 || x || y`, DER signature) and the -03 encoding (`x || y`, `r || s`) are both accepted. Both halves must verify; the ML-DSA half uses the algorithm's label as its FIPS 204 context. ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 are -03 names, not in -07. ML-DSA-44, ML-DSA-65 and ML-DSA-87 are registered (RFC 9964); the SLH-DSA and composite names are draft names and may change.
- **JWS keys.** The key is chosen by `kid` from the transmitter's JWKS, never from the token, and must fit the algorithm: `kty`, the EC curve, the OKP `crv`, and an AKP key's `alg` (required). A key whose `use` is not `sig` is not a candidate. RSA keys under 2048 bits are refused.
- **Refused.** `alg` `none`; HS256, HS384 and HS512 (a transmitter signs with its private key); a JWS header with `crit`; XML Signature with SHA-1 (rsa-sha1, ecdsa-sha1, a SHA-1 digest), HMAC or DSA.
- **Runtime.** Every signature is checked with `node:crypto` and the OpenSSL 3.5 bundled with Node.js; no other cryptography library. `xml-crypto` (MIT) and `@xmldom/xmldom` (MIT) parse and canonicalize the XML, with xml-crypto's own signature methods replaced by this library's (`src/xml-algorithms.ts`). **Node.js 24.22.1 or later** (`engines` `>=24.22.1`), the release that fixes HTTP2Shell (CVE-2026-111497). Every signature algorithm works from Node.js 24.8.0 (24.7 ignores an ML-DSA context string and has no SLH-DSA). Continuous integration runs the suite on 24.22.1 as well as in the Node 26.13.1 image.
- **iya-sts ECDSA (rcbj/iya-sts#2692).** Until that defect is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested in a Response, because iya-sts omits the exclusive canonicalization transform. This library follows XML Signature and does not work around it.
- **Interop.** Every algorithm above is verified against vectors made by iya-sts's own signer, in `packages/saml2-sp-nodejs/test/fixtures/sig-interop`: `packages/saml2-sp-nodejs/test/sig-interop.test.ts` (JWS, also through the SET receiver) and `packages/saml2-sp-nodejs/test/sig-interop-xml.test.ts` (XML Signature). Each fails if an algorithm on the library's list has no passing vector.

### Signed by the library

Every request is signed with the service provider's one key (`privateKey` and `certificate`, both required). It must be RSA (any other key type is refused when the configuration is read; no minimum size is checked), and it signs only `rsa-sha256`: there is no setting for another algorithm.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| `AuthnRequest` on HTTP-POST: an enveloped XML signature (`signEnveloped` in `src/signature.ts`, through `xml-crypto` 6.4) | SignatureMethod `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`; DigestMethod `http://www.w3.org/2001/04/xmlenc#sha256`; CanonicalizationMethod `http://www.w3.org/2001/10/xml-exc-c14n#`; Transforms `http://www.w3.org/2000/09/xmldsig#enveloped-signature` then `http://www.w3.org/2001/10/xml-exc-c14n#`; one Reference to the request's `ID`; `ds:Signature` after `Issuer`, with the certificate in `KeyInfo` | the only one | RSA `privateKey` | `requestBinding: "post"` (or `login({ requestBinding })`) |
| `AuthnRequest` on HTTP-Redirect: the query string signature (SAML Bindings 3.4.4.1, `redirectQuery` in `src/bindings.ts`) | `SigAlg` `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`: RSASSA-PKCS1-v1_5, SHA-256 over `SAMLRequest=…&RelayState=…&SigAlg=…`. The XML itself carries no signature | the only one | RSA `privateKey` | `requestBinding: "redirect"` |
| `ArtifactResolve` (HTTP-Artifact, sent over SOAP; `resolveArtifact` in `src/artifact.ts`) | the same enveloped signature as the HTTP-POST `AuthnRequest` | the only one | RSA `privateKey` | `responseBinding: "artifact"` |
| The self-signed certificate made by `createSelfSignedKeyPair` and `npx saml2-sp-nodejs generate-keys` (`src/x509.ts`) | `sha256WithRSAEncryption` (1.2.840.113549.1.1.11) | the only one | a new RSA key, 3072 bits by default; the command line takes `--bits` 2048, 3072 or 4096. keyUsage `digitalSignature` and `keyEncipherment` | `--bits` / `bits` |
| The Shared Signals receiver's mutual TLS (`ssf.clientCertificate` and `ssf.clientKey`, else the SP key pair) | the TLS handshake's `CertificateVerify` is signed by Node.js's TLS stack (OpenSSL) with the scheme TLS negotiates; the library itself signs nothing | — | the certificate's key | `ssf.clientCertificate`, `ssf.clientKey` |

Not signed: the service provider's metadata (`writeSpMetadata`, which declares `AuthnRequestsSigned="true"` and publishes the one certificate as both the signing and the encryption key). There are no single logout messages: the library sends no `LogoutRequest` or `LogoutResponse`. The embedded PEP's RFC 7523 assertion and DPoP proofs are signed by the optional `iya-pep` package with `pep.assertionKey`, not by this library.

## Encryption algorithms

The library decrypts; it never encrypts (there is no encrypted `AuthnRequest` or `NameID` going out). Everything is `node:crypto` (`decryptElement` in `src/encryption.ts`), with the service provider's RSA `privateKey`, the same key that signs.

**Decrypted (received).** A Response must hold exactly one assertion, plain or encrypted, and the decrypted assertion is then checked like a plain one (its own signature required by default). A bare `xenc:EncryptedData` in place of an `EncryptedAssertion` is not read. No JWE is decrypted: a Security Event Token must be a compact JWS.

| What | Key management (key transport) | Content encryption | Refused | Config |
|---|---|---|---|---|
| An `EncryptedAssertion` in the `Response` (on any of the three response bindings) | RSA-OAEP only: `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`, `http://www.w3.org/2009/xmlenc11#rsa-oaep`. OAEP digest `http://www.w3.org/2000/09/xmldsig#sha1` (the default when no `DigestMethod` is given), `http://www.w3.org/2001/04/xmlenc#sha256`, `http://www.w3.org/2001/04/xmldsig-more#sha384`, `http://www.w3.org/2001/04/xmlenc#sha512`; MGF1 `http://www.w3.org/2009/xmlenc11#mgf1sha1` (the default), `#mgf1sha256`, `#mgf1sha384`, `#mgf1sha512`, which must use the same hash as the digest. The `EncryptedKey` may be in the `EncryptedData`'s `KeyInfo` or beside it | `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm` (12-byte IV, 16-byte tag); `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` (16-byte IV, XML Encryption padding). The unwrapped key must be the cipher's length | RSA PKCS#1 v1.5 key transport (`http://www.w3.org/2001/04/xmlenc#rsa-1_5`); OAEP whose MGF1 hash differs from its digest; key agreement (ECDH-ES, DH) and AES key wrap (`kw-aes*`); 3DES (`tripledes-cbc`); any other URI | `privateKey` (required in any case); `wantAssertionsEncrypted` (default `false`) refuses a Response whose assertion is not an `EncryptedAssertion` |
| An `EncryptedID` in the assertion's `Subject` | as above | as above | as above | as above |
| An `EncryptedAttribute` in an `AttributeStatement` | as above | as above | as above | as above |

**Encrypted (sent):** nothing.

**Published:** `writeSpMetadata` puts the certificate in `<md:KeyDescriptor use="encryption">` with these `EncryptionMethod`s, strongest first: `http://www.w3.org/2009/xmlenc11#aes256-gcm`, `#aes128-gcm`, `http://www.w3.org/2009/xmlenc11#rsa-oaep`, `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`. AES-192-GCM and the three AES-CBC URIs are accepted on receipt but not advertised.

TLS is Node.js's (`node:tls`), not the library's.

**Other cryptography:** request `ID`s (`AuthnRequest`, `ArtifactResolve`), 20 random bytes from `node:crypto` `randomBytes`; the artifact's `SourceID` checked against the SHA-1 of the identity provider's entityID (SAML Bindings 3.6.4, an identifier, not a signature); Reference digests `sha256`, `sha384`, `sha512` (SHA-1 refused) in signature verification; the PEP-key check's RFC 7638 SHA-256 thumbprint; the generated certificate's subjectKeyIdentifier, SHA-1 of the public key (RFC 5280 method 1).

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
- **Every SET is verified before anything acts on it**: the signature against the transmitter's JWKS (any algorithm under [Signature algorithms](#signature-algorithms); the key is chosen by `kid`, never from the token, and must fit the algorithm), `iss`, `aud` (the stream's), `typ` and `jti`. A SET is acknowledged only once handled. One it refuses is reported in `setErrs` and changes nothing.
- **Matching events to sessions.** `track()` records three things from the SAML login:
  - the person's subject, read from `subjectAttribute`, which defaults to iya-sts's (and AD FS's) `nameidentifier` claim and holds `urn:uuid:…`;
  - their email address;
  - the IdP session, the assertion's `SessionIndex`, which is the session id a CAEP event names.

  A `session-revoked` naming an IdP session ends only the local sessions started from it. An account event (`account-disabled`, `account-purged`, `credential-compromise`, `sessions-revoked`) ends all of the person's local sessions. `endOn` changes which types end sessions; every event also goes to the `on(type)` handlers.
- **Handlers, one per event type.** `on(EVENT.x, handler)` for any of CAEP's eight and RISC's fourteen types (`EVENT`, `CAEP_EVENTS`, `RISC_EVENTS`), or `'*'` for all. Handlers run after the SET is verified and before it is acknowledged. One that throws is logged, and the SET is still acknowledged. **[Handling CAEP and RISC events](docs/signals.md)** lists every type, its members, its default and a handler for each.
- **Several processes.** The default `MemorySessionIndex` is one process's memory. Give every process the same `sessionIndex` (a table, Redis), and run the receiver in one of them, so an event ends sessions wherever they were created.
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
| `ServiceProvider.create(config, { baseDir?, replayCache? })` | The same from an object. |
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
