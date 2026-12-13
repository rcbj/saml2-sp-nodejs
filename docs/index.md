---
title: saml2-sp-nodejs
---

# saml2-sp-nodejs

A **SAML 2.0 service provider** for **server-side** Node.js applications: the traditional web application that renders its pages on the server and keeps its session there. It covers:

- **Signed AuthnRequests**, always: on HTTP-Redirect (a query-string signature) or HTTP-POST (an enveloped signature).
- **Responses on all three bindings**: HTTP-POST, HTTP-Artifact (the artifact resolved with a signed `ArtifactResolve` over SOAP, so the Response never passes through the browser), and HTTP-Redirect.
- **Strict validation**: signatures only against the identity provider's own metadata certificates (every method under [Signature algorithms](#signature-algorithms)), read from what was signed (no signature wrapping), audience, recipient, time window, `InResponseTo`, and each assertion accepted once.
- **Encryption**: `EncryptedAssertion`, `EncryptedID` and `EncryptedAttribute` decrypted with `node:crypto` (AES-GCM/CBC, RSA-OAEP; PKCS#1 v1.5 refused), and an option that refuses a plaintext assertion.
- **Metadata both ways**: this service provider's written from its configuration, the identity provider's read from a file or a URL.

It is TypeScript and works from JavaScript, needs no web framework, and depends on [`xml-crypto`](https://github.com/node-saml/xml-crypto), [`@xmldom/xmldom`](https://github.com/xmldom/xmldom), and, optionally, [`iya-pep`](https://github.com/rcbj/iya-pep-nodejs) (an optional peer dependency pinned to a commit) when a `pep` section is present. It is built and tested against [iya-sts](https://rcbj.github.io/iya-sts/saml2-sso.html)'s SAML 2.0 identity provider.

## Install

```sh
npm install saml2-sp-nodejs
```

## Plain http is for loopback only

The library fetches the identity provider's metadata (when `idpMetadata` is a URL), resolves artifacts at the metadata's `ArtifactResolutionService`, and calls the Shared Signals transmitter. Each of these uses https. A plain `http://` URL is refused before any connection, with a `SamlError` of that fetch's code (`metadata`, `artifact`, `ssf`) naming only the scheme and host, unless the host is loopback: `127.0.0.0/8`, `::1` or `localhost`. A URL with userinfo is never treated as loopback, and a URL holding whitespace or a control character is refused outright, so no two URL parsers can disagree about its host. Redirects are never followed. There is no setting to allow it. Your own entityID and ACS URL may be http; they are never fetched.

## Signature algorithms

Everything this library verifies, by its exact identifier. An algorithm not in these tables is refused. (What it signs, its AuthnRequests and ArtifactResolve, it signs with rsa-sha256.)

### JWS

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

### XML Signature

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

## Where to read

- **[Server-side guide](guide.md):** keys, metadata, the login route, the assertion consumer service and the session, step by step.
- **[Handling CAEP and RISC events](signals.md):** every CAEP and RISC event type, what it carries, what the receiver does by default, and a handler for each. `"signals": false` turns CAEP and RISC off; the default is on. The service provider still signs in and does not start a receiver.
- **[Configuration and API reference](reference.md):** every setting, what is checked, the bindings, encryption, errors and the API.
- **[TypeScript API](api/)** (TypeDoc), generated from the source.
- **[Setting up iya-sts](configure.md):** registering the application from its metadata, and reading iya-sts's metadata into the library.
- **[Using the iya-sts Remote PEP](remote-pep.md):** asking iya-sts whether a signed-in person may act on a resource, in `local` or `central` mode.
- **[Running the demo](demo.md):** a complete application in one container.
- **[Development and releases](development.md):** tests, CI, branches and versions.

## Quick look

```ts
import { ServiceProvider } from 'saml2-sp-nodejs';

const sp = await ServiceProvider.fromFile('saml.json');

// /login
const request = sp.login({ relayState: '/' });       // keep request.id with the browser
// redirect to request.url, or send request.html for the POST binding

// /saml/acs (GET and POST)
const who = await sp.acs({ method, url, body }, { requestId });
console.log(who.nameId, who.attributes, who.encrypted);
```

The configuration is five lines:

```json
{
  "entityId": "https://app.example.com/saml/metadata",
  "acsUrl": "https://app.example.com/saml/acs",
  "privateKey": "keys/sp.key",
  "certificate": "keys/sp.crt",
  "idpMetadata": "keys/idp-metadata.xml"
}
```

Two commands make the rest:

```sh
npx saml2-sp-nodejs generate-keys --config saml.json    # the signing and encryption key pair
npx saml2-sp-nodejs metadata --config saml.json --out sp-metadata.xml   # for the identity provider
```
