---
title: saml2-sp-nodejs
---

# saml2-sp-nodejs

A **SAML 2.0 service provider** for **server-side** Node.js applications: the traditional web application that renders its pages on the server and keeps its session there. It covers:

- **Signed AuthnRequests**, always: on HTTP-Redirect (a query-string signature) or HTTP-POST (an enveloped signature).
- **Responses on all three bindings**: HTTP-POST, HTTP-Artifact (the artifact resolved with a signed `ArtifactResolve` over SOAP, so the Response never passes through the browser), and HTTP-Redirect.
- **Strict validation**: signatures only against the identity provider's own metadata certificates (every method under [Signature algorithms](algorithms.md#signature-algorithms)), read from what was signed (no signature wrapping), audience, recipient, time window, `InResponseTo`, and each assertion accepted once.
- **Encryption**: `EncryptedAssertion`, `EncryptedID` and `EncryptedAttribute` decrypted with `xml-encryption` or, for the algorithms it does not support, `node:crypto`, and an option that refuses a plaintext assertion; the exact algorithms are under [Encryption algorithms](algorithms.md#encryption-algorithms).
- **Metadata both ways**: this service provider's written from its configuration, the identity provider's read from a file or a URL.

It is TypeScript and works from JavaScript, needs no web framework, and depends on [`xml-crypto`](https://github.com/node-saml/xml-crypto), [`xml-encryption`](https://github.com/auth0/node-xml-encryption), [`jose`](https://github.com/panva/jose), [`@xmldom/xmldom`](https://github.com/xmldom/xmldom), and, optionally, [`iya-pep`](https://github.com/rcbj/iya-pep-nodejs) (an optional peer dependency pinned to a commit) when a `pep` section is present. It is built and tested against [iya-sts](https://rcbj.github.io/iya-sts/saml2-sso.html)'s SAML 2.0 identity provider.

## Install

```sh
npm install saml2-sp-nodejs
```

## Plain http is for loopback only

The library fetches the identity provider's metadata (when `idpMetadata` is a URL), resolves artifacts at the metadata's `ArtifactResolutionService`, and calls the Shared Signals transmitter. Each of these uses https. A plain `http://` URL is refused before any connection, with a `SamlError` of that fetch's code (`metadata`, `artifact`, `ssf`) naming only the scheme and host, unless the host is loopback: `127.0.0.0/8`, `::1` or `localhost`. A URL with userinfo is never treated as loopback, and a URL holding whitespace or a control character is refused outright, so no two URL parsers can disagree about its host. Redirects are never followed. There is no setting to allow it. Your own entityID and ACS URL may be http; they are never fetched.

## Signature and encryption algorithms

What this library verifies, what it signs, and what it encrypts or decrypts is in [Signature and encryption algorithms](algorithms.md).

## Where to read

- **[Server-side guide](guide.md):** keys, metadata, the login route, the assertion consumer service and the session, step by step.
- **[Handling CAEP and RISC events](signals.md):** every CAEP and RISC event type, what it carries, what the receiver does by default, and a handler for each. `"signals": false` turns CAEP and RISC off; the default is on. The service provider still signs in and does not start a receiver.
- **[Session index and replay cache](token-cache.md):** what the service provider keeps, encrypted and under hashed keys by default, the lifetimes checked at the read, `cacheKeyProvider` for a shared store, and which Shared Signals events end sessions.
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
