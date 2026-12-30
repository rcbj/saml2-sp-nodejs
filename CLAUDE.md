# saml2-sp-nodejs

A SAML 2.0 service provider for a traditional Node.js application, and a CAEP and RISC receiver. It sends a signed AuthnRequest, accepts the response on HTTP-POST, HTTP-Redirect, and HTTP-Artifact, validates the assertion strictly, and decrypts it when it is encrypted. It is TypeScript, usable from JavaScript. Runtime dependencies are `xml-crypto`, `xml-encryption`, `jose`, `@xmldom/xmldom`, and, optionally, `iya-pep`: an optional peer dependency pinned to a commit (peerDependencies, devDependencies, the demo's dependencies and the lockfile all name it), loaded only when a `pep` section is present; a `pep` section without it is refused.

[wsfed-caep-nodejs](https://github.com/rcbj/wsfed-caep-nodejs) follows this layout, with WS-Federation in place of these HTTP bindings.

Documentation: <https://rcbj.github.io/saml2-sp-nodejs/>. The license is the MIT License in `LICENSE`. The Business Source License used by iya-sts does not apply here.

Node.js 24.22.1 or later. The package engines field and `.nvmrc` say 24.22.1, the release that fixes HTTP2Shell (CVE-2026-111497). Node.js 24.8.0 is the oldest whose node:crypto verifies every signature algorithm on the list (24.7 ignores an ML-DSA context string and has no SLH-DSA). Continuous integration runs the suite with `docker build --target test` in the Node 26.13.1 image, and the `floor` job of `tests.yml` runs the same test stage on `node:24.22.1-alpine`. Do not lower the floor below either.

Signature algorithms: every JWS and XML Signature algorithm the library verifies is in one "Signature algorithms" section, the same in the root `README.md`, `packages/saml2-sp-nodejs/README.md` (the site's reference page) and `docs/index.md`. `test/sig-interop.test.ts` and `test/sig-interop-xml.test.ts` hold it: each fails if `ALGS` (`src/ssf/jws.ts`) or `METHODS` (`src/xml-algorithms.ts`) lists an algorithm with no passing vector. Which library does each one is the next paragraph. Change the code, the vectors and the three sections together. The same three places carry *Signed by the library* (AuthnRequest on POST and Redirect, ArtifactResolve and, with `signMetadata`, the metadata: `signEnveloped` in `src/signature.ts`, `redirectQuery` in `src/bindings.ts`, `src/artifact.ts`, the method from the key by `signatureMethodFor` in `src/xml-algorithms.ts`: rsa-sha256/384/512, ecdsa-sha256/384/512, ml-dsa-44/65/87, slh-dsa-sha2-128s, slh-dsa-shake-128s; the `generate-keys` certificate for every `--type`) and *Encryption algorithms* (what `src/encryption.ts` decrypts and refuses with `decryptionKey` or an RSA `privateKey`: RSA-OAEP, ECDH-ES, ML-KEM with HKDF; AES-CBC only with `allowCbcEncryption`; one error, `DECRYPTION_FAILED`; and what `writeSpMetadata` advertises; EC encryption keys in metadata are refused by iya-sts until rcbj/iya-sts#2710); change them with that code. `test/outbound.test.ts` signs every method (guarded) and writes `OUTBOUND_ARTIFACTS_DIR` artifacts for iya-sts's harness; `test/xmlenc.test.ts` decrypts iya-sts's vectors (`test/fixtures/outbound-xmlenc`) and every accepted method through `test/xmlenc-encrypt.ts`. The package README's former *Encryption* section is now *Encryption algorithms*.

Cryptography, one table and two providers: `src/crypto/algorithms.ts` is the only place a provider is chosen for an algorithm, `standard` (`jose` for JWS, `xml-crypto`'s own methods and digests, `xml-encryption` for RSA-OAEP with AES-128/256-GCM content, given an EncryptedKey rebuilt from the validated elements) or `iya` (this library's own `node:crypto` code, `src/crypto/iya-*.ts`: ML-DSA and SLH-DSA JWS (ML-DSA waits on Node marking WebCrypto ML-DSA stable), composites, ES256K, Ed448, ECDSA, RSA-SHA384 and PQ XML signatures, the SHA-384 digest, ECDH-ES, ML-KEM, the SHA-384 OAEP digest, AES-192, AES-CBC). The interfaces are `src/crypto/providers.ts`; the standard adapters are `src/crypto/standard-*.ts`. The policy stays above both, in `src/ssf/jws.ts`, `src/xml-algorithms.ts`, `src/encryption.ts` and `src/signature.ts` (the anti-wrapping checks). To move a row when a released library version adds it: flip the row, delete its line from `IYA_ROWS` in `test/crypto-providers.test.ts`, and let the interop vectors decide; an unreleased or experimental library feature does not count. `docs/algorithms.md`, *Which library does the cryptography*, is the same table for users. `verifyCompactJws` is async (jose is).

## Layout

| Path | What it is |
|---|---|
| `packages/saml2-sp-nodejs` | The library published to npm as `saml2-sp-nodejs`. Source is `src/` (`service-provider.ts`, `bindings.ts`, `response.ts`, `metadata.ts`, `signature.ts`, `encryption.ts`, `artifact.ts`, `replay.ts`, `cache.ts`, `ssf/`, `pep/`, `crypto/`). `cache.ts` is the one place the service provider's own state is sealed and keyed (AES-256-GCM envelopes, HMAC/SHA-256 slot keys, key providers); `ssf/session-index.ts` and `replay.ts` use it, and `docs/token-cache.md` lists every default. Tests and the stub identity provider are `test/`. `npm run build` writes `dist/`. |
| `demo` | The server-rendered demo. `demo/server.ts` and `demo/public/`. Config is `demo/saml.json`. |
| `scripts` | `configure-iya-sts.ts`, the install script, registers the service provider on iya-sts and writes the listener CA trust chain to the file `idpCa` names. Metadata is posted for the entityID and assertion consumer URL that run registers. It is Node and runs inside the demo image, not with node or npm on the host. `live_iya_sts.py` is host Python: it signs the demo in to a fresh iya-sts and checks `GET /live-status`. `--pep` also checks both protected pages in `central` and `local`, and a policy change via the event. `live_authzen.py` compares the two modes on the AuthZEN case table. `live_ui.py` and `ui_browser.py` drive those pages in a headless browser. `pep_demo.py` is the ALFA the Python scripts share with the install script. `trust-chain.mjs` holds `saveTrustChain()`. `trust-chain.test.ts`: the chain is written whole to `idpCa`'s path, and the library reads metadata through it and still checks the host name. `redirects.mjs` rewrites a loopback URL onto `PORT`. `version.mjs` stamps the published version. |
| `docs` | The GitHub Pages site. |
| `tools/apidocs` | TypeDoc. It is outside the npm workspace. |
| `Dockerfile`, `docker-compose.yml` | The demo image. Compose uses host networking. |

The root `package.json` is a private workspace. Committed manifests stay at `M.N.0` from the root `VERSION` file.

## Usage

```sh
npm install saml2-sp-nodejs
```

```ts
import { ServiceProvider, SamlError } from 'saml2-sp-nodejs';

const sp = await ServiceProvider.fromFile('saml.json');
const request = sp.login({ relayState: '/' });
// redirect binding: redirect to request.url
// POST binding: send request.html
const who = await sp.acs({ method: req.method, url: req.url, body }, { requestId });
```

Keep `request.id` with the browser until it returns. The package README and `packages/saml2-sp-nodejs/docs/guide.md` are the reference.

## Tests

```sh
docker build --target test .
```

The test stage runs `npm test` and the manifest check. The parent build stage already runs `npm run build`. `npm test` runs `node:test` on the TypeScript sources in `packages/saml2-sp-nodejs/test` and on `scripts/*.test.ts`. The library tests use the stub identity provider in `test/stub-idp.ts`, which signs responses, encrypts assertions, and resolves artifacts. `test/sig-interop.test.ts` and `test/sig-interop-xml.test.ts` run iya-sts's interop vectors (`test/fixtures/sig-interop`, generated by iya-sts's signer; data only): every SET algorithm through `verifyCompactJws` and the receiver's poll, and every XML SignatureMethod through `verifySigned` with the certificate read from metadata. Each fails if a listed algorithm has no passing vector. Each runs through its provider from `src/crypto/algorithms.ts` (jose, xml-crypto's own methods, or this library's node:crypto code), with the policy in `src/ssf/jws.ts` and `src/xml-algorithms.ts`, which registers exactly the accepted methods and digests on each SignedXml; no algorithm depends on the runtime: the list is fixed, and the engines floor has them all. `version:check` fails unless every manifest is `M.N.0`. The test stage is a sibling of the demo stage, so `docker build .` and `docker compose build` do not run it.

`.github/workflows/tests.yml` runs that build on every push and pull request, then builds the demo image and checks that `/login` returns a signed Redirect AuthnRequest. The demo job publishes host port 3000. Do not run it while a demo is already bound there. Do not change that workflow for the live sign-in.

`.github/workflows/nightly.yml` runs `docker build --target test .` and then `python3 scripts/live_iya_sts.py` at 06:11 UTC (`11 6 * * *`), and on `workflow_dispatch`. GitHub runs the schedule only from the default branch. The live script never binds host port 3000, 8081, or 18481 to 18495.

## Demo

`docker-compose.yml` sets `network_mode: host`. The process binds `PORT`, default 3000. `ENV PORT=3000` in the image keeps an unset value on 3000, and the health check calls `http://127.0.0.1:${PORT}/healthz`.

```sh
npm install
ADMIN_API_CLIENT_SECRET=… SAML_DEMO_USER_PASSWORD=… npm run configure-iya-sts
docker compose up --build
```

Open <http://localhost:3000> and sign in as `saml-demo-user`. Unless `SAML_DEMO_USER_PASSWORD` sets its password, iya-sts generates one, and the install script writes it to `demo/generated/saml-demo-user.password` (created mode 0600) and prints only that path, never the password.

A loopback entityID and assertion consumer URL follow `PORT` in the running server and in `scripts/configure-iya-sts.ts`. The metadata posted to iya-sts is built from those rewritten values. Any other host is left as written. An explicit `--public-url` or a non-empty `PUBLIC_URL` replaces the origin and keeps the path. A different port is a different entityID, so run `configure-iya-sts` again after changing `PORT`. The previous `:3000` registration stays on iya-sts. `pollIntervalMs` is a millisecond pause, not a port.

The shipped `demo/saml.json` has an `ssf` block, so the demo receives CAEP and RISC events. The receiver presents `ssf.clientCertificate` and `ssf.clientKey` when the install script wrote them, and otherwise the SP key pair. `"signals": false` turns that off: SAML sign-in is unchanged, the demo does not start `SignalsReceiver`, and `configure-iya-sts` does not register the SSF role or scope or require a transmitter. The default is on. `ServiceProvider` does not start a receiver; constructing `SignalsReceiver` opts in. A `pep` section is off unless present. `configure-iya-sts --pep` writes one; a bare `--pep` is `local`. Assertion encryption is left as the shipped file has it. `GET /u/<account>/attribute-protected` and `/u/<account>/orders/<id>` are 401 signed out and otherwise the PEP's `httpStatus()` (200 only for a Permit), decided for that account. Without the `/u/<account>` prefix they decide only when one account is signed in to the browser, and answer 409 with links when several are; never decide for the first account.

`GET /live-status` returns JSON about the asking browser's `saml2_sp_nodejs_sid` cookie only. `signedIn` is true when an account is signed in to that browser. `subject` is its first account's username, else its NameID, or null. `receiver` is the receiver's state. `events` is the accepted events as `type` and `jti` only. A `pep` section adds `pep`. No tokens. `session-revoked` ends the matching local session, so `signedIn` is false afterwards. The session index treats the assertion `SessionIndex` as the CAEP session id. When a `session-revoked` event names some other id, the receiver matches nobody; the event handler then ends the sessions of the person the event names (`byPerson`, else `byEmail`) and nobody else's, and an event that names no person ends nothing.

Concurrency: the demo keeps nothing about a person in a process-wide variable, and each read-modify-write of its shared maps (sessions, account sets, claimed request ids, answered request ids) runs with no `await` inside. `/login` gives the browser's live account set a fresh id and records it in the sealed pending cookie; an ACS call merges into that set and never renames it, and refuses a different live `saml2_sp_nodejs_sid`. No set id is ever aliased or forwarded. In a browser with no set, two ACS calls finishing at once keep one: the first claims that browser's other request ids (`claimedRequests`), and a later one naming a claimed id makes no session. Each AuthnRequest id is answered once (`answeredRequests`). `npm test` runs `demo/test/concurrency.test.ts`, which starts the demo as a process of its own against the stub IdP and a stub transmitter (`packages/saml2-sp-nodejs/test/stub-transmitter.ts`) and signs a dozen cookie jars in at once; `demo/test/source-hooks.mjs` points `saml2-sp-nodejs` at the TypeScript sources so no build is needed. The library's own suite is `test/concurrency.test.ts`. The package README's *Concurrency: what may be shared* is the contract.

`scripts/live_iya_sts.py` is the live half. Host Python and Docker only. Configuring the client is `node scripts/configure-iya-sts.ts` inside the demo image (`SAML` image built from this Dockerfile). Do not run node or npm on the host for it. The script starts iya-sts from `IYA_STS_IMAGE`, or builds origin/main, in memory mode with persistence and clustering off and no request workers, unless `IYA_STS_URL` is already set. It does not stop a container it did not start, and it never removes `iya-sts-live-main`, `iya-sts-live-probe`, or a name that starts with `sts`. Its own containers are `iya-sts-live-saml2-sp-nodejs` and `saml2-sp-nodejs-live-demo`. It copies this checkout to a scratch build context, builds the demo image there, and runs the install script `node scripts/configure-iya-sts.ts` in it, which writes the key pair, the IdP metadata and the `idpCa` chain into the context's `demo/generated`. The install run mounts the configuration file as well as `demo/generated`, so a written `ssf` client path or `pep` section is in the context. Then it builds the demo image again, checks it carries that chain (and nothing else from `demo/generated`), and runs it on `LIVE_DEMO_PORT` (default 18654) with host networking. It mounts the key, the certificate and the IdP metadata, one file each, and, when present, `ssf-client.key`, `ssf-client.crt` and `pep-key.pem`. `--pep` restarts once more with `SAML_CONFIG` pointing at `demo/saml.pep-local.json`. It never rewrites `idpCa` or fetches the CA for the demo. iya-sts is published on `127.0.0.1:LIVE_STS_PORT` (default 18554). Use a fresh iya-sts for every run. Its Driver logs no request URL or status: CodeQL treats anything after the password POST as derived from the password. Secrets reach docker as `-e NAME`, never `-e NAME=value`. Every `ssl` context it makes has a TLS 1.2 minimum.

## The iya-sts trust chain (`idpCa`)

`idpCa` in `demo/saml.json` names the iya-sts TLS listener CA trust chain the library trusts when it reads the identity provider's metadata over HTTPS, resolves an artifact, and calls the Shared Signals transmitter. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be the PEM itself. The library trusts every certificate in it, in addition to Node's own store, and still checks the host name against the listener certificate's subjectAltName.

`scripts/configure-iya-sts.ts`, the install script, writes that file on every run. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer (`scripts/trust-chain.mjs`). When the file already holds a chain, the fetch is verified against it; only when that chain cannot verify the server (no file yet, or a new CA) is the chain taken on first use, after checking that the leaf names the host and is the one the handshake presented, and that each certificate is signed by the next. It prints whether it verified, the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts (a development iya-sts makes a new CA when it restarts). `.dockerignore` admits only that file from `demo/generated`; the key pair and both metadata documents stay out of the image. A build with no chain file yet (a fresh clone, CI's `--target test`) still succeeds; the image then has no `idpCa` file.

The mechanism is `COPY demo demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, BuildKit fails on the missing path and the classic builder fails with "no source files were specified". A directory COPY of `demo/` (which always exists) succeeds in both. The container does not refresh the chain at start. `node scripts/trust-chain.mjs --config demo/saml.json --idp https://localhost:8081` refreshes the file by hand. Compose mounts `demo/generated` (for the key, the certificate and the IdP metadata), which hides the image's copy behind the host's file.

**Plain http (#17).** `send()` in `packages/saml2-sp-nodejs/src/http.ts` is the one place every fetch goes through (metadata URL, `ArtifactResolve`, SSF configuration, JWKS, stream and poll). It refuses plain `http://` to a host that is not loopback (`127.0.0.0/8`, `[::1]`, `localhost`, by `isLoopbackHost()` on the WHATWG hostname) before any lookup or connection, keeping the fetch's `SamlError` code and naming only `http://host[:port]`; userinfo is never loopback. A URL holding whitespace (U+00A0 included) or a control character is refused first, before `new URL()` (`hasWhitespaceOrControl()`, #19): the WHATWG parser drops tabs and newlines and trims spaces, so it could otherwise dial a host a reader does not see. `node:http(s)` follows no redirect and nothing here follows a `Location`, so a 3xx is the answer. No opt-out. `test/plain-http.test.ts` covers it; `http://0.0.0.0:<port>` reaches a 127.0.0.1 listener on Linux, so its tripwire listener proves no connection is opened.

## Releases

`main` publishes `M.N.P` as npm `latest`. `develop` publishes nothing, so every release tag is on `main`. `M.N.P-next.R` under `next` comes only from running the workflow by hand on `main`. The patch is chosen at publish time by `scripts/version.mjs` from the versions already on npm. After bumping `VERSION`, run `npm run version:sync`.

`.github/workflows/npm-publish.yml` runs only when the push changes the package directory (not its tests), `VERSION`, or `package-lock.json`. A change that is only this file, the demo, the docs, the tests, `scripts/version.mjs`, or that workflow does not publish. Every publish, `latest` and `next`, gets a tag and a GitHub Release; `next` is marked a pre-release. A pull request packs and publishes nothing.

## Changes

Branch from `develop`. Open a pull request into `develop` and merge it there. The default branch is `main`, so a closing keyword on that pull request does not close the issue. Close the issue in a comment that names the `develop` commit. Then merge `develop` into `main`, and fast-forward `develop` to that same commit so both branches name one hash.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.
