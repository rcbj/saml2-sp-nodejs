---
title: Setting up iya-sts
---

# Setting up iya-sts

Two metadata documents do all the work. This service provider's metadata, made from its configuration, is what iya-sts registers the application from. iya-sts's metadata, fetched for that application, is what the library reads to know the identity provider. Nothing is typed into either side by hand.

## The script

```sh
npm install
ADMIN_API_CLIENT_SECRET=… npm run configure-iya-sts
```

[`scripts/configure-iya-sts.ts`](https://github.com/rcbj/saml2-sp-nodejs/blob/main/scripts/configure-iya-sts.ts) reads [`demo/saml.json`](https://github.com/rcbj/saml2-sp-nodejs/blob/main/demo/saml.json) and:

1. **Makes the key pair** if the files `privateKey` and `certificate` name do not exist yet (the same as `npm run generate-keys`).
2. **Saves the iya-sts listener CA trust chain** to the `idpCa` file, on every run: the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain the TLS handshake presents when that path does not answer. When the file already holds a chain, the fetch is verified against it. Only when that chain cannot verify iya-sts (no file yet, or a development iya-sts that made a new CA) is the chain taken unverified, on first use: the leaf must still name the host and be the certificate the handshake presented, and each certificate must be signed by the next. The trust anchor's subject and SHA-256 fingerprint are printed: compare them with the Root CA on iya-sts's **Server configuration → PKI** page. The demo image build copies that file in, so rebuild the image after running the script against a different iya-sts.
3. **Writes this service provider's metadata** to `demo/generated/sp-metadata.xml` (the same as `npm run generate-metadata`). The document is the protocol key pair only. `ssf.clientCertificate` is issued in a later step and is not read here. After that certificate is issued, the script waits until `ssf.clientKey` and `ssf.clientCertificate` are readable. It **registers the application from it**: `POST /admin-api/applications/create` with the document in `samlSpMetadata`, which iya-sts consumes on create, or, when the application exists, `POST /admin-api/saml2/upload-metadata`. The assertion consumer service on its three bindings, the signing and encryption certificate and `AuthnRequestsSigned` all come from the document.
4. **Pins assertion encryption** on the application: `saml2EncryptAssertion` TRUE, `saml2EncryptionAlgorithm` `aes256-gcm`, `saml2KeyTransportAlgorithm` `rsa-oaep`. (iya-sts already encrypts to a service provider whose metadata publishes an encryption key; these name the algorithms.)
5. **Turns on `authn.multipleAccounts` for the realm** (`POST /admin-api/config/set`), so one browser may hold several signed-in people. The demo signs several people in to one browser. With the setting off, iya-sts ends the first person's session when the second signs in there, and sends CAEP `session-revoked` for it, which ends that person's account in the demo too.
6. **With an `ssf` block in the configuration, and unless `"signals": false`, gives the application Shared Signals access** (mutual TLS: no token, no secret). `"signals": false` skips this step, does not require a transmitter, and leaves SAML sign-in unchanged. Omitted or `true` is the default:
   - `POST /admin-api/applications/add`: `oauthAllowedScope` `ssf.manage` (which includes read; iya-sts reads a certificate's scopes as declared);
   - `POST /admin-api/roles/add-member`: the application in `SSF_MANAGE`, the role that authorizes the scope;
   - `POST /admin-api/applications/issue-tls-client-certificate`: an EC P-256 key and a certificate from the realm's TLS client Issuing CA. The script stores them as `ssf.clientKey` (`demo/generated/ssf-client.key`, mode 0600) and `ssf.clientCertificate` (`demo/generated/ssf-client.crt`). The key comes back once, encrypted; `openssl` opens it and the password is not printed. Without this pair the receiver presents the SP key pair. An anchor and a stored copy an earlier run added for the SP certificate are removed. Nothing is added to the process-wide client-certificate truststore.
7. **Fetches iya-sts's metadata for this application**, `/saml2/metadata/<entityID>`, checks it with the library's own reader, and saves it where `idpMetadata` points. Its entityID, the SSO and artifact resolution endpoints and the signing certificate come from it.
8. **Creates a test user**, `saml-demo-user`. Its password is `SAML_DEMO_USER_PASSWORD`, or iya-sts generates one; the script writes a generated one to `demo/generated/saml-demo-user.password` (created mode 0600) and prints only that path, never the password. With `SAML_DEMO_USER_PASSWORD` set, an existing user's password is replaced.

Every step can be run again: an existing application has its metadata consumed again, and an existing key pair, CA file and user are kept.

| Option | Use |
|---|---|
| `--idp url` | iya-sts is not at `https://localhost:8081` (or `$IYA_STS_URL`). A trust realm's base, `https://host/realm/<id>`, registers in that realm. |
| `--config path` | Another configuration file. |
| `--test-user name`, `--no-test-user` | Another test user, or none. |
| `--dry-run` | Print the plan and send nothing. |
| `--pep [local\|central]` | Set up the embedded PEP after the service provider is registered. A bare `--pep` is `local`. See [Using the iya-sts Remote PEP](remote-pep.md). |
| `--pep-name name` | The PEP's service account. Default `pep-saml2-sp-nodejs-demo`. |

### The management API secret

The script mints a token as iya-sts's seeded client `sts-api-client` (`client_credentials`, HTTP Basic, audience `<idp>/admin-api`, scope `admin:read admin:write`). The secret is `ADMIN_API_CLIENT_SECRET` or `STS_ADMIN_API_CLIENT_SECRET`. On iya-sts's compose stack it is kept in OpenBao; [iya-sts's management API page](https://rcbj.github.io/iya-sts/management-api.html) says how to read it.

### Transaction identifiers

In product mode iya-sts's `transactions.enforce` is `on`: an operation the management API marks (its row in the `GET /admin-api` index has `transaction: {"type":"api"}`, among them `roles/add-member` and `users/set-password`) is refused with 400 `transaction_required` unless the call carries an `Iya-Transaction-ID`. The script reads the index once, and before each marked call creates an identifier with `POST /admin-api/transactions` (`{"operation":<operationId>,"type":"api"}`), using the same token that then makes the call, and sends it in that header. Each identifier is used once. Neither it nor the status handle is printed.

When the index cannot be read, or iya-sts refuses the create (an iya-sts without rcbj/iya-sts#2761 answers 403 `transaction_forbidden`), the call goes without the header, which works under `warn` or `off`. If iya-sts then refuses it with `transaction_required`, the script stops and says what to do: run an iya-sts that includes rcbj/iya-sts#2761, or set the realm's `transactions.enforce` to `warn` (`POST /admin-api/config/set {"key":"transactions.enforce","value":"warn"}`).

## What iya-sts checks, in product mode

iya-sts in product mode accepts this service provider only because the metadata registered it:

- **The SP must be registered.** An AuthnRequest from an unknown issuer is refused before anything else.
- **Requests must be signed**, verified against the certificate in the consumed metadata, never against one the request carries.
- **The ACS must be one the metadata registered**, matched exactly.
- **Assertions are always signed.** Encrypting them is per application.

## Doing it by hand

On iya-sts's console: **Protocols → SAML → SAML 2.0 IdP**, register the entityID, open it, paste `sp-metadata.xml` into **Its metadata** and press **Consume it**, then copy the **Metadata** URL and save that document where `idpMetadata` points. Turn on **Encrypt the assertion** on the application's **Configuration → SAML 2.0** tab. See [Configuring SAML 2.0](https://rcbj.github.io/iya-sts/configure-saml.html).

## Another identity provider

The library needs nothing iya-sts-specific. Give any SAML 2.0 identity provider `sp-metadata.xml`, and save its metadata where `idpMetadata` points (or set `idpMetadata` to its metadata URL, with `idpCa` if its TLS certificate chains to a private root).
