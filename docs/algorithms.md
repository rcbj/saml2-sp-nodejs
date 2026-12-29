---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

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
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512` | ECDSA, SHA-512 (RFC 9231) | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | EC certificate key on P-256, P-384 or P-521; SignatureValue raw `r \|\| s`, DER also read. No iya-sts vector signs with it; `test/sig-interop-xml.test.ts` proves it by signing and verifying here, and iya-sts accepts this library's ecdsa-sha512 requests |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | ML-DSA-44 (FIPS 204), pure, empty context | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | ML-DSA-44 certificate key (RFC 9881) |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | ML-DSA-65 (FIPS 204), pure, empty context | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | ML-DSA-65 certificate key (RFC 9881) |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | ML-DSA-87 (FIPS 204), pure, empty context | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | ML-DSA-87 certificate key (RFC 9881) |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | SLH-DSA-SHA2-128s (FIPS 205), pure, empty context | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | SLH-DSA-SHA2-128s certificate key (RFC 9909) |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s` | SLH-DSA-SHAKE-128s (FIPS 205), pure, empty context | the Response, the assertion and the ArtifactResponse (enveloped signatures); the HTTP-Redirect query signature (`SigAlg`) | SLH-DSA-SHAKE-128s certificate key (RFC 9909). No iya-sts vector signs with it; `test/sig-interop-xml.test.ts` proves it by signing and verifying here |

- **XML keys.** The identity provider's certificates come from its metadata, never from the message. A metadata certificate may hold an RSA key (2048 bits or more), an EC key on P-256, P-384 or P-521, an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key, or an SLH-DSA-SHA2-128s key; each method runs only with a key of its own kind. Digests: SHA-256, SHA-384, SHA-512.
- **Bindings.** The HTTP-Redirect query signature (`SigAlg` and `Signature`, over the query parameters exactly as they arrived) follows the XML Signature rules, through the same code (`verifySignatureValue` in `src/xml-algorithms.ts`): the same nine methods and nothing else (rsa-sha1 and unknown URIs refused); the key type bound to the method (an rsa-sha* query verifies only with an RSA key, ecdsa-sha* only with an EC key on P-256, P-384 or P-521, each ML-DSA and SLH-DSA method only with a key of exactly that parameter set); RSA keys of 2048 bits or more; ECDSA raw `r || s`, DER also read. The key is the identity provider's metadata certificate, never one from the message. `packages/saml2-sp-nodejs/test/redirect-binding.test.ts` covers it.
- **The `http://www.w3.org/2026/08/xmldsig-more#` URIs** are those of draft-eastlake-rfc9231bis-xmlsec-uris-11, an individual draft whose URIs may change.
- **Composites** (draft-ietf-jose-pq-composite-sigs): the -07 encoding (ECDSA public key `0x04 || x || y`, DER signature) and the -03 encoding (`x || y`, `r || s`) are both accepted. Both halves must verify; the ML-DSA half uses the algorithm's label as its FIPS 204 context. ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 are -03 names, not in -07. ML-DSA-44, ML-DSA-65 and ML-DSA-87 are registered (RFC 9964); the SLH-DSA and composite names are draft names and may change.
- **JWS keys.** The key is chosen by `kid` from the transmitter's JWKS, never from the token, and must fit the algorithm: `kty`, the EC curve, the OKP `crv`, and an AKP key's `alg` (required). A key whose `use` is not `sig` is not a candidate. RSA keys under 2048 bits are refused.
- **Refused.** `alg` `none`; HS256, HS384 and HS512 (a transmitter signs with its private key); a JWS header with `crit`; XML Signature with SHA-1 (rsa-sha1, ecdsa-sha1, a SHA-1 digest), HMAC or DSA.
- **Runtime.** Each algorithm has one provider, named under [Which library does the cryptography](#which-library-does-the-cryptography): [`jose`](https://github.com/panva/jose) for most JWS algorithms, `xml-crypto`'s own methods for RSA-SHA256 and RSA-SHA512, and this library's own `node:crypto` code (the OpenSSL 3.5 bundled with Node.js) for the rest. `xml-crypto` (MIT) and `@xmldom/xmldom` (MIT) parse and canonicalize the XML; `src/xml-algorithms.ts` registers exactly the methods above on each `SignedXml`, each checking the certificate's key before the provider runs. **Node.js 24.22.1 or later** (`engines` `>=24.22.1`), the release that fixes HTTP2Shell (CVE-2026-111497). Every signature algorithm works from Node.js 24.8.0 (24.7 ignores an ML-DSA context string and has no SLH-DSA). Continuous integration runs the suite on 24.22.1 as well as in the Node 26.13.1 image.
- **iya-sts ECDSA (rcbj/iya-sts#2692).** Until that defect is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested in a Response, because iya-sts omits the exclusive canonicalization transform. This library follows XML Signature and does not work around it.
- **Interop.** Every algorithm above is verified against vectors made by iya-sts's own signer, in `packages/saml2-sp-nodejs/test/fixtures/sig-interop`: `packages/saml2-sp-nodejs/test/sig-interop.test.ts` (JWS, also through the SET receiver) and `packages/saml2-sp-nodejs/test/sig-interop-xml.test.ts` (XML Signature). Each fails if an algorithm on the library's list has no passing vector.

### Signed by the library

Every request is signed with the service provider's signing key (`privateKey` and `certificate`, both required), by the method's provider (`xml-crypto` for RSA-SHA256 and RSA-SHA512, this library's `node:crypto` code for the others; `signatureValue`, `signatureMethodFor` and `digestMethodFor` in `src/xml-algorithms.ts`; the enveloped form is built by `xml-crypto` 6.4 with those methods). The SignatureMethod follows from the key; `signatureAlgorithm` (a URI or its name) chooses another that fits the key, and one that does not fit is refused when the configuration is read.

| `privateKey` | SignatureMethod (default first) | Reference DigestMethod |
|---|---|---|
| RSA, 2048 bits or more (iya-sts's product floor for XML signatures is 3072; `generate-keys` makes 3072) | `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`; `#rsa-sha384`, `#rsa-sha512` by `signatureAlgorithm` (RSASSA-PKCS1-v1_5) | `http://www.w3.org/2001/04/xmlenc#sha256`; `http://www.w3.org/2001/04/xmldsig-more#sha384` with rsa-sha384; `http://www.w3.org/2001/04/xmlenc#sha512` with rsa-sha512 |
| EC P-256, P-384, P-521 (named by the key's OID) | `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256`, `#ecdsa-sha384`, `#ecdsa-sha512`: the curve's own hash by default, another by `signatureAlgorithm`. SignatureValue raw `r` then `s` (XML Signature 1.1) | SHA-256, SHA-384 or SHA-512, the method's hash |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44`, `#ml-dsa-65`, `#ml-dsa-87` (pure, empty context; draft-eastlake-rfc9231bis-xmlsec-uris) | SHA-256, SHA-384, SHA-512 |
| SLH-DSA-SHA2-128s, SLH-DSA-SHAKE-128s | `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s`, `#slh-dsa-shake-128s` (pure, empty context) | SHA-256 |

Refused when the configuration is read: RSA under 2048 bits, EC on any other curve (secp256k1, brainpool), Ed25519 and Ed448 (iya-sts accepts `eddsa-ed25519`, but this library does not sign with it), X25519 and X448, ML-KEM, other SLH-DSA parameter sets, and a `signatureAlgorithm` the key does not fit or this library does not sign with (anything SHA-1). There is no composite XML signature (iya-sts has none).

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| `AuthnRequest` on HTTP-POST: an enveloped XML signature (`signEnveloped` in `src/signature.ts`) | the SignatureMethod and DigestMethod above; CanonicalizationMethod `http://www.w3.org/2001/10/xml-exc-c14n#`; Transforms `http://www.w3.org/2000/09/xmldsig#enveloped-signature` then `http://www.w3.org/2001/10/xml-exc-c14n#`; one Reference to the request's `ID`; `ds:Signature` after `Issuer`, with the certificate in `KeyInfo` | from the key | as the table above | `requestBinding: "post"` (or `login({ requestBinding })`), `privateKey`, `signatureAlgorithm` |
| `AuthnRequest` on HTTP-Redirect: the query string signature (SAML Bindings 3.4.4.1, `redirectQuery` in `src/bindings.ts`) | `SigAlg` = the SignatureMethod above, over `SAMLRequest=…&RelayState=…&SigAlg=…` as sent (still percent-encoded); `Signature` standard base64. The XML itself carries no signature | from the key | as above | `requestBinding: "redirect"`, `privateKey`, `signatureAlgorithm` |
| `ArtifactResolve` (HTTP-Artifact, sent over SOAP; `resolveArtifact` in `src/artifact.ts`) | the same enveloped signature as the HTTP-POST `AuthnRequest` | from the key | as above | `responseBinding: "artifact"` |
| The service provider's metadata (`metadata()`, `writeSpMetadata`), when `signMetadata` is on | the same enveloped signature, `ds:Signature` first in the `EntityDescriptor`, which then carries an `ID`. iya-sts verifies SP metadata signatures only against a trust anchor (`samlSpMetadataSigningCertificate`); once one is set it refuses unsigned metadata | off | as above | `signMetadata` |
| The certificate made by `createSelfSignedKeyPair` and `npx saml2-sp-nodejs generate-keys` (`src/x509.ts`) | self-signed: `sha256WithRSAEncryption` (1.2.840.113549.1.1.11) for RSA; `ecdsa-with-SHA256` / `-SHA384` / `-SHA512` for P-256 / P-384 / P-521; `id-ml-dsa-44/65/87` (2.16.840.1.101.3.4.3.17/18/19, RFC 9881); `id-slh-dsa-sha2-128s` (…3.20) and `id-slh-dsa-shake-128s` (…3.26, RFC 9909). An ML-KEM certificate is signed `sha256WithRSAEncryption` by a throwaway RSA-3072 key that is discarded (issuer `<cn> issuer`) | `rsa` | `--type rsa` (3072 bits by default; `--bits` 2048, 3072 or 4096), `ec-p256`, `ec-p384`, `ec-p521`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-shake-128s`, `ml-kem-512`, `ml-kem-768`, `ml-kem-1024` (written to `decryptionKey` / `decryptionCertificate` with `--config`). keyUsage: RSA `digitalSignature` + `keyEncipherment`; EC `digitalSignature` + `keyAgreement`; ML-DSA and SLH-DSA `digitalSignature`; ML-KEM `keyEncipherment` | `--type`, `--bits` / `type`, `bits` |
| The Shared Signals receiver's mutual TLS (`ssf.clientCertificate` and `ssf.clientKey`, else the SP key pair) | the TLS handshake's `CertificateVerify` is signed by Node.js's TLS stack (OpenSSL) with the scheme TLS negotiates; the library itself signs nothing | — | the certificate's key | `ssf.clientCertificate`, `ssf.clientKey` |

`test/outbound.test.ts` signs a Redirect and a POST `AuthnRequest`, an `ArtifactResolve` and signed metadata with every method above, and verifies each with the library's own verifier (`readRedirect`, `verifySigned`). It fails if a method has no passing test. With `OUTBOUND_ARTIFACTS_DIR` set, it also writes them for iya-sts's harness (`sig-interop-vectors/outbound/tools/sts-verify.mjs`), which accepts all 44 in both development and product mode. There are no single logout messages: the library sends no `LogoutRequest` or `LogoutResponse`. The embedded PEP's RFC 7523 assertion and DPoP proofs are signed by the optional `iya-pep` package with `pep.assertionKey`, not by this library.

## Encryption algorithms

The library decrypts; it never encrypts. `decryptElement` in `src/encryption.ts` decides what is accepted; [`xml-encryption`](https://github.com/auth0/node-xml-encryption) decrypts RSA-OAEP with AES-128 or AES-256 content, and this library's own `node:crypto` code everything else (see [Which library does the cryptography](#which-library-does-the-cryptography)), with the service provider's decryption key: `decryptionKey` (with `decryptionCertificate`), or else an RSA `privateKey` (the signing key, as before). An EC, ML-DSA or SLH-DSA `privateKey` decrypts nothing unless `decryptionKey` names a key (it may be the same EC key). The decryption key's type picks the key management:

| Decryption key | Key management accepted | Refused when the configuration is read |
|---|---|---|
| RSA, 2048 bits or more | RSA-OAEP key transport: `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` (SHA-1, MGF1-SHA-1), `http://www.w3.org/2009/xmlenc11#rsa-oaep` with `DigestMethod` `http://www.w3.org/2000/09/xmldsig#sha1` (the default), `http://www.w3.org/2001/04/xmlenc#sha256`, `http://www.w3.org/2001/04/xmldsig-more#sha384` or `http://www.w3.org/2001/04/xmlenc#sha512`, and `xenc11:MGF` `http://www.w3.org/2009/xmlenc11#mgf1sha1` (the default), `#mgf1sha256`, `#mgf1sha384` or `#mgf1sha512`, the two chosen independently (OAEP is decoded by the library over the raw RSA result); `OAEPparams` is the label | RSA under 2048 bits |
| EC P-256, P-384 or P-521 (named by the key's OID) | `http://www.w3.org/2009/xmlenc11#ECDH-ES` key agreement (`xenc:AgreementMethod` in the `EncryptedKey`'s `KeyInfo`; the originator's `dsig11:ECKeyValue` must be on the key's curve), `http://www.w3.org/2009/xmlenc11#ConcatKDF` with `DigestMethod` SHA-256, SHA-384 or SHA-512 (`AlgorithmID`, `PartyUInfo`, `PartyVInfo`, `SuppPubInfo`, `SuppPrivInfo` as XML Encryption 1.1 defines them), and the derived key unwrapping the content key with `http://www.w3.org/2001/04/xmlenc#kw-aes128`, `#kw-aes192` or `#kw-aes256` (RFC 3394) | any other curve (secp256k1, brainpool) |
| ML-KEM-512, ML-KEM-768 or ML-KEM-1024 (FIPS 203; certificate SPKI `id-alg-ml-kem-*`, RFC 9935) | `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024` (the key's own), with `xenc11:KeyDerivationMethod` `http://www.w3.org/2021/04/xmldsig-more#hkdf`: the shared secret from decapsulating the `CipherValue` (which must be the parameter set's ciphertext length) is the HKDF input key, `HKDFParams` `PRF` `http://www.w3.org/2001/04/xmldsig-more#hmac-sha256` (what iya-sts writes), `#hmac-sha384` or `#hmac-sha512`, `Salt` (absent: zeros), `Info`, and `KeyLength`, which must be the content cipher's key length; the HKDF output is the content key (nothing is wrapped). This is iya-sts's form (draft-eastlake-rfc9231bis-xmlsec-uris; XML Encryption 1.1 has no KEM) | — |
| anything else (Ed25519, X25519, ML-DSA, DSA) | — | refused |

**Decrypted (received).** A Response must hold exactly one assertion, plain or encrypted, and the decrypted assertion is then checked like a plain one (its own signature required by default). No JWE is decrypted: a Security Event Token must be a compact JWS.

| What | Content encryption | Refused | Config |
|---|---|---|---|
| An `EncryptedAssertion` in the `Response` (on any of the three response bindings); an `EncryptedID` in the assertion's `Subject`; an `EncryptedAttribute` in an `AttributeStatement`. `decryptElement` also reads a bare `xenc:EncryptedData`. The `EncryptedKey` may be in the `EncryptedData`'s `KeyInfo` or beside it; when there are several, the first that opens with this key is used | `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm` (12-byte IV, 16-byte tag). With `allowCbcEncryption`: `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` (16-byte IV; XML Encryption padding: only the last octet, the pad length 1 to 16, is read, the other pad octets may be anything). The content key must be the cipher's length | AES-CBC unless `allowCbcEncryption` is on (it is unauthenticated); RSA PKCS#1 v1.5 key transport (`http://www.w3.org/2001/04/xmlenc#rsa-1_5`); a key management that is not the key's type; DH; 3DES (`tripledes-cbc`); any other URI | `decryptionKey` and `decryptionCertificate` (both or neither), else an RSA `privateKey`. `wantAssertionsEncrypted` (default `false`) refuses an assertion that is not encrypted, and needs a decryption key. `allowCbcEncryption` (default `false`). Something encrypted with no decryption key fails with `decryption`, naming the missing key |

**One error.** Every decryption failure (a wrong key, a key of the wrong type, a bad tag, bad CBC padding, an unknown algorithm, CBC without the opt-in) is the same `SamlError` with code `decryption` and the message `the encrypted XML could not be decrypted` (`DECRYPTION_FAILED`), so that a sender learns nothing about why; the reason is the error's `cause`, for the service provider's own log.

**Encrypted (sent):** nothing.

**Published:** with a decryption key, `writeSpMetadata` puts its certificate in `<md:KeyDescriptor use="encryption">` with exactly what the library accepts with that key (`encryptionMethods`): `http://www.w3.org/2009/xmlenc11#aes256-gcm`, `#aes192-gcm`, `#aes128-gcm`, then, with `allowCbcEncryption` only, `http://www.w3.org/2001/04/xmlenc#aes256-cbc`, `#aes192-cbc`, `#aes128-cbc`, then, for RSA, `http://www.w3.org/2009/xmlenc11#rsa-oaep` and `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`; for EC, `http://www.w3.org/2009/xmlenc11#ECDH-ES` and `http://www.w3.org/2001/04/xmlenc#kw-aes256`, `#kw-aes192`, `#kw-aes128`; for ML-KEM, the key's `http://www.w3.org/2026/08/xmldsig-more#ml-kem-*`. iya-sts ignores `md:EncryptionMethod` and chooses by the certificate's key type. The signing certificate is in its own `<md:KeyDescriptor use="signing">`; with no decryption key there is no encryption `KeyDescriptor`.

**With iya-sts.** iya-sts encrypts to the metadata's encryption certificate: AES-256-GCM (default) or AES-128-GCM content; RSA-OAEP for an RSA key, ML-KEM with HKDF-SHA256 for an ML-KEM key. **An EC encryption key in the metadata makes iya-sts refuse the whole metadata until [rcbj/iya-sts#2710](https://github.com/rcbj/iya-sts/issues/2710)**: with an EC decryption key, have the operator set the realm's `samlEncryptionCertificate` for this service provider instead of importing the metadata (an EC signing key alone is safe: it is published only as `use="signing"`) (iya-sts then encrypts by ECDH-ES, which this library decrypts). To make an ML-KEM key pair: `npx saml2-sp-nodejs generate-keys --config saml.json --type ml-kem-768` (written where `decryptionKey` and `decryptionCertificate` point); or with OpenSSL 3.5, `openssl genpkey -algorithm ML-KEM-768 -out rp.key`, `openssl pkey -in rp.key -pubout -out rp.pub`, then a certificate for it signed by any CA key, for example a throwaway RSA one: `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out ca.key`, `openssl req -new -x509 -key ca.key -subj /CN=ca -out ca.crt`, `openssl x509 -new -force_pubkey rp.pub -subj /CN=rp -CA ca.crt -CAkey ca.key -ext keyUsage=critical,keyEncipherment -days 1095 -out rp.crt`. `test/xmlenc.test.ts` decrypts every assertion iya-sts made for the vectors in `test/fixtures/outbound-xmlenc` (ML-KEM-512/768/1024, RSA-OAEP both forms, ECDH-ES P-256) and every key management and content cipher above, and fails if one has no passing test.

TLS is Node.js's (`node:tls`), not the library's.

## Which library does the cryptography

One table, `src/crypto/algorithms.ts`, names the provider of each algorithm: **standard** is a maintained library, **iya** is this library's own `node:crypto` code, kept for what no released version of that library supports yet. Everything else (which algorithms are accepted, key sizes and curves, choosing the key by `kid` from the JWKS, the refusals, the one decryption error, the checks against signature wrapping) is decided above both providers and is the same whichever runs. `packages/saml2-sp-nodejs/test/crypto-providers.test.ts` lists every iya row with the library release expected to support it, so moving one is a one-line change that the interop vectors then prove.

| What | Standard (library) | Iya (own `node:crypto` code) |
|---|---|---|
| JWS (`jose` ^6.3.1) | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `EdDSA` with an Ed25519 key, `Ed25519`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | `ES256K`, `EdDSA` with an Ed448 key, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, every composite |
| XML SignatureMethod (`xml-crypto` ^6.4.0) | `rsa-sha256`, `rsa-sha512` | `rsa-sha384`, `ecdsa-sha256`, `ecdsa-sha384`, `ecdsa-sha512`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-shake-128s` |
| Reference DigestMethod (`xml-crypto`) | SHA-256, SHA-512 | SHA-384 |
| XML Encryption key transport (`xml-encryption` ^6.0.2) | `rsa-oaep-mgf1p` and xmlenc11 `rsa-oaep` (any accepted MGF1 hash, the OAEP label) with a SHA-1, SHA-256 or SHA-512 digest | RSA-OAEP with a SHA-384 digest; ECDH-ES with ConcatKDF and AES key wrap; ML-KEM with HKDF |
| XML Encryption content (`xml-encryption`) | AES-128-GCM, AES-256-GCM; AES-128-CBC and AES-256-CBC with `allowCbcEncryption` | AES-192-GCM, AES-192-CBC |

An encrypted element is decrypted by `xml-encryption` only when its key transport, the OAEP digest and the content cipher all have a standard row; otherwise this library's own code decrypts both the key and the content. `jose` has no plug-in interface, so a token is routed by its `alg` (and, for `EdDSA`, by the key's `crv`) before `jose` is called. On Node.js, `jose`'s ML-DSA uses the Web Cryptography API's ML-DSA, which Node.js 24.7 and later provide.

**Other cryptography:** request `ID`s (`AuthnRequest`, `ArtifactResolve`), 20 random bytes from `node:crypto` `randomBytes`; the artifact's `SourceID` checked against the SHA-1 of the identity provider's entityID (SAML Bindings 3.6.4, an identifier, not a signature); Reference digests `sha256`, `sha384`, `sha512` (SHA-1 refused) in signature verification; the PEP-key check's RFC 7638 SHA-256 thumbprint; the generated certificate's subjectKeyIdentifier, SHA-1 of the public key (RFC 5280 method 1).
