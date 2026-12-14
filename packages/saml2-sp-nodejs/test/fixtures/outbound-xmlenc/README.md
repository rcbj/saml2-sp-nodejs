# outbound-xmlenc

Copied unchanged from `sig-interop-vectors/outbound/xmlenc/` (iya-sts image `iya-sts:outbound-5a5d6aa`).
Each file is a `saml:EncryptedAssertion` iya-sts made for an SP encryption certificate (ML-KEM-512/768/1024
with AES-256-GCM, ML-KEM-768 with AES-128-GCM, RSA with `rsa-oaep` and `rsa-oaep-mgf1p`, EC P-256 with
ECDH-ES), with the recipient certificate, its TEST private key, and the plaintext. The keys were made for
these vectors only and protect nothing. Data only: no iya-sts code is in this repository.
`test/xmlenc.test.ts` decrypts every one.
