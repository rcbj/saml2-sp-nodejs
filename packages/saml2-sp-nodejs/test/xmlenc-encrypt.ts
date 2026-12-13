// A test-only XML Encryption 1.1 encryptor, written from the specifications (XML Encryption 1.1, NIST
// SP 800-56A ConcatKDF, RFC 3394, FIPS 203, RFC 5869, draft-eastlake-rfc9231bis-xmlsec-uris) and
// independent of src/encryption.ts, so that every key method and content cipher the library accepts can
// be produced, including the ones iya-sts does not send (AES-192-GCM, kw-aes128, SHA-384 ConcatKDF, the
// HKDF PRFs, an OAEP whose digest and MGF1 hash differ).

import {
  constants, createCipheriv, createHash, createPublicKey, diffieHellman, encapsulate, generateKeyPairSync, hkdfSync,
  publicEncrypt, randomBytes, type KeyObject,
} from 'node:crypto';

export type Cipher = 'aes128-gcm' | 'aes192-gcm' | 'aes256-gcm' | 'aes128-cbc' | 'aes192-cbc' | 'aes256-cbc';
const CIPHER_URI: Record<Cipher, string> = {
  'aes128-gcm': 'http://www.w3.org/2009/xmlenc11#aes128-gcm',
  'aes192-gcm': 'http://www.w3.org/2009/xmlenc11#aes192-gcm',
  'aes256-gcm': 'http://www.w3.org/2009/xmlenc11#aes256-gcm',
  'aes128-cbc': 'http://www.w3.org/2001/04/xmlenc#aes128-cbc',
  'aes192-cbc': 'http://www.w3.org/2001/04/xmlenc#aes192-cbc',
  'aes256-cbc': 'http://www.w3.org/2001/04/xmlenc#aes256-cbc',
};
const DIGEST_URI: Record<string, string> = {
  sha1: 'http://www.w3.org/2000/09/xmldsig#sha1',
  sha256: 'http://www.w3.org/2001/04/xmlenc#sha256',
  sha384: 'http://www.w3.org/2001/04/xmldsig-more#sha384',
  sha512: 'http://www.w3.org/2001/04/xmlenc#sha512',
};

export interface EncryptOptions {
  cipher?: Cipher;
  /** RSA: the OAEP form. `mgf1p` is SHA-1 for both; otherwise xmlenc11#rsa-oaep with these hashes. */
  oaep?: 'mgf1p' | { digest: string; mgf: string };
  /** EC: the AES key wrap size and the ConcatKDF digest. */
  kw?: 128 | 192 | 256;
  kdfDigest?: string;
  /** ML-KEM: the HKDF PRF hash, and a wrong KeyLength to write. */
  prf?: string;
  keyLength?: number;
  /** CBC: fill the pad with random octets (XML Encryption allows it) instead of PKCS#7's. */
  randomPad?: boolean;
  /** The wrapper element; null for a bare EncryptedData. */
  wrapper?: string | null;
}

function mgf1(seed: Buffer, length: number, hash: string): Buffer {
  const out: Buffer[] = [];
  for (let i = 0; Buffer.concat(out).length < length; i++) {
    const c = Buffer.alloc(4);
    c.writeUInt32BE(i);
    out.push(createHash(hash).update(seed).update(c).digest());
  }
  return Buffer.concat(out).subarray(0, length);
}

/** RSA-OAEP (RFC 8017 7.1.1) by hand, so that the digest and the MGF1 hash may differ. */
function oaepEncrypt(key: KeyObject, message: Buffer, digest: string, mgf: string): Buffer {
  const k = Math.ceil(key.asymmetricKeyDetails!.modulusLength! / 8);
  const hLen = createHash(digest).digest().length;
  const lHash = createHash(digest).digest();
  const ps = Buffer.alloc(k - message.length - 2 * hLen - 2);
  const db = Buffer.concat([lHash, ps, Buffer.from([1]), message]);
  const seed = randomBytes(hLen);
  const maskedDb = Buffer.from(db.map((b, i) => b ^ mgf1(seed, db.length, mgf)[i]!));
  const maskedSeed = Buffer.from(seed.map((b, i) => b ^ mgf1(maskedDb, hLen, mgf)[i]!));
  return publicEncrypt({ key, padding: constants.RSA_NO_PADDING }, Buffer.concat([Buffer.from([0]), maskedSeed, maskedDb]));
}

const CURVE_URN: Record<string, string> = { prime256v1: 'urn:oid:1.2.840.10045.3.1.7', secp384r1: 'urn:oid:1.3.132.0.34', secp521r1: 'urn:oid:1.3.132.0.35' };

/** Encrypts `plain` to `recipient` (a public key) and returns the XML. */
export function encryptXml(plain: string, recipient: KeyObject, options: EncryptOptions = {}): string {
  const cipher = options.cipher ?? 'aes256-gcm';
  const keyLength = Number(cipher.slice(3, 6)) / 8;
  const type = recipient.asymmetricKeyType!;
  let cek = randomBytes(keyLength);
  let keyXml: string;
  if (type === 'rsa') {
    const oaep = options.oaep ?? { digest: 'sha256', mgf: 'sha256' };
    const wrapped = oaep === 'mgf1p' ? oaepEncrypt(recipient, cek, 'sha1', 'sha1') : oaepEncrypt(recipient, cek, oaep.digest, oaep.mgf);
    const method = oaep === 'mgf1p'
      ? '<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/>'
      : `<xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep"><ds:DigestMethod Algorithm="${DIGEST_URI[oaep.digest]}"/><xenc11:MGF Algorithm="http://www.w3.org/2009/xmlenc11#mgf1${oaep.mgf}"/></xenc:EncryptionMethod>`;
    keyXml = `<xenc:EncryptedKey>${method}<xenc:CipherData><xenc:CipherValue>${wrapped.toString('base64')}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>`;
  } else if (type === 'ec') {
    const curve = recipient.asymmetricKeyDetails!.namedCurve!;
    const kw = options.kw ?? 256;
    const kwUri = `http://www.w3.org/2001/04/xmlenc#kw-aes${kw}`;
    const digest = options.kdfDigest ?? 'sha256';
    const eph = generateKeyPairSync('ec', { namedCurve: curve });
    const z = diffieHellman({ privateKey: eph.privateKey, publicKey: recipient });
    const algId = Buffer.from(kwUri, 'ascii');
    const blocks: Buffer[] = [];
    for (let i = 1; Buffer.concat(blocks).length < kw / 8; i++) {
      const c = Buffer.alloc(4);
      c.writeUInt32BE(i);
      blocks.push(createHash(digest).update(c).update(z).update(algId).digest());
    }
    const kek = Buffer.concat(blocks).subarray(0, kw / 8);
    const wrap = createCipheriv(`id-aes${kw}-wrap`, kek, Buffer.from('A6A6A6A6A6A6A6A6', 'hex'));
    const wrapped = Buffer.concat([wrap.update(cek), wrap.final()]);
    const jwk = eph.publicKey.export({ format: 'jwk' });
    const point = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, 'base64url'), Buffer.from(jwk.y!, 'base64url')]);
    keyXml = `<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="${kwUri}"/><ds:KeyInfo><xenc:AgreementMethod Algorithm="http://www.w3.org/2009/xmlenc11#ECDH-ES">`
      + `<xenc11:KeyDerivationMethod Algorithm="http://www.w3.org/2009/xmlenc11#ConcatKDF"><xenc11:ConcatKDFParams AlgorithmID="00${algId.toString('hex').toUpperCase()}" PartyUInfo="00" PartyVInfo="00"><ds:DigestMethod Algorithm="${DIGEST_URI[digest]}"/></xenc11:ConcatKDFParams></xenc11:KeyDerivationMethod>`
      + `<xenc:OriginatorKeyInfo><ds:KeyValue><dsig11:ECKeyValue xmlns:dsig11="http://www.w3.org/2009/xmldsig11#"><dsig11:NamedCurve URI="${CURVE_URN[curve]}"/><dsig11:PublicKey>${point.toString('base64')}</dsig11:PublicKey></dsig11:ECKeyValue></ds:KeyValue></xenc:OriginatorKeyInfo>`
      + `</xenc:AgreementMethod></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>${wrapped.toString('base64')}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>`;
  } else if (type.startsWith('ml-kem-')) {
    const kemUri = `http://www.w3.org/2026/08/xmldsig-more#${type}`;
    const prf = options.prf ?? 'sha256';
    const info = Buffer.from(`${kemUri}|${CIPHER_URI[cipher]}`, 'ascii');
    const { sharedKey, ciphertext } = encapsulate(recipient);
    cek = Buffer.from(hkdfSync(prf, sharedKey, Buffer.alloc(0), info, keyLength));
    keyXml = `<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="${kemUri}"><xenc11:KeyDerivationMethod Algorithm="http://www.w3.org/2021/04/xmldsig-more#hkdf">`
      + `<dsig-more:HKDFParams xmlns:dsig-more="http://www.w3.org/2021/04/xmldsig-more#"><dsig-more:PRF Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-${prf}"/><dsig-more:Info>${info.toString('base64')}</dsig-more:Info><dsig-more:KeyLength>${options.keyLength ?? keyLength}</dsig-more:KeyLength></dsig-more:HKDFParams>`
      + `</xenc11:KeyDerivationMethod></xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>${Buffer.from(ciphertext).toString('base64')}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>`;
  } else {
    throw new Error(`no encryption to a ${type} key`);
  }
  let body: Buffer;
  if (cipher.endsWith('gcm')) {
    const iv = randomBytes(12);
    const c = createCipheriv(`aes-${keyLength * 8}-gcm` as 'aes-256-gcm', cek, iv);
    body = Buffer.concat([iv, c.update(plain, 'utf8'), c.final(), c.getAuthTag()]);
  } else {
    const iv = randomBytes(16);
    const data = Buffer.from(plain, 'utf8');
    const pad = 16 - (data.length % 16);
    const padding = options.randomPad ? Buffer.concat([randomBytes(pad - 1), Buffer.from([pad])]) : Buffer.alloc(pad, pad);
    const c = createCipheriv(`aes-${keyLength * 8}-cbc`, cek, iv);
    c.setAutoPadding(false);
    body = Buffer.concat([iv, c.update(Buffer.concat([data, padding])), c.final()]);
  }
  const data = '<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Type="http://www.w3.org/2001/04/xmlenc#Element">'
    + `<xenc:EncryptionMethod Algorithm="${CIPHER_URI[cipher]}"/>`
    + `<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">${keyXml}</ds:KeyInfo>`
    + `<xenc:CipherData><xenc:CipherValue>${body.toString('base64')}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>`;
  const wrapper = options.wrapper === undefined ? 'EncryptedAssertion' : options.wrapper;
  return wrapper === null ? data : `<saml:${wrapper} xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">${data}</saml:${wrapper}>`;
}

/** The public key of a certificate or private key PEM. */
export function publicOf(pem: string): KeyObject {
  return createPublicKey(pem);
}
