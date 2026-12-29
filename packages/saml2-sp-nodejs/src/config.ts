// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The configuration: seven settings, four of them with defaults. Everything else this service provider
// needs is in the identity provider's metadata, which the configuration names.

import { createPrivateKey, X509Certificate, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, isAbsolute, resolve } from 'node:path';
import { decryptionKeyProblem } from './encryption.ts';
import { SamlError } from './errors.ts';
import { signatureMethodFor } from './xml-algorithms.ts';
import { pepSection } from './pep/saml-pep.ts';

export type RequestBinding = 'redirect' | 'post';
export type ResponseBinding = 'post' | 'redirect' | 'artifact';

/**
 * The configuration, as a JSON file holds it. File paths are relative to the file.
 *
 * ```json
 * {
 *   "entityId": "https://app.example.com/saml/metadata",
 *   "acsUrl": "https://app.example.com/saml/acs",
 *   "privateKey": "keys/sp.key",
 *   "certificate": "keys/sp.crt",
 *   "idpMetadata": "https://idp.example.com/saml2/metadata"
 * }
 * ```
 */
export interface SamlConfig {
  /** This service provider's entityID. Its metadata URL is the usual choice. */
  entityId: string;
  /** The assertion consumer service: where the identity provider sends the browser back. */
  acsUrl: string;
  /**
   * The private key every request is signed with: a PEM file path, or the PEM. RSA (2048 bits or more;
   * iya-sts in product wants 3072), EC P-256/P-384/P-521, ML-DSA-44/65/87, SLH-DSA-SHA2-128s or
   * SLH-DSA-SHAKE-128s. An RSA key also decrypts, unless `decryptionKey` is set.
   */
  privateKey: string;
  /** The certificate for that key: a PEM file path, or the PEM. Published as the signing key. */
  certificate: string;
  /**
   * The XML Signature method requests are signed with: a URI or its name (`rsa-sha384`, `ecdsa-sha512`,
   * `ml-dsa-65`). Default: from the key (RSA rsa-sha256; EC the curve's ECDSA hash; ML-DSA and SLH-DSA
   * their own). It must fit the key.
   */
  signatureAlgorithm?: string;
  /**
   * The key encrypted assertions are decrypted with, when it is not the RSA `privateKey`: RSA (2048 bits
   * or more), EC P-256/P-384/P-521 (ECDH-ES), or ML-KEM-512/768/1024. A PEM file path, or the PEM. Goes
   * with `decryptionCertificate`, which the metadata publishes as the encryption key. iya-sts refuses
   * metadata whose encryption key is EC until rcbj/iya-sts#2710.
   */
  decryptionKey?: string;
  /** The certificate for `decryptionKey`. */
  decryptionCertificate?: string;
  /** Accept AES-CBC encrypted content (unauthenticated), and advertise it. Default false: AES-GCM only. */
  allowCbcEncryption?: boolean;
  /** Sign this service provider's metadata (enveloped, with `privateKey`). Default false. */
  signMetadata?: boolean;
  /** The identity provider's metadata: an http(s) URL, a file path, or the XML itself. */
  idpMetadata: string;
  /** The binding the AuthnRequest is sent on. Default `redirect`. */
  requestBinding?: RequestBinding;
  /** The binding the identity provider is asked to send the Response on. Default `post`. */
  responseBinding?: ResponseBinding;

  /** PEM certificate(s) to trust for TLS to the identity provider (metadata URL, artifact resolution), beyond node's own store: a file path or the PEM. */
  idpCa?: string;
  /** For metadata that is an aggregate: the identity provider's entityID. */
  idpEntityId?: string;
  /** The `NameIDPolicy` Format to ask for. Default: none, the identity provider decides. */
  nameIdFormat?: string;
  /** How far the two clocks may disagree, in seconds. Default 60. */
  clockSkewSeconds?: number;
  /** Refuse a Response whose assertion is not signed itself, even when the Response is. Default true. */
  wantAssertionsSigned?: boolean;
  /** Refuse a Response whose assertion is not encrypted (an EncryptedAssertion) to this service provider's key. Default false. */
  wantAssertionsEncrypted?: boolean;
  /** Accept a Response nobody asked for (identity-provider-initiated sign-in). Default false. */
  allowUnsolicited?: boolean;
  /**
   * Receive CAEP and RISC. Default true. `false` tells the application not to start a receiver and not to
   * contact a transmitter. SAML sign-in does not use it. This service provider does not start a receiver.
   */
  signals?: boolean;
  /**
   * The Shared Signals transmitter, and optionally the receiver's own TLS client certificate. Both of
   * `clientCertificate` and `clientKey`, or neither (then the receiver presents this service provider's key).
   */
  ssf?: {
    transmitter?: string;
    clientCertificate?: string;
    clientKey?: string;
    addSubjects?: boolean;
    pollIntervalMs?: number;
    [key: string]: unknown;
  };
  /**
   * The embedded PEP. Absent, or null, means decisions are Unavailable. `assertionKey` is a PEM file of
   * the PEP's own key, never this service provider's `privateKey` and never `ssf.clientKey`.
   */
  pep?: Record<string, unknown> | null;
}

/** The configuration with its files read and its defaults filled in. */
export interface ResolvedConfig {
  entityId: string;
  acsUrl: string;
  privateKey: KeyObject;
  /** The private key's PEM, for the PEP's thumbprint check. It is not logged. */
  privateKeyPem: string;
  certificate: X509Certificate;
  /** The SignatureMethod URI requests are signed with. */
  signatureAlgorithm: string;
  /** The key encrypted content is decrypted with: `decryptionKey`, else an RSA `privateKey`. */
  decryptionKey?: KeyObject;
  /** Its certificate, published as the encryption key. */
  decryptionCertificate?: X509Certificate;
  allowCbcEncryption: boolean;
  signMetadata: boolean;
  idpMetadata: string;
  requestBinding: RequestBinding;
  responseBinding: ResponseBinding;
  idpCa?: string;
  idpEntityId?: string;
  nameIdFormat?: string;
  clockSkewMs: number;
  wantAssertionsSigned: boolean;
  wantAssertionsEncrypted: boolean;
  allowUnsolicited: boolean;
  /** Present only when CAEP and RISC are off. Omitted means on: test `signals !== false`. */
  signals?: false;
  /** The `pep` section with paths made absolute and defaults filled in. Absent when there is no section. */
  pep?: Record<string, unknown>;
  /** The receiver's TLS client certificate, PEM, when `ssf` names one. */
  ssfClientCertificate?: string;
  /** The receiver's TLS client key, PEM, when `ssf` names one. */
  ssfClientKey?: string;
}

const looksLikePem = (v: string) => v.includes('-----BEGIN ');

const PRIVATE_KEY_MEMBERS = ['privateKeyPem', 'ssfClientKey'] as const;

/**
 * The two PEM private keys stay ordinary enumerable members (so `{ ...config }` and every reader are
 * as before), and util.inspect and JSON.stringify of the configuration show `[redacted]` in their place.
 * The two methods are non-enumerable, so a spread does not copy them.
 */
function redactPrivateKeys(config: ResolvedConfig): void {
  const view = (): Record<string, unknown> => {
    const copy: Record<string, unknown> = { ...config };
    for (const name of PRIVATE_KEY_MEMBERS) if (name in copy) copy[name] = '[redacted]';
    return copy;
  };
  Object.defineProperty(config, 'toJSON', { value: view, enumerable: false });
  Object.defineProperty(config, Symbol.for('nodejs.util.inspect.custom'), {
    value: (depth: number, options: object, inspect: (v: unknown, o: object) => string) => inspect(view(), options),
    enumerable: false,
  });
}

function material(value: string, baseDir: string, what: string): string {
  if (looksLikePem(value)) return value;
  const path = isAbsolute(value) ? value : resolve(baseDir, value);
  try {
    return readFileSync(path, 'utf8');
  } catch (err) {
    throw new SamlError('config', `${what} is neither a PEM nor a readable file (${path})`, { cause: err });
  }
}

function absoluteUrl(value: unknown, what: string): string {
  if (typeof value !== 'string' || !value.trim()) throw new SamlError('config', `${what} is required`);
  try {
    const u = new URL(value);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('not http(s)');
  } catch {
    throw new SamlError('config', `${what} must be an absolute http(s) URL, not ${value}`);
  }
  return value;
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[], dflt: T, what: string): T {
  if (value === undefined || value === null || value === '') return dflt;
  if (!allowed.includes(value as T)) throw new SamlError('config', `${what} must be one of ${allowed.join(', ')}, not ${String(value)}`);
  return value as T;
}

/** Checks a configuration and reads its key, certificate and CA files, relative to `baseDir`. */
export function resolveConfig(config: SamlConfig, baseDir = process.cwd()): ResolvedConfig {
  if (!config || typeof config !== 'object') throw new SamlError('config', 'the configuration must be an object');
  const entityId = config.entityId;
  if (typeof entityId !== 'string' || !entityId.trim()) throw new SamlError('config', 'entityId is required');
  const acsUrl = absoluteUrl(config.acsUrl, 'acsUrl');
  if (typeof config.privateKey !== 'string' || typeof config.certificate !== 'string') {
    throw new SamlError('config', 'privateKey and certificate are required: every AuthnRequest is signed');
  }
  let privateKey: KeyObject;
  let privateKeyPem: string;
  let certificate: X509Certificate;
  try {
    privateKeyPem = material(config.privateKey, baseDir, 'privateKey');
    privateKey = createPrivateKey(privateKeyPem);
    certificate = new X509Certificate(material(config.certificate, baseDir, 'certificate'));
  } catch (err) {
    if (err instanceof SamlError) throw err;
    throw new SamlError('config', `the private key or certificate cannot be read: ${(err as Error).message}`, { cause: err });
  }
  if (privateKey.asymmetricKeyType === 'rsa' && (privateKey.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) {
    throw new SamlError('config', `the private key is RSA of ${privateKey.asymmetricKeyDetails?.modulusLength} bits; at least 2048 are required`);
  }
  let signatureAlgorithm: string;
  try {
    signatureAlgorithm = signatureMethodFor(privateKey, config.signatureAlgorithm);
  } catch (err) {
    throw new SamlError('config', (err as Error).message, { cause: err });
  }
  if (!certificate.checkPrivateKey(privateKey)) throw new SamlError('config', 'the certificate is not for the private key');
  let decryptionKey: KeyObject | undefined;
  let decryptionCertificate: X509Certificate | undefined;
  if ((config.decryptionKey === undefined) !== (config.decryptionCertificate === undefined)) {
    throw new SamlError('config', 'decryptionKey and decryptionCertificate go together: give both or neither');
  }
  if (config.decryptionKey !== undefined && config.decryptionCertificate !== undefined) {
    try {
      decryptionKey = createPrivateKey(material(config.decryptionKey, baseDir, 'decryptionKey'));
      decryptionCertificate = new X509Certificate(material(config.decryptionCertificate, baseDir, 'decryptionCertificate'));
    } catch (err) {
      if (err instanceof SamlError) throw err;
      throw new SamlError('config', `the decryption key or certificate cannot be read: ${(err as Error).message}`, { cause: err });
    }
    const problem = decryptionKeyProblem(decryptionKey);
    if (problem) throw new SamlError('config', `decryptionKey cannot decrypt assertions: ${problem}`);
    if (!decryptionCertificate.checkPrivateKey(decryptionKey)) throw new SamlError('config', 'decryptionCertificate is not for decryptionKey');
  } else if (privateKey.asymmetricKeyType === 'rsa') {
    // An RSA signing key decrypts too, as before. An EC one does not by default: its certificate in the
    // metadata as an encryption key makes iya-sts refuse the metadata (rcbj/iya-sts#2710).
    decryptionKey = privateKey;
    decryptionCertificate = certificate;
  }
  if (config.wantAssertionsEncrypted && !decryptionKey) {
    throw new SamlError('config', 'wantAssertionsEncrypted needs a decryption key: decryptionKey and decryptionCertificate, or an RSA privateKey');
  }
  if (typeof config.idpMetadata !== 'string' || !config.idpMetadata.trim()) throw new SamlError('config', 'idpMetadata is required');
  let idpMetadata = config.idpMetadata.trim();
  if (!/^https?:\/\//.test(idpMetadata) && !idpMetadata.startsWith('<')) {
    idpMetadata = isAbsolute(idpMetadata) ? idpMetadata : resolve(baseDir, idpMetadata);
  }
  const skew = config.clockSkewSeconds ?? 60;
  if (typeof skew !== 'number' || !Number.isFinite(skew) || skew < 0 || skew > 600) {
    throw new SamlError('config', 'clockSkewSeconds must be a number from 0 to 600');
  }
  // Omitted or true is not copied onto the resolved object, so a caller tests `signals !== false`.
  const signals = (config as { signals?: unknown }).signals;
  if (signals !== undefined && typeof signals !== 'boolean') throw new SamlError('config', 'signals must be true or false');
  const out: ResolvedConfig = {
    entityId,
    acsUrl,
    privateKey,
    privateKeyPem,
    certificate,
    signatureAlgorithm,
    ...(decryptionKey && decryptionCertificate ? { decryptionKey, decryptionCertificate } : {}),
    allowCbcEncryption: config.allowCbcEncryption ?? false,
    signMetadata: config.signMetadata ?? false,
    idpMetadata,
    requestBinding: oneOf(config.requestBinding, ['redirect', 'post'] as const, 'redirect', 'requestBinding'),
    responseBinding: oneOf(config.responseBinding, ['post', 'redirect', 'artifact'] as const, 'post', 'responseBinding'),
    clockSkewMs: skew * 1000,
    wantAssertionsSigned: config.wantAssertionsSigned ?? true,
    wantAssertionsEncrypted: config.wantAssertionsEncrypted ?? false,
    allowUnsolicited: config.allowUnsolicited ?? false,
  };
  if (signals === false) out.signals = false;
  if (config.idpCa) out.idpCa = material(config.idpCa, baseDir, 'idpCa');
  if (config.idpEntityId) out.idpEntityId = config.idpEntityId;
  if (config.nameIdFormat) out.nameIdFormat = config.nameIdFormat;
  const client = ssfClient(config.ssf, baseDir);
  if (client) {
    out.ssfClientCertificate = client.certificate;
    out.ssfClientKey = client.key;
  }
  const pep = pepSection(config, baseDir, out.idpCa);
  if (pep) out.pep = pep;
  redactPrivateKeys(out);
  return out;
}

/**
 * `ssf.clientCertificate` and `ssf.clientKey`: both or neither. PEM text or a path. The pair must
 * parse as an X.509 certificate and a PKCS#8 key (EC or RSA). A key that is not the certificate's
 * is refused by the TLS handshake, not here.
 */
function ssfClient(ssf: SamlConfig['ssf'], baseDir: string): { certificate: string; key: string } | undefined {
  if (!ssf || typeof ssf !== 'object' || Array.isArray(ssf)) return undefined;
  for (const name of ['clientCertificate', 'clientKey'] as const) {
    if (Object.prototype.hasOwnProperty.call(ssf, name) && ssf[name] != null && typeof ssf[name] !== 'string') {
      throw new SamlError('config', `ssf.${name} must be a PEM, a file path or a placeholder`);
    }
  }
  const cert = text(ssf.clientCertificate);
  const key = text(ssf.clientKey);
  if (!cert && !key) return undefined;
  if (!cert || !key) {
    throw new SamlError('config', 'ssf.clientCertificate and ssf.clientKey go together: give both, or neither to use the SP key pair');
  }
  const certPem = material(cert, baseDir, 'ssf.clientCertificate');
  const keyPem = material(key, baseDir, 'ssf.clientKey');
  requireTlsClientIdentity(certPem, keyPem);
  return { certificate: certPem, key: keyPem };
}

function text(value: unknown): string | undefined {
  if (typeof value !== 'string' || !value.trim()) return undefined;
  return value.trim();
}

function requireTlsClientIdentity(certPem: string, keyPem: string): void {
  try {
    const certificates = certPem.split(/(?=-----BEGIN CERTIFICATE-----)/).filter((block) => block.includes('BEGIN CERTIFICATE'));
    if (!certificates.length) throw new Error('no certificate');
    const certificate = new X509Certificate(certificates[0]!);
    if (!certificate.raw?.length) throw new Error('no certificate');
    if (!/-----BEGIN PRIVATE KEY-----/.test(keyPem) && !/-----BEGIN ENCRYPTED PRIVATE KEY-----/.test(keyPem)) {
      throw new Error('the key is not PKCS#8');
    }
    const key = createPrivateKey(keyPem);
    if (key.asymmetricKeyType !== 'ec' && key.asymmetricKeyType !== 'rsa') throw new Error(`the key is ${key.asymmetricKeyType}`);
  } catch (err) {
    if (err instanceof SamlError) throw err;
    throw new SamlError('config', `ssf.clientCertificate and ssf.clientKey are not a usable TLS client identity: ${(err as Error).message}`, { cause: err });
  }
}

/** Reads a configuration file (JSON). Paths in it are relative to the file. `overrides` win over the file. */
export function readConfigFile(path: string, overrides: Partial<SamlConfig> = {}): ResolvedConfig {
  let parsed: SamlConfig;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8')) as SamlConfig;
  } catch (err) {
    throw new SamlError('config', `${path} cannot be read as JSON: ${(err as Error).message}`, { cause: err });
  }
  const defined = Object.fromEntries(Object.entries(overrides).filter(([, v]) => v !== undefined));
  return resolveConfig({ ...parsed, ...defined }, dirname(resolve(path)));
}
