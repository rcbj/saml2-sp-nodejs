#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// saml2-sp-nodejs's command line: the two things a service provider needs before its first sign-in.
//
//   saml2-sp-nodejs generate-keys --config saml.json [--cn name] [--days n] [--bits n] [--force]
//   saml2-sp-nodejs generate-keys --key sp.key --cert sp.crt --cn name
//   saml2-sp-nodejs metadata --config saml.json [--out sp-metadata.xml]

import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { resolveConfig, type SamlConfig } from './config.ts';
import { ServiceProvider } from './service-provider.ts';
import { KEY_TYPES, createSelfSignedKeyPair, type KeyType } from './x509.ts';

export const USAGE = `Usage:
  saml2-sp-nodejs generate-keys --config <saml.json> [--cn <name>] [--days <n>] [--bits <n>] [--type <type>] [--force]
  saml2-sp-nodejs generate-keys --key <file> --cert <file> [--cn <name>] [--days <n>] [--bits <n>] [--type <type>] [--force]
      A new key and a certificate, written where the configuration's privateKey and certificate point
      (decryptionKey and decryptionCertificate for an ml-kem type), or to --key and --cert. Refuses to
      replace existing files without --force. --type: rsa (the default; --bits 2048, 3072 or 4096),
      ec-p256, ec-p384, ec-p521, ml-dsa-44, ml-dsa-65, ml-dsa-87, slh-dsa-sha2-128s,
      slh-dsa-shake-128s (signing keys, self-signed), or ml-kem-512, ml-kem-768, ml-kem-1024 (decryption
      keys; the certificate is signed by a throwaway RSA key). The common name defaults to the host of
      the configuration's entityId.

  saml2-sp-nodejs metadata --config <saml.json> [--out <file>]
      This service provider's SAML metadata, from the configuration and its certificate: give it to the
      identity provider. Written to --out, or to standard output.`;

type Args = Record<string, string | true>;

export function parseArgs(argv: readonly string[]): { command: string | undefined; args: Args } {
  const [command, ...rest] = argv;
  const args: Args = {};
  for (let i = 0; i < rest.length; i += 1) {
    const a = rest[i]!;
    if (!a.startsWith('--')) throw new Error(`unexpected argument ${a}\n\n${USAGE}`);
    const key = a.slice(2);
    if (key === 'force' || key === 'help') {
      args[key] = true;
    } else {
      const v = rest[i + 1];
      if (v === undefined || v.startsWith('--')) throw new Error(`--${key} needs a value\n\n${USAGE}`);
      args[key] = v;
      i += 1;
    }
  }
  return { command, args };
}

const str = (v: string | true | undefined) => (typeof v === 'string' ? v : undefined);

/** Where generate-keys writes, from --key/--cert or from the configuration file's own paths. */
export function keyPaths(args: Args, decryption = false): { key: string; cert: string; commonName: string } {
  const configPath = str(args.config);
  let key = str(args.key);
  let cert = str(args.cert);
  let commonName = str(args.cn);
  if (configPath) {
    const raw = JSON.parse(readFileSync(configPath, 'utf8')) as Partial<SamlConfig>;
    const base = dirname(resolve(configPath));
    const at = (p: string | undefined, what: string) => {
      if (!p || p.includes('-----BEGIN ')) throw new Error(`${configPath}'s ${what} must be a file path for generate-keys to write to`);
      return isAbsolute(p) ? p : resolve(base, p);
    };
    key ??= decryption ? at(raw.decryptionKey, 'decryptionKey') : at(raw.privateKey, 'privateKey');
    cert ??= decryption ? at(raw.decryptionCertificate, 'decryptionCertificate') : at(raw.certificate, 'certificate');
    if (!commonName && raw.entityId) {
      try {
        commonName = new URL(raw.entityId).host;
      } catch {
        commonName = raw.entityId;
      }
    }
  }
  if (!key || !cert) throw new Error(`generate-keys needs --config, or --key and --cert\n\n${USAGE}`);
  return { key: resolve(key), cert: resolve(cert), commonName: commonName ?? 'saml2-sp-nodejs service provider' };
}

export async function main(argv: readonly string[] = process.argv.slice(2), out: (s: string) => void = (s) => process.stdout.write(s)): Promise<void> {
  const { command, args } = parseArgs(argv);
  if (!command || args.help || command === 'help') {
    out(`${USAGE}\n`);
    return;
  }
  if (command === 'generate-keys') {
    const type = str(args.type) ?? 'rsa';
    if (!(KEY_TYPES as readonly string[]).includes(type)) throw new Error(`--type must be one of ${KEY_TYPES.join(', ')}`);
    const { key, cert, commonName } = keyPaths(args, type.startsWith('ml-kem-'));
    if (!args.force && (existsSync(key) || existsSync(cert))) {
      throw new Error(`${existsSync(key) ? key : cert} already exists; pass --force to replace the key pair.\n`
        + 'Replacing it means giving the identity provider the new metadata before the next sign-in.');
    }
    const days = str(args.days) ? Number(args.days) : undefined;
    const bits = str(args.bits) ? Number(args.bits) : undefined;
    if (days !== undefined && !(Number.isInteger(days) && days > 0)) throw new Error('--days must be a positive whole number');
    if (bits !== undefined && ![2048, 3072, 4096].includes(bits)) throw new Error('--bits must be 2048, 3072 or 4096');
    if (bits !== undefined && type !== 'rsa') throw new Error('--bits is for an RSA key');
    const pair = createSelfSignedKeyPair({ commonName, type: type as KeyType, ...(days ? { days } : {}), ...(bits ? { bits } : {}) });
    mkdirSync(dirname(key), { recursive: true });
    mkdirSync(dirname(cert), { recursive: true });
    writeFileSync(key, pair.privateKeyPem, { mode: 0o600 });
    writeFileSync(cert, pair.certificatePem, { mode: 0o644 });
    out(`Wrote the private key  ${key} (mode 600)\n`);
    out(`Wrote the certificate  ${cert}\n`);
    out(`  subject   CN=${commonName}\n  valid to  ${pair.certificate.validTo}\n  sha256    ${pair.certificate.fingerprint256}\n`);
    return;
  }
  if (command === 'metadata') {
    const configPath = str(args.config);
    if (!configPath) throw new Error(`metadata needs --config\n\n${USAGE}`);
    // The metadata needs only this service provider's half of the configuration: the identity
    // provider's metadata and TLS root are neither read nor fetched, so this runs before they exist.
    const raw = JSON.parse(readFileSync(configPath, 'utf8')) as SamlConfig;
    delete raw.idpCa;
    const xml = new ServiceProvider(resolveConfig(raw, dirname(resolve(configPath))), undefined).metadata();
    const target = str(args.out);
    if (target) {
      mkdirSync(dirname(resolve(target)), { recursive: true });
      writeFileSync(target, xml);
      out(`Wrote the service provider metadata to ${resolve(target)}\n`);
    } else {
      out(xml);
    }
    return;
  }
  throw new Error(`unknown command ${command}\n\n${USAGE}`);
}

// Run when this file is the program: compared by REAL path, because npm starts a package's bin through
// a symlink in node_modules/.bin, which is not this file's path.
function isMain(): boolean {
  if (!process.argv[1]) return false;
  try {
    return pathToFileURL(realpathSync(process.argv[1])).href === pathToFileURL(realpathSync(new URL(import.meta.url))).href;
  } catch {
    return false;
  }
}

if (isMain()) {
  main().catch((err: Error) => {
    process.stderr.write(`${err.message}\n`);
    process.exit(1);
  });
}
