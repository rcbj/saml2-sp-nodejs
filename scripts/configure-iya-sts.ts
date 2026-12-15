#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
/**
 * Sets up the demo against a running iya-sts, with the two metadata documents doing all the work:
 *
 *   1. the service provider's key pair, if the files the configuration names do not exist yet
 *      (the same as `npm run generate-keys`);
 *   2. the iya-sts TLS listener CA trust chain, on every run, written whole to the file the
 *      configuration's `idpCa` names: the chain iya-sts publishes at `GET /tls/server-certificate`
 *      (leaf, TLS Issuing CA, Intermediate, Root), or the chain the TLS handshake presents when that
 *      path does not answer (scripts/trust-chain.mjs). That first fetch is not verified (trust on
 *      first use); the anchor's subject and SHA-256 fingerprint are printed, for you to compare with
 *      iya-sts's Server configuration → PKI page. The demo image build copies that file in, so
 *      rebuild the image after running this against a different iya-sts;
 *   3. this service provider's METADATA (as `npm run generate-metadata` does, with a loopback entityID and
 *      assertion consumer URL moved onto the port the demo listens on), written to
 *      demo/generated/sp-metadata.xml and REGISTERED on iya-sts from that document: the application is
 *      created with it in `samlSpMetadata`, which iya-sts consumes on create, or — when it exists
 *      already — the document is consumed again with `saml2/upload-metadata`. Its ACS endpoints and
 *      bindings, its signing and encryption certificate and AuthnRequestsSigned all come from it;
 *      Then the application's assertion encryption is pinned: `saml2EncryptAssertion` TRUE with
 *      AES-256-GCM and RSA-OAEP (SHA-256). The encryption key in the metadata already makes iya-sts
 *      encrypt; these name the algorithms rather than leaving them to the realm's defaults;
 *   3a. turns on `authn.multipleAccounts` for the realm: the demo signs several people in to one browser,
 *      and with the setting off, iya-sts would END one person's session when the next signs in there
 *      (and send CAEP session-revoked for it, which ends that person's account here);
 *   3b. with an `ssf` block in the configuration, and unless `"signals": false`, the Shared Signals
 *      receiver's access: the application declares `ssf.manage` and is made a member of the SSF_MANAGE
 *      role, then the realm issues it a TLS client certificate (`issue-tls-client-certificate`). The
 *      key is written 0600 and never printed. An earlier run's SP certificate is taken out of the
 *      truststore and off the application. `"signals": false` skips this and does not need a transmitter.
 *      SAML registration is unchanged;
 *   3c. with `--pep` (local by default, or central): the PEP's service account, a P-256 key of its own
 *      in generated/pep-key.pem (0600), the catalogue row subject.acr = urn:example:acr, the demo
 *      application's own policy, and a `pep` section in the configuration. The realm root policy is
 *      not changed;
 *   4. iya-sts's IdP METADATA for this service provider (`/saml2/metadata/<entityID>`), checked with the
 *      library's own reader and written where the configuration's `idpMetadata` points, so the library
 *      learns the IdP (entityID, SSO and artifact resolution endpoints, signing certificate) from it;
 *   5. a test user to sign in as. A password iya-sts generates for it is written to
 *      demo/generated/<user>.password (mode 0600), never printed; only that path is.
 *
 *   ADMIN_API_CLIENT_SECRET=… node scripts/configure-iya-sts.ts
 *   node scripts/configure-iya-sts.ts --idp https://localhost:8081 --config demo/saml.json
 *   node scripts/configure-iya-sts.ts --dry-run          # print the plan, send nothing
 *
 * The management API token is minted as iya-sts's seeded client `sts-api-client` (client_credentials,
 * HTTP Basic), audienced to `<idp>/admin-api`, scope `admin:read admin:write`. The secret is
 * ADMIN_API_CLIENT_SECRET or STS_ADMIN_API_CLIENT_SECRET; iya-sts's docs/management-api.md says where
 * a compose stack keeps it.
 */

import { execFileSync } from 'node:child_process';
import { randomBytes, X509Certificate } from 'node:crypto';
import { closeSync, chmodSync, existsSync, fchmodSync, mkdirSync, openSync, readFileSync, statSync, writeFileSync, writeSync } from 'node:fs';
import { dirname, isAbsolute, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { main as cli } from '../packages/saml2-sp-nodejs/src/cli.ts';
import { resolveConfig, type SamlConfig } from '../packages/saml2-sp-nodejs/src/config.ts';
import { send } from '../packages/saml2-sp-nodejs/src/http.ts';
import { readIdpMetadata } from '../packages/saml2-sp-nodejs/src/metadata.ts';
import { ServiceProvider } from '../packages/saml2-sp-nodejs/src/service-provider.ts';
import { demoPort, endpointsFor } from './redirects.mjs';
import { saveTrustChain, trustNote } from './trust-chain.mjs';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/** The service provider certificate's common name. Never the host. */
export const SP_CERT_CN = 'saml2-sp-nodejs demo SP';
/** The receiver's TLS client certificate, issued by the realm. */
export const SSF_CLIENT_KEY = 'generated/ssf-client.key';
export const SSF_CLIENT_CERT = 'generated/ssf-client.crt';
export const SSF_CLIENT_LABEL = 'saml2-sp-nodejs demo SSF';
export const RETIRED_SP_CERTS = 'generated/retired-sp-certificates.txt';
/** The PEP's own key, beside the configuration. Never the SP key and never the receiver's key. */
export const PEP_KEY = 'generated/pep-key.pem';
export const PEP_NAME = 'pep-saml2-sp-nodejs-demo';
export const PEP_GROUP = 'remote-peps';
export const PEP_EVENT = 'urn:iya:sts:secevent:event-type:pep-policies-changed';
/** One catalogue row for every demo in the realm. Do not use a different id. */
export const ACR_ATTRIBUTE = 'urn:example:acr';
export const TEST_ATTRIBUTE = 'attr1';
export const TEST_ATTRIBUTE_VALUE = 'abc123';
export const TEST_ATTRIBUTE_ID = `urn:sts:xacml:attribute:${TEST_ATTRIBUTE}`;
export const ATTRIBUTE_PROTECTED = 'attribute-protected';
export const OWN_POLICY_IDS = ['urn:saml-sp-demo:samlspdemo:orders'] as const;
export const PEP_MODES = ['local', 'central'] as const;

/**
 * The demo application's own policy, in ALFA. `read` on an order is `readEffect` and, when that is
 * permit, also needs an AuthnContextClassRef. `read` on attribute-protected needs attr1 = abc123.
 * Everything else is denied.
 */
export function ordersPolicy(namespace = 'samlspdemo', readEffect = 'permit'): string {
  const needsAcr = readEffect === 'permit' ? '                condition integerGreaterThan(stringBagSize(acr), 0)\n' : '';
  return `namespace ${namespace} {\n`
    + '    attribute action { category = actionCat id = "urn:oasis:names:tc:xacml:1.0:action:action-id" type = string }\n'
    + '    attribute kind { category = resourceCat id = "urn:sts:xacml:authzen:resource-type" type = string }\n'
    + `    attribute acr { category = subjectCat id = "${ACR_ATTRIBUTE}" type = string }\n`
    + `    attribute ${TEST_ATTRIBUTE} { category = subjectCat id = "${TEST_ATTRIBUTE_ID}" type = string }\n`
    + `    policy ${namespace}Orders {\n`
    + `        id = "urn:saml-sp-demo:${namespace}:orders"\n`
    + '        apply firstApplicable\n'
    + '        rule readAnOrder {\n'
    + `            ${readEffect}\n`
    + '            target clause action == "read"\n'
    + '            target clause kind == "order"\n'
    + needsAcr
    + '        }\n'
    + '        rule readAttributeProtected {\n'
    + '            permit\n'
    + '            target clause action == "read"\n'
    + `            target clause kind == "${ATTRIBUTE_PROTECTED}"\n`
    + `            target clause ${TEST_ATTRIBUTE} == "${TEST_ATTRIBUTE_VALUE}"\n`
    + '        }\n'
    + '        rule nothingElse {\n'
    + '            deny\n'
    + '        }\n'
    + '    }\n'
    + '}\n';
}

export function usage(): string {
  return `Usage: node scripts/configure-iya-sts.ts [--config path] [--idp url] [--public-url url]
                                        [--test-user name | --no-test-user]
                                        [--pep [local|central]] [--pep-name name] [--dry-run]

  --config        The demo's SAML configuration (default: demo/saml.json)
  --idp           iya-sts's base URL; the realm's, e.g. https://host/realm/acme, for a trust realm
                  (default: $IYA_STS_URL or https://localhost:8081)
  --public-url    Replace the origin of the file's entityID and assertion consumer URL with this URL,
                  and keep their paths (default: unset; $PUBLIC_URL). Without it, a loopback entityID
                  and ACS follow the running demo's PORT, then $PORT. A non-loopback URL is left as written.
  --test-user     The test user to create (default: saml-demo-user). Its password is
                  $SAML_DEMO_USER_PASSWORD, or one is generated and written to
                  demo/generated/<user>.password (mode 0600); only that path is printed. With that
                  variable set, an existing user's password is replaced.
  --no-test-user  Do not create a test user.
  --pep [MODE]    Also set up the demo's embedded PEP. local (the default: it caches the application's
                  policies and decides in process) or central. A bare --pep means local.
  --pep-name      The PEP's service account (default: ${PEP_NAME}).
  --dry-run       Print what would be done, and send nothing. No key is made.

The management API secret is ADMIN_API_CLIENT_SECRET or STS_ADMIN_API_CLIENT_SECRET.`;
}

export interface Args {
  config: string;
  idp: string;
  publicUrl: string;
  /** Set when --public-url or PUBLIC_URL was given. The default does not count. */
  publicUrlGiven: boolean;
  testUser: string;
  /** '' when --pep was not given. local or central when it was. */
  pep: '' | 'local' | 'central';
  pepName: string;
  dryRun: boolean;
  help: boolean;
}

export function parseArgs(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): Args {
  const out: Args = {
    config: resolve(repoRoot, 'demo/saml.json'),
    idp: (env.IYA_STS_URL || 'https://localhost:8081').replace(/\/+$/, ''),
    publicUrl: (env.PUBLIC_URL || 'http://localhost:3000').replace(/\/+$/, ''),
    publicUrlGiven: Boolean(env.PUBLIC_URL),
    testUser: 'saml-demo-user',
    pep: '',
    pepName: PEP_NAME,
    dryRun: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    const value = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${arg} needs a value\n${usage()}`);
      return v;
    };
    if (arg === '--help' || arg === '-h') out.help = true;
    else if (arg === '--config') out.config = resolve(value());
    else if (arg === '--idp') out.idp = value().replace(/\/+$/, '');
    else if (arg === '--public-url') {
      out.publicUrl = value().replace(/\/+$/, '');
      out.publicUrlGiven = true;
    }
    else if (arg === '--test-user') out.testUser = value().trim();
    else if (arg === '--no-test-user') out.testUser = '';
    else if (arg === '--pep') {
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        out.pep = value().trim() as Args['pep'];
      } else {
        out.pep = 'local';
      }
      if (out.pep !== 'local' && out.pep !== 'central') throw new Error(`--pep must be central or local, not ${out.pep}\n${usage()}`);
    }
    else if (arg === '--pep-name') {
      out.pepName = value().trim();
      if (!out.pepName) throw new Error('--pep-name is empty');
    }
    else if (arg === '--dry-run') out.dryRun = true;
    else throw new Error(`Unknown argument ${arg}\n${usage()}`);
  }
  const u = new URL(out.idp);
  if (u.protocol !== 'https:') throw new Error(`--idp must be https, not ${out.idp}`);
  if (!out.publicUrl) throw new Error('--public-url is empty');
  return out;
}

/** The files the configuration names, resolved against it. */
export interface DemoFiles {
  entityId: string;
  acsUrl: string;
  key: string;
  cert: string;
  idpMetadata: string;
  idpCa: string | undefined;
  spMetadata: string;
  /** The Shared Signals transmitter to register, when `ssf` is set and `signals` is not false. */
  ssfTransmitter: string | undefined;
}

export function filesOf(configPath: string): DemoFiles {
  const raw = JSON.parse(readFileSync(configPath, 'utf8')) as {
    entityId?: string;
    acsUrl?: string;
    privateKey?: string;
    certificate?: string;
    idpMetadata?: string;
    idpCa?: string;
    signals?: unknown;
    ssf?: { transmitter?: string };
  };
  const base = dirname(configPath);
  const at = (p: string | undefined, what: string) => {
    if (!p || p.includes('-----BEGIN') || /^https?:/.test(p) || p.startsWith('<')) {
      throw new Error(`${configPath}'s ${what} must be a file path for this script to write`);
    }
    return isAbsolute(p) ? p : resolve(base, p);
  };
  if (!raw.entityId) throw new Error(`${configPath} has no entityId`);
  if (!raw.acsUrl) throw new Error(`${configPath} has no acsUrl`);
  if (raw.signals !== undefined && typeof raw.signals !== 'boolean') throw new Error(`${configPath}: signals must be true or false`);
  const key = at(raw.privateKey, 'privateKey');
  return {
    entityId: raw.entityId,
    acsUrl: raw.acsUrl,
    key,
    cert: at(raw.certificate, 'certificate'),
    idpMetadata: at(raw.idpMetadata, 'idpMetadata'),
    idpCa: raw.idpCa ? at(raw.idpCa, 'idpCa') : undefined,
    spMetadata: resolve(dirname(key), 'sp-metadata.xml'),
    // Off skips the role and the scope, and does not require transmitter metadata.
    ssfTransmitter: raw.signals === false ? undefined : raw.ssf?.transmitter,
  };
}

/**
 * This service provider's metadata, from the configuration's key and certificate, with the entityID and
 * assertion consumer URL this run registers. The file on disk is not what is registered: a loopback
 * entityID is a different application on a different port.
 */
/** Poll until path is a non-empty file. The realm writes the Shared Signals client certificate after the application exists. */
export function waitUntilReadable(path: string, label: string, seconds = Number(process.env.SSF_CLIENT_WAIT_SECONDS ?? '30')): void {
  const bound = Number.isFinite(seconds) ? seconds : 30;
  const deadline = Date.now() + Math.max(bound, 0) * 1000;
  const pause = new Int32Array(new SharedArrayBuffer(4));
  for (;;) {
    try {
      const st = statSync(path);
      if (st.isFile() && st.size > 0) return;
    } catch {
      // The file is not there yet.
    }
    if (Date.now() >= deadline) throw new Error(`${label} was not a readable file (${path})`);
    Atomics.wait(pause, 0, 0, 200);
  }
}

export function metadataFor(configPath: string, entityId: string, acsUrl: string): string {
  const raw = JSON.parse(readFileSync(configPath, 'utf8')) as SamlConfig;
  delete raw.idpCa;
  // The metadata is the SP key pair only. The SSF client certificate may not
  // exist yet: the realm issues it later in this run.
  delete raw.ssf;
  raw.entityId = entityId;
  raw.acsUrl = acsUrl;
  return new ServiceProvider(resolveConfig(raw, dirname(resolve(configPath))), undefined).metadata();
}

/** The realm's base and the origin a token is minted at: `/realm/<id>` is kept, anything else refused. */
export function realmOf(idp: string): { origin: string; base: string } {
  const u = new URL(idp);
  const path = u.pathname.replace(/\/+$/, '');
  if (path && !/^\/realm\/[^/]+$/.test(path)) throw new Error(`--idp must be iya-sts's base URL or a realm's (/realm/<id>), not ${idp}`);
  return { origin: u.origin, base: `${u.origin}${path}` };
}

/** iya-sts's metadata for one service provider: its SSO, SLO and artifact resolution endpoints for it. */
export const idpMetadataUrl = (base: string, entityId: string) => `${base}/saml2/metadata/${encodeURIComponent(entityId)}`;

/** The application's assertion encryption, pinned (iya-sts saml/CLAUDE.md, the per-application settings). */
export const ENCRYPTION: Record<string, string> = {
  saml2EncryptAssertion: 'TRUE',
  saml2EncryptionAlgorithm: 'aes256-gcm',
  saml2KeyTransportAlgorithm: 'rsa-oaep',
};

/** The realm setting that lets one browser hold several signed-in people (iya-sts #561). */
export const MULTIPLE_ACCOUNTS = { key: 'authn.multipleAccounts', value: true } as const;

/** The management API calls, in order, as `{ method, path, body, why }`. Pure, for --dry-run and the tests. */
export function planFor(files: DemoFiles, base: string, testUser: string, spMetadataXml: string) {
  const calls: Array<{ method: string; path: string; body: unknown; why: string }> = [
    {
      method: 'POST', path: `${base}/admin-api/applications/create`, why: `register ${files.entityId} from its metadata`,
      body: { identifier: files.entityId, name: 'saml2-sp-nodejs demo', protocols: ['saml2'], fields: { samlSpMetadata: spMetadataXml } },
    },
    {
      method: 'POST', path: `${base}/admin-api/saml2/upload-metadata`, why: '(only if it already exists) consume the metadata again',
      body: { sp: files.entityId, family: 'saml2', document: spMetadataXml },
    },
    { method: 'GET', path: idpMetadataUrl(base, files.entityId), body: undefined, why: `fetch the IdP metadata into ${files.idpMetadata}` },
  ];
  calls.splice(2, 0, { method: 'POST', path: `${base}/admin-api/config/set`, why: 'let one browser hold several accounts', body: MULTIPLE_ACCOUNTS });
  for (const [attribute, value] of Object.entries(ENCRYPTION)) {
    calls.splice(2, 0, { method: 'POST', path: `${base}/admin-api/applications/set`, why: `encrypt the assertion: ${attribute}`, body: { application: files.entityId, attribute, value } });
  }
  if (files.ssfTransmitter) calls.splice(calls.length - 1, 0, ...ssfCalls(files, base), ...ssfClientPlan(files, base));
  if (testUser) {
    calls.push({ method: 'POST', path: `${base}/admin-api/users/create`, why: `create the test user ${testUser}`, body: { username: testUser } });
    calls.push({
      method: 'POST', path: `${base}/admin-api/policies/define-person-attribute`,
      why: `define the realm's custom attribute ${TEST_ATTRIBUTE} (unless it is), with an admin:security token`,
      body: defineAttributeBody(),
    });
    calls.push({
      method: 'POST', path: `${base}/admin-api/users/set-attribute`,
      why: `give ${testUser} ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE}`,
      body: { user: testUser, attribute: TEST_ATTRIBUTE, value: TEST_ATTRIBUTE_VALUE },
    });
  }
  return calls;
}

export function defineAttributeBody(): Record<string, unknown> {
  return {
    name: TEST_ATTRIBUTE, label: 'Attribute 1', syntax: 'string', multiValued: false,
    description: "The demo's attribute-protected resource is permitted when this is abc123.",
  };
}

/**
 * What lets the application manage its Shared Signals stream: the scope it declares and SSF_MANAGE,
 * which authorizes it. Its TLS client certificate is the realm's (`issueSsfClientCertificate`);
 * nothing goes into the process-wide truststore.
 */
export function ssfCalls(files: DemoFiles, base: string) {
  return [
    { method: 'POST', path: `${base}/admin-api/applications/add`, why: 'declare the Shared Signals write scope',
      body: { application: files.entityId, attribute: 'oauthAllowedScope', value: 'ssf.manage' } },
    { method: 'POST', path: `${base}/admin-api/roles/add-member`, why: 'hold SSF_MANAGE, which authorizes it',
      body: { role: 'SSF_MANAGE', kind: 'application', member: files.entityId } },
  ];
}

/** --dry-run's view of the receiver's TLS client certificate and the clean-up after it. */
export function ssfClientPlan(files: DemoFiles, base: string) {
  return [
    { method: 'GET', path: `${base}/admin-api/applications?application=${encodeURIComponent(files.entityId)}`,
      why: `keep ${SSF_CLIENT_CERT} when the realm still lists it for the application`, body: undefined },
    { method: 'POST', path: `${base}/admin-api/applications/issue-tls-client-certificate`,
      why: `(otherwise) the realm issues the receiver its TLS client certificate: ${SSF_CLIENT_KEY} (0600), ${SSF_CLIENT_CERT}`,
      body: { application: files.entityId, password: '<one-time>', keyAlg: 'ec-p256', label: SSF_CLIENT_LABEL } },
    { method: 'POST', path: `${base}/admin-api/tls/trust/remove`,
      why: "take off the SP certificate's trust anchor an earlier run added (if held)", body: { fingerprint: "<the SP certificate's SHA-256>" } },
    { method: 'POST', path: `${base}/admin-api/applications/remove-certificate`,
      why: 'and its copy stored on the application (if stored)', body: { application: files.entityId, sha256: "<the SP certificate's SHA-256>" } },
  ];
}

/** What --pep does, for --dry-run. No key is made and nothing is sent. */
export function pepPlan(files: DemoFiles, base: string, name: string, mode: string): string[] {
  const app = files.entityId;
  return [
    `GET  ${base}/admin-api/users?user=${name}  # the PEP's service account: created only if unknown`,
    `POST ${base}/admin-api/users/create  # ${name}: a service account owned by admin-write, no credential`,
    `POST ${base}/admin-api/groups/add-member  # ${name} in ${PEP_GROUP}`,
    `# make a P-256 key at ${PEP_KEY} beside the configuration (0600), unless one is there`,
    `POST ${base}/admin-api/xacml/issue-pep-credential  # its certificate request, bound to ${app} (a new key or account)`,
    `POST ${base}/admin-api/xacml/set-pep-application  # or, with both kept, bind ${name} to ${app} again`,
    `POST ${base}/admin-api/xacml/authzen/set-attribute  # subject.acr -> ${ACR_ATTRIBUTE}`,
    `POST ${base}/admin-api/applications/fga-create-policy  # ${app}'s own policy, unless it has one`,
    `POST ${base}/admin-api/xacml/import-alfa  # the demo policy into it (when ${app} enforces none yet, or this script's own)`,
    `POST ${base}/admin-api/applications/fga-enable  # ${app} enforces its own policy (the realm root is untouched)`,
    `POST ${base}/admin-api/applications/add  # ${PEP_EVENT} in ssfAllowedEvents, only if ${app} restricts them`,
    `# write "pep": {"name": "${name}", "mode": "${mode}", "assertionKey": "${PEP_KEY}"} into the configuration`,
  ];
}

async function json(url: string, ca: string | undefined, init: { method?: string; headers?: Record<string, string>; body?: string }, tolerateDenied = false) {
  const tls = ca ? { ca } : {};
  const answer = await send(url, init, tls, 'config');
  let body: Record<string, unknown> = {};
  try {
    body = answer.body ? JSON.parse(answer.body) : {};
  } catch {
    throw new Error(`${init.method ?? 'GET'} ${url} answered ${answer.status} with non-JSON: ${answer.body.slice(0, 300)}`);
  }
  if (!tolerateDenied && (answer.status === 401 || answer.status === 403)) throw new Error(`${init.method ?? 'GET'} ${url} answered ${answer.status}: ${JSON.stringify(body).slice(0, 300)}`);
  return { status: answer.status, body };
}

/** One answer from /admin-api: the status and the JSON body ({} when there is none). */
export type AdminReply = { status: number; body: Record<string, unknown> };

/**
 * One /admin-api request, as the transaction layer sends it. `path` is under `<base>/admin-api`
 * ('' for the index, '/roles/add-member', or one with a query). `headers` are added to the
 * request's own. It answers any status; it may throw on a transport failure or a status the
 * caller treats as fatal.
 */
export type AdminSend = (method: string, path: string, token: string, body: unknown, headers: Record<string, string>) => Promise<AdminReply>;

export const TRANSACTION_HEADER = 'Iya-Transaction-ID';

/**
 * iya-sts's transaction identifiers. In product mode `transactions.enforce` is `on`, and an operation
 * the management API marks (its index row's `transaction` is `{"type":"api"}`: roles/add-member,
 * users/set-password and others) is refused with 400 `transaction_required` unless the call carries
 * an `Iya-Transaction-ID`. A program creates one per call with `POST /admin-api/transactions`
 * (`{"operation":<operationId>,"type":"api"}`), using THE SAME access token that makes the call:
 * the identifier is bound to that token's jti, and it is good for one use.
 *
 * The index (`GET /admin-api`) is read once, with the first token that asks. When it cannot be read,
 * or the create is refused (an iya-sts without rcbj/iya-sts#2761 answers 403
 * `transaction_forbidden`), the call goes without the header: under `warn` or `off` it runs, and
 * under `on` {@link adminCall} turns the refusal into a message that says what to do.
 *
 * The identifier and the status handle are secrets. Neither is logged, printed or kept.
 */
export class AdminTransactions {
  readonly #send: AdminSend;
  readonly #log: (line: string) => void;
  /** METHOD + ' ' + /admin-api path → operationId, for the marked operations only. */
  #marked: Promise<Map<string, string> | null> | undefined;

  constructor(send: AdminSend, log: (line: string) => void = (line) => console.log(line)) {
    this.#send = send;
    this.#log = log;
  }

  /** The marked operations from the index, read once; null when the index is unavailable. */
  #index(token: string): Promise<Map<string, string> | null> {
    this.#marked ??= (async () => {
      let answer: AdminReply;
      try {
        answer = await this.#send('GET', '', token, undefined, {});
      } catch (err) {
        this.#log(`  The /admin-api index could not be read (${(err as Error).message.slice(0, 200)}); calls go without a transaction identifier.`);
        return null;
      }
      const operations = answer.body.operations;
      if (answer.status !== 200 || !Array.isArray(operations)) {
        this.#log(`  The /admin-api index answered ${answer.status} without operations; calls go without a transaction identifier.`);
        return null;
      }
      const marked = new Map<string, string>();
      for (const row of operations as Array<Record<string, unknown>>) {
        const transaction = row?.transaction as { type?: unknown } | null | undefined;
        if (!transaction || transaction.type !== 'api') continue;
        if (typeof row.method !== 'string' || typeof row.path !== 'string' || typeof row.operationId !== 'string') continue;
        marked.set(`${row.method.toUpperCase()} ${row.path}`, row.operationId);
      }
      return marked;
    })();
    return this.#marked;
  }

  /** The operationId of a call when the index marks it, else undefined. */
  async operationOf(method: string, path: string, token: string): Promise<string | undefined> {
    const marked = await this.#index(token);
    return marked?.get(`${method.toUpperCase()} /admin-api${path.split('?')[0]}`);
  }

  /**
   * The headers one call needs: a fresh `Iya-Transaction-ID` for a marked operation, created with
   * `token`, the token that will make the call. {} for any other call, and when none can be created.
   */
  async headersFor(method: string, path: string, token: string): Promise<Record<string, string>> {
    const operation = await this.operationOf(method, path, token);
    if (!operation) return {};
    let answer: AdminReply;
    try {
      answer = await this.#send('POST', '/transactions', token, { operation, type: 'api' }, {});
    } catch (err) {
      this.#log(`  No transaction identifier for ${operation} (${(err as Error).message.slice(0, 200)}); calling without one.`);
      return {};
    }
    const id = answer.body.transactionId;
    if (answer.status !== 200 || typeof id !== 'string' || !id) {
      const why = typeof answer.body.error === 'string' ? answer.body.error : `status ${answer.status}`;
      this.#log(`  iya-sts did not create a transaction identifier for ${operation} (${why}); calling without one.`);
      return {};
    }
    return { [TRANSACTION_HEADER]: id };
  }
}

/** Whether iya-sts refused a call for want of a transaction identifier. */
export function transactionRequired(answer: AdminReply): boolean {
  return answer.status === 400 && answer.body.error === 'transaction_required';
}

/** What to do when a marked call was refused anyway. */
export function transactionRequiredMessage(method: string, path: string): string {
  return `${method.toUpperCase()} /admin-api${path.split('?')[0]} was refused with transaction_required: this iya-sts enforces `
    + 'transaction identifiers (transactions.enforce is on) and did not create one for this script\'s client-credentials '
    + 'token. Run an iya-sts that includes rcbj/iya-sts#2761, or set the realm\'s transactions.enforce to warn '
    + '(POST /admin-api/config/set {"key":"transactions.enforce","value":"warn"}), then run this script again.';
}

/** One /admin-api call with the transaction identifier it needs, if any; a transaction_required refusal throws. */
export async function adminCall(transactions: AdminTransactions, send: AdminSend, method: string, path: string, token: string, body?: unknown): Promise<AdminReply> {
  const headers = await transactions.headersFor(method, path, token);
  const answer = await send(method, path, token, body, headers);
  if (transactionRequired(answer)) throw new Error(transactionRequiredMessage(method, path));
  return answer;
}

const errorsOf = (body: Record<string, unknown>) => ([] as unknown[]).concat(body.errors ?? []).map(String);

async function mintAdminToken(origin: string, base: string, ca: string | undefined, secret: string, scope = 'admin:read admin:write'): Promise<string> {
  const form = new URLSearchParams({ grant_type: 'client_credentials', scope, resource: `${base}/admin-api` });
  const reply = await json(`${base}/oauth2/token`, ca, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from(`sts-api-client:${secret}`).toString('base64')}` },
    body: form.toString(),
  });
  if (reply.status !== 200 || typeof reply.body.access_token !== 'string') {
    throw new Error(`the token endpoint at ${origin} answered ${reply.status} ${JSON.stringify(reply.body).slice(0, 300)}`);
  }
  return reply.body.access_token;
}

/**
 * The file a generated test-user password is written to: <directory>/<username>.password. It is
 * computed apart from the password, so the path the script prints is not derived from one.
 */
export function generatedFile(directory: string, username: string): string {
  if (!username || /[/\\]/.test(username) || username === '.' || username === '..') {
    throw new Error(`${JSON.stringify(username)} cannot name a file`);
  }
  return resolve(directory, `${username}.password`);
}

/**
 * Writes text to path, readable and writable by its owner only. The file is CREATED 0600, so it is
 * never readable by anyone else, not even for a moment; an existing file is narrowed to 0600 before
 * it is rewritten. A generated password goes here and is never printed: a password does not belong
 * in a log. demo/generated never enters an image except the IdP trust chain (.dockerignore).
 */
export function writePrivate(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true });
  const fd = openSync(path, 'w', 0o600);
  try {
    fchmodSync(fd, 0o600);
    writeSync(fd, text);
  } finally {
    closeSync(fd);
  }
}

/** PORT from the running saml-demo container, when compose has one. Docker being absent is not an error. */
export function containerPort(cwd = repoRoot): string | undefined {
  try {
    const id = execFileSync('docker', ['compose', 'ps', '-q', 'saml-demo'], {
      cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim().split('\n')[0];
    if (!id) return undefined;
    const env = execFileSync('docker', ['inspect', '-f', '{{range .Config.Env}}{{println .}}{{end}}', id], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    });
    return env.split('\n').find((line) => line.startsWith('PORT='))?.slice('PORT='.length);
  } catch {
    return undefined;
  }
}

type Api = (path: string, body: unknown) => Promise<{ status: number; body: Record<string, unknown> }>;

function certificateSha256(pem: string): string {
  const block = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/)?.[0];
  if (!block) return '';
  return new X509Certificate(block).fingerprint256.replace(/:/g, '').toLowerCase();
}

function samePem(a: string, b: string): boolean {
  return a.replace(/\s+/g, '') === b.replace(/\s+/g, '') && a.length > 0;
}

/** Where the receiver's key and certificate go: the configuration's paths, or generated/ssf-client.*. */
export function ssfClientPaths(configPath: string): { key: string; cert: string; keyValue: string; certValue: string } {
  const raw = JSON.parse(readFileSync(configPath, 'utf8')) as { ssf?: { clientKey?: unknown; clientCertificate?: unknown } };
  const ssf = raw.ssf && typeof raw.ssf === 'object' ? raw.ssf : {};
  const base = dirname(resolve(configPath));
  const one = (member: 'clientKey' | 'clientCertificate', fallback: string) => {
    const value = typeof ssf[member] === 'string' && ssf[member] ? ssf[member] : fallback;
    if (value.includes('-----BEGIN') || value.startsWith('env:')) throw new Error(`${configPath}'s ssf.${member} must be a file path for this script to write`);
    return { path: isAbsolute(value) ? value : resolve(base, value), value };
  };
  const key = one('clientKey', SSF_CLIENT_KEY);
  const cert = one('clientCertificate', SSF_CLIENT_CERT);
  return { key: key.path, cert: cert.path, keyValue: key.value, certValue: cert.value };
}

function writeSsfClientSection(configPath: string, paths: { keyValue: string; certValue: string }): void {
  const raw = JSON.parse(readFileSync(configPath, 'utf8')) as { ssf?: Record<string, unknown> };
  const ssf = raw.ssf && typeof raw.ssf === 'object' ? raw.ssf : {};
  ssf.clientCertificate = paths.certValue;
  ssf.clientKey = paths.keyValue;
  raw.ssf = ssf;
  writeFileSync(configPath, `${JSON.stringify(raw, null, 2)}\n`);
}

function decryptIssuedKey(encrypted: string, password: string, keyPath: string): void {
  mkdirSync(dirname(keyPath), { recursive: true });
  writePrivate(keyPath, '');
  const env = { ...process.env, SAML_SSF_CLIENT_KEY_PASSWORD: password };
  try {
    execFileSync('openssl', ['pkey', '-passin', 'env:SAML_SSF_CLIENT_KEY_PASSWORD', '-out', keyPath], {
      input: encrypted, env, stdio: ['pipe', 'pipe', 'pipe'],
    });
  } catch (err) {
    const stderr = (err as { stderr?: Buffer }).stderr?.toString('utf8') ?? (err as Error).message;
    throw new Error(`the issued key could not be opened: ${stderr.slice(0, 200)}`);
  }
  chmodSync(keyPath, 0o600);
}

function heldTlsCertificates(page: unknown): Array<Record<string, unknown>> {
  const found: Array<Record<string, unknown>> = [];
  const walk = (value: unknown) => {
    if (Array.isArray(value)) {
      for (const inner of value) walk(inner);
      return;
    }
    if (value && typeof value === 'object') {
      const record = value as Record<string, unknown>;
      if (record.serialHex && record.certificatePem) found.push(record);
      for (const inner of Object.values(record)) walk(inner);
    }
  };
  walk(page);
  return found;
}

/** The receiver's TLS client certificate. A certificate the realm still lists is kept. The key is never printed. */
export async function issueSsfClientCertificate(api: Api, get: Api, files: DemoFiles, configPath: string): Promise<boolean> {
  const paths = ssfClientPaths(configPath);
  const onDisk = existsSync(paths.cert) ? readFileSync(paths.cert, 'utf8') : '';
  const leaf = onDisk.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/)?.[0] ?? '';
  if (leaf && existsSync(paths.key)) {
    const page = await get(`/applications?application=${encodeURIComponent(files.entityId)}`, undefined);
    for (const held of heldTlsCertificates(page.body)) {
      if (String(held.state ?? 'valid') === 'valid' && samePem(String(held.certificatePem ?? ''), leaf)) {
        writeSsfClientSection(configPath, paths);
        console.log(`The receiver's TLS client certificate (serial ${String(held.serialHex)}) is one the realm issued to ${files.entityId} and still lists; kept.`);
        return false;
      }
    }
  }
  const password = randomBytes(18).toString('base64url');
  const answered = await api('/applications/issue-tls-client-certificate', {
    application: files.entityId, password, keyAlg: 'ec-p256', label: SSF_CLIENT_LABEL,
  });
  const body = answered.body;
  if (body.ok === false || answered.status !== 200) {
    const shown = { ...body };
    delete shown.files;
    throw new Error(`issuing ${files.entityId} a TLS client certificate was refused: ${JSON.stringify(shown).slice(0, 400)}`);
  }
  const filesBody = body.files as { key?: { text?: string } } | undefined;
  const encrypted = filesBody?.key?.text ?? '';
  const issued = (body.certificate ?? {}) as { certificatePem?: string; chainPem?: string | string[]; serialHex?: string; implicitName?: string };
  const issuedLeaf = issued.certificatePem ?? '';
  const chain = Array.isArray(issued.chainPem) ? issued.chainPem : issued.chainPem ? [issued.chainPem] : [];
  if (!encrypted || !issuedLeaf) throw new Error('the issued certificate\'s answer carried no key or certificate');
  decryptIssuedKey(encrypted, password, paths.key);
  const pems = [issuedLeaf, ...chain.filter((pem) => pem && !samePem(pem, issuedLeaf))];
  mkdirSync(dirname(paths.cert), { recursive: true });
  writeFileSync(paths.cert, pems.map((pem) => (pem.endsWith('\n') ? pem : `${pem}\n`)).join(''));
  writeSsfClientSection(configPath, paths);
  console.log(`Issued ${files.entityId} a TLS client certificate from the realm's CA (serial ${issued.serialHex ?? ''}, ${issued.implicitName || `urn:sts:application:${files.entityId}`}) for Shared Signals mutual TLS;`);
  console.log(`  wrote ${paths.key} (0600) and ${paths.cert}, named in ssf.clientKey / ssf.clientCertificate.`);
  return true;
}

/** Take the SP certificate's trust anchor and stored copy off iya-sts. Not held is fine. */
export async function retireSpTrust(api: Api, files: DemoFiles, configPath: string): Promise<string[]> {
  const retiredFile = resolve(dirname(resolve(configPath)), RETIRED_SP_CERTS);
  const prints = existsSync(retiredFile) ? readFileSync(retiredFile, 'utf8').split('\n').map((line) => line.trim()).filter(Boolean) : [];
  const current = existsSync(files.cert) ? certificateSha256(readFileSync(files.cert, 'utf8')) : '';
  if (current && !prints.includes(current)) prints.unshift(current);
  const removed: string[] = [];
  const keep: string[] = [];
  for (const fingerprint of prints) {
    let settled = true;
    for (const [path, body, absent] of [
      ['/tls/trust/remove', { fingerprint }, 'holds no anchor'],
      ['/applications/remove-certificate', { application: files.entityId, sha256: fingerprint }, 'stores no certificate'],
    ] as const) {
      const answer = await api(path, body);
      const words = errorsOf(answer.body).join(' ').toLowerCase();
      if (answer.status === 200 && answer.body.ok !== false) {
        removed.push(`${path}:${fingerprint}`);
        continue;
      }
      if (words.includes(absent)) continue;
      settled = false;
      console.log(`  ${path} for ${fingerprint.slice(0, 16)}…: refused (${answer.status}): ${words.slice(0, 200)}`);
    }
    if (!settled && fingerprint !== current) keep.push(fingerprint);
  }
  if (existsSync(retiredFile) || keep.length) {
    mkdirSync(dirname(retiredFile), { recursive: true });
    writeFileSync(retiredFile, keep.map((line) => `${line}\n`).join(''));
  }
  for (const item of removed) {
    const [what, fingerprint] = item.split(':');
    console.log(`Removed the SP certificate ${fingerprint!.slice(0, 16)}… from iya-sts (${what!.includes('trust') ? 'trust anchor' : 'stored on the application'}).`);
  }
  return removed;
}

function okAnswer(answer: { status: number; body: Record<string, unknown> }, what: string, allow = ''): boolean {
  if (answer.status === 200 && answer.body.ok !== false) return true;
  const words = `${errorsOf(answer.body).join(' ')} ${String(answer.body.why ?? '')}`.toLowerCase();
  if (allow && words.includes(allow)) return false;
  throw new Error(`${what}: refused (${answer.status}): ${JSON.stringify(answer.body).slice(0, 400)}`);
}

function writePepSection(configPath: string, name: string, mode: string): void {
  const raw = JSON.parse(readFileSync(configPath, 'utf8')) as { pep?: Record<string, unknown> };
  const section = raw.pep && typeof raw.pep === 'object' ? raw.pep : {};
  Object.assign(section, { name, mode, assertionKey: PEP_KEY });
  raw.pep = section;
  writeFileSync(configPath, `${JSON.stringify(raw, null, 2)}\n`);
}

/**
 * Makes the PEP's P-256 key. It is written under umask 077, so the file is CREATED 0600 and is never
 * readable by anyone else, not even between the write and a chmod (saml2-sp-rust's script does the
 * same). A key left from an earlier run is narrowed to 0600 before it is overwritten.
 */
export function makePepKey(keyFile: string): void {
  mkdirSync(dirname(keyFile), { recursive: true });
  if (existsSync(keyFile)) chmodSync(keyFile, 0o600);
  const old = process.umask(0o077);
  try {
    execFileSync('openssl', ['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', keyFile], { stdio: 'pipe' });
  } catch {
    throw new Error('openssl could not make the PEP\'s key (is openssl installed?)');
  } finally {
    process.umask(old);
  }
}

function pepCsr(keyFile: string, name: string): string {
  let made = '';
  try {
    made = execFileSync('openssl', ['req', '-new', '-key', keyFile, '-subj', `/CN=${name}`], { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
  } catch {
    made = '';
  }
  if (!made.includes('BEGIN CERTIFICATE REQUEST')) throw new Error('openssl could not make the PEP\'s certificate request from its key');
  return made;
}

async function ownPolicy(api: Api, get: Api, app: string): Promise<Record<string, unknown>> {
  const pagePath = `/applications?application=${encodeURIComponent(app)}`;
  let page = ((await get(pagePath, undefined)).body.page ?? {}) as Record<string, unknown>;
  let fga = (page.fga ?? {}) as Record<string, unknown>;
  const policyOf = (value: Record<string, unknown>) => ((value.policy ?? {}) as { policyId?: string }).policyId ?? '';
  const currentId = policyOf(fga);
  if (fga.enforced === true && !OWN_POLICY_IDS.includes(currentId as typeof OWN_POLICY_IDS[number])) {
    console.log(`${app} already enforces a policy of its own (${currentId || 'unnamed'}); it is left as it is.`);
  } else if (fga.enforced === true) {
    const policy = ((fga.policy ?? {}) as { name?: string }).name || fga.reference;
    okAnswer(await api('/xacml/import-alfa', { name: policy, alfa: ordersPolicy() }), `writing ${String(policy)}`);
    console.log(`${app} enforces this script's policy ${String(policy)}; it now holds the current version.`);
  } else {
    okAnswer(await api('/applications/fga-create-policy', { application: app }), `${app}'s own policy`, 'already');
    page = ((await get(pagePath, undefined)).body.page ?? {}) as Record<string, unknown>;
    fga = (page.fga ?? {}) as Record<string, unknown>;
    const policy = ((fga.policy ?? {}) as { name?: string }).name || fga.reference;
    if (!policy) throw new Error(`${app}'s page names no policy of its own: ${JSON.stringify(fga).slice(0, 300)}`);
    okAnswer(await api('/xacml/import-alfa', { name: policy, alfa: ordersPolicy() }), `writing ${String(policy)}`);
    okAnswer(await api('/applications/fga-enable', { application: app }), `enforcing ${app}'s own policy`);
    console.log(`${app} now enforces its own policy ${String(policy)}: read on an order needs an AuthnContextClassRef; read on ${ATTRIBUTE_PROTECTED} needs ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE}; anything else is denied.`);
  }
  return page;
}

/** The embedded PEP: service account, key, catalogue row, policy, and the configuration's pep section. */
export async function setupPep(api: Api, get: Api, files: DemoFiles, configPath: string, name: string, mode: string): Promise<void> {
  const app = files.entityId;
  const known = (await get(`/users?user=${encodeURIComponent(name)}`, undefined)).body.known === true;
  if (!known) {
    okAnswer(await api('/users/create', {
      username: name, invent: false, credential: 'none', serviceAccount: true,
      owners: ['admin-write'], attributes: { cn: name, displayName: name },
    }), `creating the service account ${name}`);
    console.log(`Created the PEP's service account ${name}.`);
  } else {
    console.log(`The PEP's service account ${name} already exists.`);
  }
  okAnswer(await api('/groups/add-member', { group: PEP_GROUP, member: name }), `adding ${name} to ${PEP_GROUP}`);
  const keyFile = resolve(dirname(resolve(configPath)), PEP_KEY);
  const madeKey = !existsSync(keyFile);
  if (madeKey) {
    makePepKey(keyFile);
    console.log(`Generated the PEP's P-256 key in ${keyFile} (readable by you only).`);
  }
  if (madeKey || !known) {
    okAnswer(await api('/xacml/issue-pep-credential', { name, csr: pepCsr(keyFile, name), application: app }), 'certifying the PEP\'s key');
    console.log(`Certified the PEP's key and bound ${name} to ${app}.`);
  } else {
    okAnswer(await api('/xacml/set-pep-application', { name, application: app }), `binding ${name} to ${app}`);
    console.log(`Kept the PEP's key; ${name} is bound to ${app}.`);
  }
  okAnswer(await api('/xacml/authzen/set-attribute', { object: 'subject', property: 'acr', attributeId: ACR_ATTRIBUTE }), 'the catalogue row subject.acr');
  const page = await ownPolicy(api, get, app);
  let allowed = ((page.attributes ?? {}) as { ssfAllowedEvents?: unknown }).ssfAllowedEvents ?? [];
  if (typeof allowed === 'string') allowed = [allowed];
  if (Array.isArray(allowed) && allowed.length && !allowed.includes(PEP_EVENT)) {
    okAnswer(await api('/applications/add', { application: app, attribute: 'ssfAllowedEvents', value: PEP_EVENT }), 'letting pep-policies-changed through ssfAllowedEvents', 'already');
    console.log(`Added ${PEP_EVENT} to ${app}'s ssfAllowedEvents.`);
  }
  writePepSection(configPath, name, mode);
  console.log(`Wrote a ${mode} pep section into ${configPath}.`);
}

/**
 * attr1 on the test user. Defining it needs a Security Administrator token. A refusal there is not
 * fatal: the value is still tried, and only a second refusal prints what to do instead.
 */
export async function setTestAttribute(api: Api, security: Api, user: string): Promise<boolean> {
  const defined = await security('/policies/define-person-attribute', defineAttributeBody());
  const words = `${errorsOf(defined.body).join(' ')} ${String(defined.body.error_description ?? defined.body.error ?? '')}`.toLowerCase();
  const notAllowed = defined.status === 401 || defined.status === 403 || words.includes('security administrator') || words.includes('insufficient_scope');
  if (!notAllowed && !(defined.status === 200 && defined.body.ok !== false)) {
    if (!words.includes('already') && !words.includes('exists')) {
      throw new Error(`defining the custom attribute ${TEST_ATTRIBUTE}: refused (${defined.status}): ${JSON.stringify(defined.body).slice(0, 400)}`);
    }
  }
  const answered = await api('/users/set-attribute', { user, attribute: TEST_ATTRIBUTE, value: TEST_ATTRIBUTE_VALUE });
  if (answered.status === 200 && answered.body.ok !== false) {
    console.log(`${user} has ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE} (a custom attribute of the realm).`);
    return true;
  }
  if (notAllowed) {
    console.log(`The custom attribute ${TEST_ATTRIBUTE} is not defined, and this credential cannot define it:`);
    console.log('sts-api-client no longer holds SECURITY_ADMIN here (iya-sts seeds it there; an operator took it');
    console.log('out). Put it back on Roles, or sign in to the console as a Security Administrator');
    console.log('(the bootstrap administrator is), open Directory > Policies > Attribute policy > Custom');
    console.log(`attributes, and add ${TEST_ATTRIBUTE} (label "Attribute 1", syntax string, one value). Then run`);
    console.log(`this script again to give ${user} ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE}.`);
  } else {
    console.log(`${user} does not have ${TEST_ATTRIBUTE} yet: ${errorsOf(answered.body).join(' ').slice(0, 300)}`);
  }
  return false;
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
  const args = parseArgs(argv);
  if (args.help) {
    console.log(usage());
    return;
  }
  const files = filesOf(args.config);
  const port = demoPort(process.env.PORT, containerPort());
  const endpoints = endpointsFor(files.entityId, files.acsUrl, {
    publicUrl: args.publicUrl, publicUrlGiven: args.publicUrlGiven, port,
  });
  files.entityId = endpoints.entityId;
  files.acsUrl = endpoints.acsUrl;
  const { origin, base } = realmOf(args.idp);

  if (args.dryRun) {
    const xml = existsSync(files.cert) ? '<the SP metadata from the configuration>' : '<the SP metadata, once the key pair exists>';
    if (!existsSync(files.key)) console.log(`# would generate the key pair ${files.key}, ${files.cert}`);
    if (files.idpCa) console.log(`# would save ${origin}'s listener CA trust chain to ${files.idpCa}`);
    console.log(`# would write ${files.spMetadata}`);
    for (const c of planFor(files, base, args.testUser, xml)) {
      console.log(`${c.method} ${c.path}  # ${c.why}${c.body ? `\n${JSON.stringify(c.body, null, 2)}` : ''}`);
    }
    if (args.pep) {
      for (const line of pepPlan(files, base, args.pepName, args.pep)) console.log(line);
    }
    return;
  }

  // 1. The key pair.
  if (!existsSync(files.key) && !existsSync(files.cert)) {
    console.log('No key pair yet; generating one.');
    await cli(['generate-keys', '--config', args.config, '--cn', SP_CERT_CN]);
  }

  // 2. The listener CA trust chain, written whole to idpCa's file on every run (trust on first use).
  let ca: string | undefined;
  if (files.idpCa) {
    const chain = await saveTrustChain(origin, files.idpCa);
    console.log(`Saved ${origin}'s listener CA trust chain (${chain.count} certificate(s)) to ${chain.path}:`);
    console.log(`  ${trustNote(chain)}`);
    console.log(`  trust anchor ${chain.anchor.subject.replace(/\n/g, ', ')}`);
    console.log(`  sha256 ${chain.anchor.fingerprint256}`);
    console.log('  Compare the anchor with the Root CA on iya-sts\'s Server configuration → PKI page.');
    console.log('  The demo image build copies that trust chain in. Rebuild it after running this against another iya-sts.');
    ca = readFileSync(files.idpCa, 'utf8');
  }

  // 3. The SP metadata, built from the entityID and ACS this run registers, and the application from it.
  const spMetadataXml = metadataFor(args.config, files.entityId, files.acsUrl);
  mkdirSync(dirname(files.spMetadata), { recursive: true });
  writeFileSync(files.spMetadata, spMetadataXml);
  console.log(`Wrote the service provider metadata to ${files.spMetadata}`);
  const secret = process.env.ADMIN_API_CLIENT_SECRET || process.env.STS_ADMIN_API_CLIENT_SECRET || '';
  if (!secret) throw new Error('neither ADMIN_API_CLIENT_SECRET nor STS_ADMIN_API_CLIENT_SECRET is set, so no /admin-api token can be minted.');
  const token = await mintAdminToken(origin, base, ca, secret);
  // Every /admin-api call goes through adminCall(): a marked operation gets a fresh transaction
  // identifier, created with the token that makes the call.
  const raw = (tolerateDenied: boolean): AdminSend => (method, path, bearer, body, headers) => json(`${base}/admin-api${path}`, ca, {
    method,
    headers: {
      accept: 'application/json',
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      authorization: `Bearer ${bearer}`,
      ...headers,
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  }, tolerateDenied);
  const transactions = new AdminTransactions(raw(true));
  const api: Api = (path, body) => adminCall(transactions, raw(false), 'POST', path, token, body);
  const [create, upload] = planFor(files, base, args.testUser, spMetadataXml);
  const created = await api('/applications/create', create!.body);
  if (created.body.ok) {
    console.log(`Registered ${files.entityId} from its metadata.`);
    if (typeof created.body.message === 'string' && /NOT consumed/.test(created.body.message)) {
      throw new Error(`iya-sts created the application but refused its metadata: ${created.body.message}`);
    }
  } else if (errorsOf(created.body).some((e) => /already in this registry/i.test(e))) {
    const consumed = await api('/saml2/upload-metadata', upload!.body);
    if (!consumed.body.ok) throw new Error(`iya-sts refused the metadata: ${JSON.stringify(consumed.body).slice(0, 500)}`);
    console.log(`${files.entityId} was registered already; its metadata was consumed again.`);
  } else {
    throw new Error(`iya-sts refused to create ${files.entityId}: ${JSON.stringify(created.body).slice(0, 500)}`);
  }

  for (const [attribute, value] of Object.entries(ENCRYPTION)) {
    const set = await api('/applications/set', { application: files.entityId, attribute, value });
    if (!set.body.ok) throw new Error(`setting ${attribute}=${value} was refused: ${JSON.stringify(set.body).slice(0, 300)}`);
  }
  console.log('Assertions to it are encrypted: AES-256-GCM, the key wrapped with RSA-OAEP (SHA-256).');

  // 3a. Several people in one browser.
  const multiple = await api('/config/set', MULTIPLE_ACCOUNTS);
  if (!multiple.body.ok) throw new Error(`setting authn.multipleAccounts was refused: ${JSON.stringify(multiple.body).slice(0, 300)}`);
  console.log('authn.multipleAccounts is on: one browser may hold several signed-in people.');

  // 3b. The Shared Signals receiver's access, then a TLS client certificate the realm issues.
  const get: Api = (path, _body) => adminCall(transactions, raw(false), 'GET', path, token);
  if (files.ssfTransmitter) {
    for (const call of ssfCalls(files, base)) {
      const r = await api(call.path.slice(`${base}/admin-api`.length), call.body);
      const errors = errorsOf(r.body).join(' ');
      // Each step is idempotent from here: a value already there, or a member already holding the role.
      if (!r.body.ok && !/already/i.test(errors)) throw new Error(`${call.why}: refused: ${JSON.stringify(r.body).slice(0, 400)}`);
      if (!r.body.ok) console.log(`  ${call.why}: already so (${errors.slice(0, 160)})`);
    }
    await issueSsfClientCertificate(api, get, files, args.config);
    const issuedPaths = ssfClientPaths(args.config);
    waitUntilReadable(issuedPaths.key, 'ssf.clientKey');
    waitUntilReadable(issuedPaths.cert, 'ssf.clientCertificate');
    await retireSpTrust(api, files, args.config);
    console.log(`Shared Signals: ${files.entityId} holds SSF_MANAGE and authenticates to /ssf/* with the TLS client certificate the realm issued to it.`);
  }

  // 4. The IdP metadata, for the library.
  const url = idpMetadataUrl(base, files.entityId);
  const fetched = await send(url, { headers: { accept: 'application/samlmetadata+xml' } }, ca ? { ca } : {}, 'metadata');
  if (fetched.status !== 200) throw new Error(`${url} answered ${fetched.status}`);
  const idp = readIdpMetadata(fetched.body);
  mkdirSync(dirname(files.idpMetadata), { recursive: true });
  writeFileSync(files.idpMetadata, fetched.body);
  console.log(`Saved the IdP metadata to ${files.idpMetadata}:`);
  console.log(`  entityID   ${idp.entityId}`);
  console.log(`  SSO        ${idp.ssoUrls.redirect ?? idp.ssoUrls.post}`);
  console.log(`  artifacts  ${[...idp.artifactResolutionServices.values()].join(', ') || '(none)'}`);

  // 5. The test user.
  if (args.testUser) {
    const found = await get(`/users?user=${encodeURIComponent(args.testUser)}`, undefined);
    const password = process.env.SAML_DEMO_USER_PASSWORD || '';
    if (found.body.known === true && password) {
      const set = await api('/users/set-password', { user: args.testUser, password, passwordConfirm: password });
      if (!set.body.ok) throw new Error(`setting ${args.testUser}'s password was refused: ${JSON.stringify(set.body).slice(0, 300)}`);
      console.log(`User ${args.testUser} already exists; its password is now SAML_DEMO_USER_PASSWORD.`);
    } else if (found.body.known === true) {
      console.log(`User ${args.testUser} already exists; its password is unchanged (set SAML_DEMO_USER_PASSWORD to replace it).`);
    } else {
      const attributes = { cn: `SAML Demo ${args.testUser}`, givenName: 'SAML', sn: 'Demo', displayName: `SAML Demo ${args.testUser}`, mail: `${args.testUser}@saml-demo.test` };
      const body = password
        ? { username: args.testUser, invent: false, credential: 'password', password, passwordConfirm: password, attributes }
        : { username: args.testUser, invent: false, credential: 'generate', attributes };
      const made = await api('/users/create', body);
      if (!made.body.ok) throw new Error(`creating ${args.testUser} was refused: ${JSON.stringify(made.body).slice(0, 300)}`);
      console.log(`Created user ${args.testUser}.`);
      if (made.body.password) {
        // rcbj: a generated password is never printed. It goes to a file only its owner can read,
        // and only the path, which does not depend on the password, is printed.
        const saved = generatedFile(resolve(dirname(resolve(args.config)), 'generated'), args.testUser);
        writePrivate(saved, `${String(made.body.password)}\n`);
        console.log(`Generated a password for ${args.testUser}; it is in ${saved} (readable by you only).`);
      }
    }
    let security: Api;
    try {
      const securityToken = await mintAdminToken(origin, base, ca, secret, 'admin:read admin:security');
      security = (path, body) => adminCall(transactions, raw(true), 'POST', path, securityToken, body);
    } catch {
      security = async () => ({ status: 403, body: { error: 'insufficient_scope' } });
    }
    const tolerate: Api = (path, body) => adminCall(transactions, raw(true), 'POST', path, token, body);
    await setTestAttribute(tolerate, security, args.testUser);
  }
  if (args.pep) {
    await setupPep(api, get, files, args.config, args.pepName, args.pep);
    console.log(`pep: ${args.pepName}, ${args.pep} (GET /orders/42 and GET /${ATTRIBUTE_PROTECTED} need a sign-in; any other method is denied)`);
  }
  console.log('Done. Start the demo with: docker compose up --build');
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((err: Error) => {
    console.error(err.message);
    process.exit(1);
  });
}
