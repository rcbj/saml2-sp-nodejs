// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Wires the shared `iya-pep` package into this service provider. The PEP knows no SAML: this module
// fills the `pep` section's defaults, refuses a key this library already uses, and turns a validated
// sign-in into the PEP's subject. `iya-pep` is an optional peer dependency: it is imported only when
// a PEP is built, so a configuration with no `pep` section never needs it, and a `pep` section
// without it is refused at load. Nothing is imported from it statically, not even a type.

import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { isAbsolute, resolve } from 'node:path';
import { SamlError } from '../errors.ts';
import type { SamlLogin } from '../response.ts';
import { usernameOf } from '../response.ts';

/** JSON, as iya-pep's `Json`. */
export type PepJson = null | boolean | number | string | PepJson[] | { [key: string]: PepJson };

/** An obligation or advice: iya-pep's `Obligation`. */
export interface Obligation {
  id: string;
  /** The Obligations Profile type, or `custom`; for an XACML advice, its id. */
  kind: string;
  properties: { [key: string]: PepJson };
}

/**
 * The decision: the type of iya-pep's `Decision`, and every decision this library returns is an
 * instance of that class (or, with the package not installed, an object of the same shape). It is
 * declared here rather than re-exported with `export type ... from 'iya-pep'` so that this
 * library's declarations type-check in a project that has not installed the optional package;
 * `test/decision-shape.check.ts` holds it to the package's, member for member, in `npm test`.
 * `kind`, `why`, `obligations` and `advice` are properties; `httpStatus()` is 200 only for a Permit.
 */
export interface Decision {
  readonly kind: 'Permit' | 'Deny' | 'Unavailable';
  readonly obligations: Obligation[];
  readonly advice: Obligation[];
  readonly why: string;
  isPermit(): boolean;
  httpStatus(): number;
}

/** The event a receiver asks for when the PEP wants policy events. */
export const POLICIES_CHANGED_EVENT = 'urn:iya:sts:secevent:event-type:pep-policies-changed';

/** Attributes read as `amr`, in order. The Microsoft claim is AD FS. */
export const AMR_ATTRIBUTES = [
  'amr',
  'http://schemas.microsoft.com/claims/authnmethodsreferences',
] as const;

/** One access, as {@link ServiceProvider.decide} takes it. The engine's Access is built from this. */
export interface AccessRequest {
  action: string;
  resourceType: string;
  resourceId: string;
  actionProperties?: Record<string, unknown>;
  resourceProperties?: Record<string, unknown>;
  context?: Record<string, unknown>;
}

/** The name this library's decision had before it re-exported the package's. */
export type AccessDecision = Decision;

/**
 * The iya-pep commit this library is built and tested with, as `peerDependencies` names it. A
 * `pep` section without the package installed is refused with this, saying how to enable it.
 */
export const IYA_PEP_SPEC = 'github:rcbj/iya-pep-nodejs#817bb22245d48e54718dde4bf91ff1cc85d92ac3';

/** The refusal of a `pep` section when the iya-pep package is not installed. */
export const NOT_INSTALLED = `pep is configured, and the iya-pep package is not installed; install it to enable the embedded PEP: npm install ${IYA_PEP_SPEC}`;

/** The package's `Decision` class, once the package has been loaded. */
let decisionClass: { deny(why: string): Decision; unavailable(why: string): Decision } | undefined;

/**
 * A decision this library makes without asking the engine. It is the package's `Decision` when the
 * package has been loaded; when it cannot be (no `pep` section and no package), an object of the
 * same shape, so a caller reads one shape either way.
 */
function own(kind: 'Deny' | 'Unavailable', why: string): Decision {
  if (decisionClass) return kind === 'Deny' ? decisionClass.deny(why) : decisionClass.unavailable(why);
  return Object.freeze({
    kind,
    why,
    obligations: [],
    advice: [],
    isPermit: () => false,
    httpStatus: () => 403,
  });
}

/** A Deny that did not ask the engine: no session, or one that has ended. */
export function deny(why: string): Decision {
  return own('Deny', why);
}

/** No decision could be made (no PEP is configured): nothing is permitted. */
export function unavailable(why: string): Decision {
  return own('Unavailable', why);
}

/** Loads iya-pep for its `Decision` when it is installed, so {@link deny} and {@link unavailable} return it. Never throws. */
export async function loadDecision(): Promise<void> {
  if (decisionClass) return;
  try {
    await loadEngine();
  } catch {
    // Not installed: deny() and unavailable() answer with the same shape.
  }
}

/** The PEP's subject for a validated SAML sign-in, before it is handed to the engine. */
export interface PepSubject {
  id: string;
  properties: Record<string, unknown>;
}

/**
 * The `pep` section with this library's defaults filled in, or undefined when there is none.
 * `pdpUrl` and `application` are filled later, once the identity provider's entityID is known.
 * `assertionKey` stays a path: the file is not read here, and a missing file is not an error yet.
 */
export function pepSection(config: { pep?: unknown; signals?: unknown; ssf?: unknown }, baseDir: string, idpCaPem?: string): Record<string, unknown> | undefined {
  if (!config || !Object.prototype.hasOwnProperty.call(config, 'pep') || config.pep == null) return undefined;
  if (typeof config.pep !== 'object' || Array.isArray(config.pep)) throw new SamlError('config', 'pep must be an object');
  const map: Record<string, unknown> = { ...(config.pep as Record<string, unknown>) };
  if (typeof map.assertionKey === 'string') {
    // The PEP reads its key file itself (and again when it rotates), so it gets a path: placeholders
    // expanded, then relative to the configuration file, as saml2-sp-rust does.
    const key = expandPlaceholder(map.assertionKey, 'pep.assertionKey');
    map.assertionKey = !key || isAbsolute(key) ? key : resolve(baseDir, key);
  }
  if (!Object.prototype.hasOwnProperty.call(map, 'signals')) {
    const receiver = typeof config.ssf === 'object' && config.ssf !== null && !Array.isArray(config.ssf) && config.signals !== false;
    map.signals = receiver;
  }
  if (!Object.prototype.hasOwnProperty.call(map, 'tlsCa') && idpCaPem) map.tlsCa = idpCaPem;
  return map;
}

/**
 * Expands an `env:NAME` or `file:PATH` placeholder, as saml2-sp-rust's `config::expand` does:
 * `env:NAME` is the variable's value (which may itself be a placeholder), `file:PATH` is the path.
 * A variable that is not set is refused, and so is nesting deeper than four.
 */
export function expandPlaceholder(value: string, what: string): string {
  let current = value;
  for (let seen = 0; current.startsWith('env:') || current.startsWith('file:'); seen += 1) {
    if (seen >= 4) throw new SamlError('config', `${what}: the placeholder ${current} is nested too deeply`);
    if (current.startsWith('env:')) {
      const name = current.slice(4);
      const got = name ? process.env[name] : undefined;
      if (got === undefined) throw new SamlError('config', `${what}: environment variable ${name || current} is not set`);
      current = got;
    } else {
      current = current.slice(5);
    }
  }
  return current;
}

/** The PEP's subject for a validated sign-in. The id is the username, else the NameID. */
export function subjectOf(login: SamlLogin): PepSubject {
  const username = usernameOf(login);
  const id = username && username.length > 0 ? username : (login.nameId ?? '');
  const properties: Record<string, unknown> = {};
  const attributes = login.attributes ?? {};
  for (const name of Object.keys(attributes).sort()) properties[name] = oneOrMany(attributes[name]);
  const friendly = login.attributeFriendlyNames ?? {};
  for (const name of Object.keys(attributes).sort()) {
    const label = friendly[name];
    if (label && !Object.prototype.hasOwnProperty.call(properties, label)) properties[label] = oneOrMany(attributes[name]);
  }
  for (const name of AMR_ATTRIBUTES) {
    if (Object.prototype.hasOwnProperty.call(attributes, name)) {
      properties.amr = [...(attributes[name] ?? [])];
      break;
    }
  }
  if (login.authnContextClassRef) properties.acr = login.authnContextClassRef;
  if (login.authnInstant && login.authnInstant.getTime() > 0) properties.auth_time = Math.floor(login.authnInstant.getTime() / 1000);
  return { id, properties };
}

function oneOrMany(values: string[] | undefined): unknown {
  if (!values || values.length === 0) return [];
  if (values.length === 1) return values[0];
  return [...values];
}

/** Whether a receiver given this PEP asks for `pep-policies-changed`. */
export function wantsEvents(pep: { config?: (() => { mode?: unknown; permitCacheMs?: number }) | { mode?: unknown; permitCacheMs?: number } }): boolean {
  const config = typeof pep.config === 'function' ? pep.config() : pep.config ?? {};
  return isLocal(config.mode) || (config.permitCacheMs ?? 0) > 0;
}

function isLocal(mode: unknown): boolean {
  if (mode == null) return false;
  if (typeof mode === 'string') return mode.toLowerCase() === 'local';
  if (typeof mode === 'object') {
    const value = mode as { asString?: () => string; name?: string };
    if (typeof value.asString === 'function' && value.asString().toLowerCase() === 'local') return true;
    if (typeof value.name === 'string' && value.name.toLowerCase() === 'local') return true;
  }
  return String(mode).toLowerCase() === 'local';
}

/** {@link Pep.status} as a map a health page can write. It holds no secret. */
export function statusMap(pep: { status?: () => unknown }): Record<string, unknown> {
  try {
    const status = typeof pep.status === 'function' ? pep.status() : undefined;
    if (status && typeof status === 'object' && !Array.isArray(status)) return { ...(status as Record<string, unknown>) };
    return { status: status as unknown };
  } catch {
    return { error: 'status could not be read' };
  }
}

/** RFC 7638 JWK thumbprint (SHA-256, base64url) of the required members, in lexicographic order. */
export function jwkThumbprint(jwk: Record<string, string>): string {
  const members = jwk.kty === 'EC' ? ['crv', 'kty', 'x', 'y'] : jwk.kty === 'RSA' ? ['e', 'kty', 'n'] : Object.keys(jwk).sort();
  const canonical: Record<string, string> = {};
  for (const name of members) {
    const value = jwk[name];
    if (value === undefined) throw new Error(`the JWK has no ${name}`);
    canonical[name] = value;
  }
  return createHash('sha256').update(JSON.stringify(canonical)).digest('base64url');
}

/** The public key's JWK thumbprint, or undefined when the PEM cannot be read. */
export function pemThumbprint(pem: string | undefined): string | undefined {
  if (!pem) return undefined;
  try {
    const exported = createPublicKey(pem).export({ format: 'jwk' });
    if (typeof exported !== 'object' || exported === null) return undefined;
    const jwk = exported as { kty?: string; n?: string; e?: string; crv?: string; x?: string; y?: string };
    if (jwk.kty === 'RSA' && jwk.n && jwk.e) return jwkThumbprint({ e: jwk.e, kty: 'RSA', n: stripLeadingZero(jwk.n) });
    if (jwk.kty === 'EC' && jwk.crv && jwk.x && jwk.y) return jwkThumbprint({ crv: jwk.crv, kty: 'EC', x: jwk.x, y: jwk.y });
    return undefined;
  } catch {
    return undefined;
  }
}

function stripLeadingZero(b64url: string): string {
  const bytes = Buffer.from(b64url, 'base64url');
  if (bytes.length > 1 && bytes[0] === 0) return bytes.subarray(1).toString('base64url');
  return b64url;
}

/** True when `pem`'s JWK thumbprint is `thumbprint`. */
export function sameThumbprint(pem: string | undefined, thumbprint: string | undefined): boolean {
  if (!pem || !thumbprint) return false;
  return pemThumbprint(pem) === thumbprint;
}

/**
 * The engine, as this module calls it. Loaded only by {@link buildPep}.
 * `iya-pep` exports `fromJson`, `user` and `access` as functions and `Pep.create`.
 * It does not export `PepConfig`, `Subject` or `Access` values.
 */
export interface PepEngine {
  Pep: { create(config: unknown): EnginePep };
  fromJson(section: unknown, defaultPdpUrl: string, defaultApplication: string): unknown;
  user(id: string, properties: Record<string, unknown>): unknown;
  access(action: string, resourceType: string, resourceId: string): EngineAccess;
  /** The thumbprint `keyThumbprint()` is taken from. */
  pemThumbprint(pem: string): string | undefined;
  Decision: { deny(why: string): Decision; unavailable(why: string): Decision };
}

/** The package's PEP, before this module gives it the shape the rest of the library calls. */
interface EnginePep {
  readonly config: { mode?: unknown; permitCacheMs?: number; application?: string };
  keyThumbprint(): string;
  start(): void | Promise<void>;
  stop(): void | Promise<void>;
  decide(subject: unknown, access: unknown): Promise<Decision>;
  onPolicyEvent(event: unknown): boolean | void | Promise<boolean | void>;
  setEventStream?(state: unknown): void;
  status(): unknown;
}

interface EngineAccess {
  actionProperties?: Record<string, unknown>;
  resourceProperties?: Record<string, unknown>;
  context?: Record<string, unknown>;
}

/** The embedded PEP, as the receiver and the service provider use it. */
export interface PepHandle {
  config(): { mode?: unknown; permitCacheMs?: number; application?: string };
  keyThumbprint(): string;
  start(): void | Promise<void>;
  stop?(): void | Promise<void>;
  /** Resolves: the engine's `decide` is asynchronous in both modes. */
  decide(subject: unknown, access: unknown): Promise<Decision>;
  onPolicyEvent(event: unknown): boolean | void | Promise<boolean | void>;
  setEventStream?(state: unknown): void;
  status(): unknown;
}

export interface BuiltPep {
  pep: PepHandle;
  engine: PepEngine;
}

function pepDetail(err: unknown): string {
  if (err && typeof err === 'object' && 'detail' in err) {
    const detail = (err as { detail?: unknown }).detail;
    if (typeof detail === 'function') return String(detail.call(err));
    if (typeof detail === 'string' && detail) return detail;
  }
  return err instanceof Error ? err.message : String(err);
}

/**
 * Builds the PEP from the resolved section. Checks that its key is not the service provider's and
 * not the receiver's TLS client key. Sends nothing; `start()` does.
 */
export async function buildPep(section: Record<string, unknown>, idpEntityId: string, entityId: string, spKeyPem: string | undefined, ssfClientKeyPem: string | undefined): Promise<BuiltPep> {
  const engine = await loadEngine();
  let config: unknown;
  try {
    config = engine.fromJson(section, idpEntityId || '', entityId || '');
  } catch (err) {
    let detail = pepDetail(err);
    if (!Object.prototype.hasOwnProperty.call(section, 'pdpUrl') && detail.startsWith('pep.pdpUrl')) {
      detail = `${detail}: the identity provider's entityID is not iya-sts's URL, so name the service in pep.pdpUrl`;
    }
    throw new SamlError('config', detail, { cause: err });
  }
  let pep: PepHandle;
  try {
    pep = adaptPep(engine.Pep.create(config));
  } catch (err) {
    throw new SamlError('config', pepDetail(err), { cause: err });
  }
  let thumbprint = '';
  try {
    thumbprint = pep.keyThumbprint();
  } catch (err) {
    throw new SamlError('config', pepDetail(err), { cause: err });
  }
  // `keyThumbprint()` is the engine's value, so prefer the engine's PEM function when it has one.
  if (sameEngineThumbprint(engine, spKeyPem, thumbprint)) {
    throw new SamlError('config', "pep.assertionKey is the service provider's privateKey (its signing, decryption and TLS client key); the PEP needs a key of its own");
  }
  if (ssfClientKeyPem && sameEngineThumbprint(engine, ssfClientKeyPem, thumbprint)) {
    throw new SamlError('config', 'pep.assertionKey is ssf.clientKey (the Shared Signals receiver\'s TLS client key); the PEP needs a key of its own');
  }
  return { pep, engine };
}

async function loadEngine(): Promise<PepEngine> {
  let mod: Record<string, unknown>;
  try {
    // A variable specifier: the package is optional, so nothing resolves it until a PEP is built.
    const spec = 'iya-pep';
    mod = await import(spec) as Record<string, unknown>;
  } catch (err) {
    const code = (err as { code?: unknown }).code;
    if (code === 'ERR_MODULE_NOT_FOUND' || code === 'MODULE_NOT_FOUND') throw new SamlError('config', NOT_INSTALLED, { cause: err });
    throw new SamlError('config', `iya-pep could not be loaded: ${pepDetail(err)}`, { cause: err });
  }
  const Pep = mod.Pep as PepEngine['Pep'] | undefined;
  const fromJson = mod.fromJson as PepEngine['fromJson'] | undefined;
  const user = mod.user as PepEngine['user'] | undefined;
  const access = mod.access as PepEngine['access'] | undefined;
  const pemThumbprintOf = mod.pemThumbprint as PepEngine['pemThumbprint'] | undefined;
  const DecisionOf = mod.Decision as PepEngine['Decision'] | undefined;
  if (!Pep?.create || !fromJson || !user || !access || !pemThumbprintOf || !DecisionOf?.deny || !DecisionOf.unavailable) {
    throw new SamlError('config', `the installed iya-pep does not export what this library calls; install ${IYA_PEP_SPEC}`);
  }
  decisionClass = DecisionOf;
  return { Pep, fromJson, user, access, pemThumbprint: pemThumbprintOf, Decision: DecisionOf };
}

/**
 * The engine's `config` is a property; callers here use a method. Its decision is handed on as it
 * is: the package's `Decision`.
 */
function adaptPep(enginePep: EnginePep): PepHandle {
  return {
    config: () => enginePep.config,
    keyThumbprint: () => enginePep.keyThumbprint(),
    start: () => enginePep.start(),
    stop: () => enginePep.stop(),
    decide: async (subject, access) => {
      try {
        return await enginePep.decide(subject, access);
      } catch (err) {
        // The package's decide does not throw; if it did, that is a fault, and a fault is Unavailable.
        return unavailable(pepDetail(err));
      }
    },
    onPolicyEvent: (event) => enginePep.onPolicyEvent(event),
    setEventStream: (state) => { enginePep.setEventStream?.(state); },
    status: () => enginePep.status(),
  };
}

function sameEngineThumbprint(engine: PepEngine, pem: string | undefined, thumbprint: string): boolean {
  if (!pem || !thumbprint) return false;
  return engine.pemThumbprint(pem) === thumbprint;
}

/** The engine's subject and access for one decision. */
export function engineSubject(engine: PepEngine, subject: PepSubject): unknown {
  return engine.user(subject.id, subject.properties);
}

export function engineAccess(engine: PepEngine, access: AccessRequest): unknown {
  const built = engine.access(access.action, access.resourceType, access.resourceId);
  if (access.actionProperties) built.actionProperties = access.actionProperties;
  if (access.resourceProperties) built.resourceProperties = access.resourceProperties;
  if (access.context) built.context = access.context;
  return built;
}

/** Confirms a PEM is a private key this process can read. Used by the TLS client identity check. */
export function privateKeyType(pem: string): string | undefined {
  try {
    return createPrivateKey(pem).asymmetricKeyType;
  } catch {
    return undefined;
  }
}
