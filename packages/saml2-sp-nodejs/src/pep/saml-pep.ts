// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Wires the shared `iya-pep` package into this service provider. The PEP knows no SAML: this module
// fills the `pep` section's defaults, refuses a key this library already uses, and turns a validated
// sign-in into the PEP's subject. `iya-pep` is imported only when a PEP is built, so a configuration
// with no `pep` section never loads it.

import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { isAbsolute, resolve } from 'node:path';
import { SamlError } from '../errors.ts';
import type { SamlLogin } from '../response.ts';
import { usernameOf } from '../response.ts';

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

/** What a decision answers, whether it came from the engine or from this module. */
export interface AccessDecision {
  isPermit(): boolean;
  why(): string;
  /** 200 only for a permit. A deny and an unavailable decision are both 403. */
  httpStatus(): number;
  kind(): unknown;
  obligations(): unknown[];
}

/** A decision that did not ask the engine. */
export class LocalDecision implements AccessDecision {
  readonly #kind: 'Permit' | 'Deny' | 'Unavailable';
  readonly #why: string;
  readonly #obligations: unknown[];

  constructor(kind: 'Permit' | 'Deny' | 'Unavailable', why: string, obligations: unknown[] = []) {
    this.#kind = kind;
    this.#why = why;
    this.#obligations = obligations;
  }

  isPermit(): boolean {
    return this.#kind === 'Permit';
  }

  why(): string {
    return this.#why;
  }

  httpStatus(): number {
    return this.#kind === 'Permit' ? 200 : 403;
  }

  kind(): 'Permit' | 'Deny' | 'Unavailable' {
    return this.#kind;
  }

  obligations(): unknown[] {
    return this.#obligations;
  }
}

/** A Deny that did not ask the engine: no session, or one that has ended. */
export function deny(why: string): AccessDecision {
  return new LocalDecision('Deny', why);
}

/** No PEP is configured, so nothing is permitted. */
export function unavailable(why: string): AccessDecision {
  return new LocalDecision('Unavailable', why);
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
    const key = map.assertionKey;
    map.assertionKey = !key || isAbsolute(key) ? key : resolve(baseDir, key);
  }
  if (!Object.prototype.hasOwnProperty.call(map, 'signals')) {
    const receiver = typeof config.ssf === 'object' && config.ssf !== null && !Array.isArray(config.ssf) && config.signals !== false;
    map.signals = receiver;
  }
  if (!Object.prototype.hasOwnProperty.call(map, 'tlsCa') && idpCaPem) map.tlsCa = idpCaPem;
  return map;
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
  /** The thumbprint `keyThumbprint()` is taken from, when the package exports it. */
  pemThumbprint?(pem: string): string | undefined;
}

/** The package's PEP, before this module gives it the shape the rest of the library calls. */
interface EnginePep {
  readonly config: { mode?: unknown; permitCacheMs?: number; application?: string };
  keyThumbprint(): string;
  start(): void | Promise<void>;
  stop(): void | Promise<void>;
  decide(subject: unknown, access: unknown): Promise<unknown> | unknown;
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
  decide(subject: unknown, access: unknown): Promise<AccessDecision>;
  onPolicyEvent(event: unknown): boolean | void | Promise<boolean | void>;
  setEventStream?(state: unknown): void;
  status(): unknown;
}

export interface BuiltPep {
  pep: PepHandle;
  engine: PepEngine;
}

const MISSING = 'npm test could not load iya-pep';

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
    // A variable specifier, so the compile does not require the package's types. Runtime still loads iya-pep.
    const spec = 'iya-pep';
    mod = await import(spec) as Record<string, unknown>;
  } catch (err) {
    throw new SamlError('config', MISSING, { cause: err });
  }
  const nested = mod.default && typeof mod.default === 'object' ? mod.default as Record<string, unknown> : undefined;
  const root = (mod.Pep ? mod : nested ?? mod) as Record<string, unknown>;
  const Pep = root.Pep as PepEngine['Pep'] | undefined;
  const fromJson = root.fromJson as PepEngine['fromJson'] | undefined;
  const user = root.user as PepEngine['user'] | undefined;
  const access = root.access as PepEngine['access'] | undefined;
  const pemThumbprintOf = root.pemThumbprint as PepEngine['pemThumbprint'] | undefined;
  if (!Pep?.create || !fromJson || !user || !access) throw new SamlError('config', MISSING);
  return { Pep, fromJson, user, access, pemThumbprint: pemThumbprintOf };
}

/**
 * The engine's `config` is a property; callers here use a method. Its decision's
 * `why`, `kind` and `obligations` are properties, and `decide` returns a promise.
 */
function adaptPep(enginePep: EnginePep): PepHandle {
  return {
    config: () => enginePep.config,
    keyThumbprint: () => enginePep.keyThumbprint(),
    start: () => enginePep.start(),
    stop: () => enginePep.stop(),
    decide: async (subject, access) => asAccessDecision(await enginePep.decide(subject, access)),
    onPolicyEvent: (event) => enginePep.onPolicyEvent(event),
    setEventStream: (state) => { enginePep.setEventStream?.(state); },
    status: () => enginePep.status(),
  };
}

function asAccessDecision(decision: unknown): AccessDecision {
  if (!decision || typeof decision !== 'object') return unavailable('the PEP returned no decision');
  const row = decision as {
    isPermit?: () => boolean;
    why?: (() => string) | string;
    httpStatus?: () => number;
    kind?: unknown;
    obligations?: (() => unknown[]) | unknown[];
  };
  if (
    typeof row.why === 'function' && typeof row.kind === 'function' && typeof row.obligations === 'function'
    && typeof row.isPermit === 'function' && typeof row.httpStatus === 'function'
  ) {
    return row as AccessDecision;
  }
  const why = typeof row.why === 'function' ? String(row.why.call(row)) : typeof row.why === 'string' ? row.why : '';
  const obligationsRaw = typeof row.obligations === 'function' ? row.obligations.call(row) : row.obligations;
  const obligations = Array.isArray(obligationsRaw) ? obligationsRaw : [];
  return new LocalDecision(decisionKind(row), why, obligations);
}

function sameEngineThumbprint(engine: PepEngine, pem: string | undefined, thumbprint: string): boolean {
  if (!pem || !thumbprint) return false;
  if (engine.pemThumbprint) {
    const theirs = engine.pemThumbprint(pem);
    if (typeof theirs === 'string') return theirs === thumbprint;
  }
  return pemThumbprint(pem) === thumbprint;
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

/** A decision's kind, spelled Permit, Deny or Unavailable. `kind` may be a method or the engine's property. */
export function decisionKind(decision: { isPermit?: () => boolean; kind?: unknown }): 'Permit' | 'Deny' | 'Unavailable' {
  if (typeof decision.isPermit === 'function' && decision.isPermit.call(decision)) return 'Permit';
  const raw = decision.kind;
  const kind = typeof raw === 'function' ? raw.call(decision) : raw;
  const name = typeof kind === 'string' ? kind : kind && typeof kind === 'object' && 'name' in kind ? String((kind as { name: unknown }).name) : String(kind ?? '');
  if (/^deny$/i.test(name)) return 'Deny';
  if (/^permit$/i.test(name)) return 'Permit';
  return 'Unavailable';
}

/** Confirms a PEM is a private key this process can read. Used by the TLS client identity check. */
export function privateKeyType(pem: string): string | undefined {
  try {
    return createPrivateKey(pem).asymmetricKeyType;
  } catch {
    return undefined;
  }
}
