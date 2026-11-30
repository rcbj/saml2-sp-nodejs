// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
// The AuthZEN case table, turned into this library's sign-in and access. Shared by the offline runner
// and the env-gated live comparison. It does not load iya-pep.

import { readFileSync } from 'node:fs';
import { decisionKind, type AccessDecision, type AccessRequest, type SamlLogin, type ServiceProvider } from '../src/index.ts';
import { MemorySessionIndex } from '../src/ssf/session-index.ts';
import { IDP_ENTITY } from './stub-idp.ts';

export const TABLE = JSON.parse(readFileSync(new URL('./authzen/cases.json', import.meta.url), 'utf8')) as {
  supportedObligations: string[];
  directory: Record<string, Record<string, string>>;
  catalogue: Array<Record<string, unknown>>;
  policies: Record<string, { name?: string; alfa: string; xacml: string; kind: string; policyId: string }>;
  logins: Record<string, { nameId?: string; acr?: string; attributes?: Record<string, string[]>; friendlyNames?: Record<string, string> }>;
  cases: Array<Record<string, unknown>>;
};

const SESSION = 'L-authzen';
const MISSING = 'npm test could not load iya-pep';

export async function requireEngine(): Promise<void> {
  try {
    const mod = await import('iya-pep') as { Pep?: { create?: unknown }; default?: { Pep?: { create?: unknown } } };
    const root = mod.Pep ? mod : mod.default;
    if (!root?.Pep?.create) {
      const failed = new Error(MISSING);
      (failed as { code?: string }).code = 'ERR_ASSERTION';
      throw failed;
    }
  } catch (err) {
    if (err instanceof Error && err.message === MISSING) throw err;
    const failed = new Error(MISSING);
    (failed as { code?: string }).code = 'ERR_ASSERTION';
    throw failed;
  }
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
}

export function phaseOf(row: Record<string, unknown>): string {
  return typeof row.phase === 'string' ? row.phase : 'root';
}

export function loginOf(row: Record<string, unknown>): SamlLogin {
  const name = String(row.login);
  const base = TABLE.logins[name];
  if (!base) throw new Error(`no login ${name}`);
  const attributes: Record<string, string[]> = {};
  for (const source of [base.attributes, row.attributes as Record<string, unknown> | undefined]) {
    for (const [key, value] of Object.entries(source ?? {})) {
      if (value === null) delete attributes[key];
      else attributes[key] = strings(value);
    }
  }
  const friendly: Record<string, string> = {};
  for (const source of [base.friendlyNames, row.friendlyNames as Record<string, unknown> | undefined]) {
    for (const [key, value] of Object.entries(source ?? {})) friendly[key] = String(value ?? '');
  }
  const acr = typeof row.acr === 'string' ? row.acr : base.acr;
  return {
    nameId: base.nameId ?? '',
    nameIdFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient',
    sessionIndex: 'IDP-AZN',
    authnInstant: new Date(1_760_000_000_000),
    ...(acr ? { authnContextClassRef: acr } : {}),
    attributes,
    attributeFriendlyNames: friendly,
    issuer: IDP_ENTITY,
    binding: 'post',
    encrypted: false,
    responseId: '',
    assertionId: '',
  };
}

function objectOf(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  return value as Record<string, unknown>;
}

export function accessOf(row: Record<string, unknown>): AccessRequest {
  const access = (row.access ?? {}) as Record<string, unknown>;
  const out: AccessRequest = {
    action: String(access.action ?? ''),
    resourceType: String(access.type ?? ''),
    resourceId: String(access.id ?? ''),
  };
  const resource = objectOf(access.resource);
  const action = objectOf(access.actionProperties);
  const context = objectOf(access.context);
  if (resource) out.resourceProperties = resource;
  if (action) out.actionProperties = action;
  if (context) out.context = context;
  return out;
}

export async function ask(sp: ServiceProvider, row: Record<string, unknown>): Promise<AccessDecision> {
  const who = loginOf(row);
  const access = accessOf(row);
  if (row.session === undefined) return sp.decide(who, access);
  const index = new MemorySessionIndex();
  if (row.session === 'tracked') index.add({ localId: SESSION, person: 'azn', idpSession: 'IDP-AZN' });
  return sp.decideSession(index, SESSION, who, access);
}

function obligationsOf(decision: AccessDecision): Array<{ type: unknown; properties: unknown }> {
  return decision.obligations().map((item) => {
    const obligation = (item ?? {}) as { type?: unknown; kind?: unknown; properties?: unknown };
    return { type: obligation.type ?? obligation.kind, properties: obligation.properties ?? {} };
  });
}

export function answerOf(decision: AccessDecision): { decision: string; obligations?: Array<{ type: unknown; properties: unknown }> } {
  const kind = decisionKind(decision);
  if (kind === 'Permit') return { decision: 'Permit', obligations: obligationsOf(decision) };
  return { decision: kind };
}

export function isExpected(answer: { decision: string; obligations?: Array<{ type: unknown; properties: unknown }> }, expect: { decision?: string; obligations?: Array<{ type: unknown; properties: unknown }> }): boolean {
  if (answer.decision !== expect.decision) return false;
  if (expect.decision !== 'Permit') return true;
  const got = (answer.obligations ?? []).map((item) => ({ type: item.type, properties: item.properties }));
  return JSON.stringify(got) === JSON.stringify(expect.obligations ?? []);
}

export function xmlOf(name: string): string {
  return readFileSync(new URL(`./authzen/${name}`, import.meta.url), 'utf8');
}
