// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The event types this receiver asks for, and what an event's subject names. CAEP (OpenID CAEP 1.0)
// is about SESSIONS; RISC (OpenID RISC 1.0) is about ACCOUNTS. Subject identifiers are RFC 9493's,
// and SSF 1.0 section 3's complex subject (`user`, `session`, `device`, ...).

const CAEP = 'https://schemas.openid.net/secevent/caep/event-type/';
const RISC = 'https://schemas.openid.net/secevent/risc/event-type/';
const SSF = 'https://schemas.openid.net/secevent/ssf/event-type/';

/**
 * Every event type of OpenID CAEP 1.0 (eight, about sessions) and OpenID RISC 1.0 (fourteen, about
 * accounts), and SSF 1.0's own two (about the stream). Register a handler with `receiver.on(EVENT.x, …)`.
 */
export const EVENT = {
  // CAEP 1.0
  sessionRevoked: `${CAEP}session-revoked`,
  tokenClaimsChange: `${CAEP}token-claims-change`,
  credentialChange: `${CAEP}credential-change`,
  assuranceLevelChange: `${CAEP}assurance-level-change`,
  deviceComplianceChange: `${CAEP}device-compliance-change`,
  sessionEstablished: `${CAEP}session-established`,
  sessionPresented: `${CAEP}session-presented`,
  riskLevelChange: `${CAEP}risk-level-change`,
  // RISC 1.0
  accountCredentialChangeRequired: `${RISC}account-credential-change-required`,
  accountPurged: `${RISC}account-purged`,
  accountDisabled: `${RISC}account-disabled`,
  accountEnabled: `${RISC}account-enabled`,
  identifierChanged: `${RISC}identifier-changed`,
  identifierRecycled: `${RISC}identifier-recycled`,
  credentialCompromise: `${RISC}credential-compromise`,
  optIn: `${RISC}opt-in`,
  optOutInitiated: `${RISC}opt-out-initiated`,
  optOutCancelled: `${RISC}opt-out-cancelled`,
  optOutEffective: `${RISC}opt-out-effective`,
  recoveryActivated: `${RISC}recovery-activated`,
  recoveryInformationChanged: `${RISC}recovery-information-changed`,
  /** Deprecated by RISC 1.0 in favour of CAEP's session-revoked; still sent by some transmitters. */
  sessionsRevoked: `${RISC}sessions-revoked`,
  // SSF 1.0
  verification: `${SSF}verification`,
  streamUpdated: `${SSF}stream-updated`,
} as const;

/** The eight CAEP event types. */
export const CAEP_EVENTS: readonly string[] = Object.values(EVENT).filter((u) => u.startsWith(CAEP));
/** The fourteen RISC event types. */
export const RISC_EVENTS: readonly string[] = Object.values(EVENT).filter((u) => u.startsWith(RISC));

/** What the receiver asks the transmitter for by default. */
export const DEFAULT_EVENTS_REQUESTED: readonly string[] = [
  EVENT.sessionRevoked, EVENT.credentialChange, EVENT.assuranceLevelChange, EVENT.tokenClaimsChange,
  EVENT.accountDisabled, EVENT.accountEnabled, EVENT.accountPurged, EVENT.credentialCompromise,
  EVENT.sessionsRevoked, EVENT.accountCredentialChangeRequired,
];

/**
 * The events that end the matching local sessions by default: the session itself was revoked, or the
 * account behind it was disabled, deleted, compromised or had every session revoked. The others are
 * handed to the application's handlers and end nothing unless it says so.
 */
export const DEFAULT_ENDING_EVENTS: readonly string[] = [
  EVENT.sessionRevoked, EVENT.accountDisabled, EVENT.accountPurged, EVENT.credentialCompromise, EVENT.sessionsRevoked,
];

/**
 * Opt-in, as `endOn: EXTENDED_ENDING_EVENTS`: the defaults, and also a changed credential, changed
 * claims (the person signs in again to get the new ones) and a changed identifier. Ask the transmitter
 * for them too: `eventsRequested: [...DEFAULT_EVENTS_REQUESTED, EVENT.identifierChanged]`.
 */
export const EXTENDED_ENDING_EVENTS: readonly string[] = [
  ...DEFAULT_ENDING_EVENTS, EVENT.credentialChange, EVENT.tokenClaimsChange, EVENT.identifierChanged,
];

/** Who and what an event's subject names, in the terms the session index is searched by. */
export interface SubjectRef {
  /** The person: an `iss_sub`'s `sub` (when its `iss` is the transmitter's issuer), or a bare opaque subject's `id`. */
  person?: string;
  /** An `email` subject's address. */
  email?: string;
  /** The identity provider session: a complex subject's `session` (`opaque` id, or an `iss_sub`'s `sub`). */
  idpSession?: string;
}

function simple(id: Record<string, unknown> | undefined, issuer: string): { sub?: string; email?: string; opaque?: string } {
  if (!id || typeof id !== 'object') return {};
  const format = String(id.format ?? id.subject_type ?? '');
  if (format === 'iss_sub' && typeof id.sub === 'string' && (id.iss === undefined || id.iss === issuer)) return { sub: id.sub };
  if (format === 'email' && typeof id.email === 'string') return { email: id.email };
  if (format === 'opaque' && typeof id.id === 'string') return { opaque: id.id };
  if (format === 'aliases' && Array.isArray(id.identifiers)) {
    return Object.assign({}, ...id.identifiers.map((x: unknown) => simple(x as Record<string, unknown>, issuer)));
  }
  return {};
}

/**
 * Reads an event's subject: SSF 1.0's `sub_id` claim, or (deprecated) a `subject` member of the event
 * itself. A complex subject's `user` names the person and its `session` the identity provider session.
 */
export function subjectOf(subId: unknown, issuer: string): SubjectRef {
  if (!subId || typeof subId !== 'object') return {};
  const id = subId as Record<string, unknown>;
  const format = String(id.format ?? id.subject_type ?? '');
  const out: SubjectRef = {};
  if (format === 'complex' || (!format && (id.user || id.session))) {
    const user = simple(id.user as Record<string, unknown>, issuer);
    const session = simple(id.session as Record<string, unknown>, issuer);
    // A user given as an opaque identifier is the subject identifier, as at the top level.
    if (user.sub ?? user.opaque) out.person = (user.sub ?? user.opaque)!;
    if (user.email) out.email = user.email;
    const s = session.opaque ?? session.sub;
    if (s) out.idpSession = s;
    return out;
  }
  const one = simple(id, issuer);
  // A bare opaque subject is the subject identifier: the person, never a session.
  if (one.sub ?? one.opaque) out.person = (one.sub ?? one.opaque)!;
  if (one.email) out.email = one.email;
  return out;
}
