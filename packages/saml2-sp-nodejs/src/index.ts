// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
/**
 * saml2-sp-nodejs: a server-side SAML 2.0 service provider.
 *
 * ```ts
 * import { ServiceProvider } from 'saml2-sp-nodejs';
 *
 * const sp = await ServiceProvider.fromFile('saml.json');
 * const request = sp.login({ relayState: '/' });     // keep request.id with the browser, then redirect
 * const who = await sp.acs({ method, url, body }, { requestId });   // at the ACS
 * ```
 *
 * @packageDocumentation
 */

export { ServiceProvider } from './service-provider.ts';
export type { AcsOptions, AcsRequest, LoginOptions, LoginRequest, ServiceProviderOptions } from './service-provider.ts';
export { readConfigFile, resolveConfig } from './config.ts';
export type { RequestBinding, ResolvedConfig, ResponseBinding, SamlConfig } from './config.ts';
export type { SamlLogin } from './response.ts';
export { usernameOf, USERNAME_ATTRIBUTES } from './response.ts';
export type { IdpMetadata } from './metadata.ts';
export { HashedReplayCache, MemoryReplayCache } from './replay.ts';
export { RandomCacheKeyProvider, StaticCacheKeyProvider, DEFAULT_IDLE_TIMEOUT_MS, DEFAULT_ABSOLUTE_LIFETIME_MS } from './cache.ts';
export type { CacheKey, CacheKeyProvider, CacheLifetimes, Envelope } from './cache.ts';
export type { ReplayCache } from './replay.ts';
export { CacheKeyUnavailableError, SamlError } from './errors.ts';
export type { SamlErrorCode, SamlStatus } from './errors.ts';
export { postFormHtml } from './bindings.ts';
export { KEY_TYPES, createSelfSignedKeyPair } from './x509.ts';
export type { KeyType } from './x509.ts';
export { DECRYPTION_FAILED } from './encryption.ts';
export type { DecryptOptions } from './encryption.ts';
export { encryptionMethods } from './metadata.ts';
export { SIGNATURE_METHODS, digestMethodFor, signatureMethodFor } from './xml-algorithms.ts';
export type { KeyPair, KeyPairOptions } from './x509.ts';
export { DEFAULT_FAILURE_TRACK_SIZE, DEFAULT_RETRY_BUDGET, DEFAULT_RETRY_BUDGET_MS, DEFAULT_RETRY_CLOCK_SKEW_MS, DEFAULT_RETRY_LIST_SIZE, DEFAULT_RETRY_WINDOW_MS, SignalsReceiver, addSubjectsSetting } from './ssf/receiver.ts';
export type { SignalEvent, SignalsReceiverOptions } from './ssf/receiver.ts';
export { MemorySessionIndex, MemorySessionStore, StoreSessionIndex, trackedFrom, DEFAULT_SUBJECT_ATTRIBUTE } from './ssf/session-index.ts';
export type { SessionIndex, SessionIndexOptions, SessionStore, StoredEntry, StoreSessionIndexOptions, TrackedSession } from './ssf/session-index.ts';
export { EVENT, CAEP_EVENTS, RISC_EVENTS, DEFAULT_EVENTS_REQUESTED, DEFAULT_ENDING_EVENTS, EXTENDED_ENDING_EVENTS, subjectOf } from './ssf/events.ts';
export {
  POLICIES_CHANGED_EVENT, AMR_ATTRIBUTES, IYA_PEP_SPEC, NOT_INSTALLED as PEP_NOT_INSTALLED, deny, unavailable, expandPlaceholder, pepSection, subjectOf as pepSubjectOf,
  wantsEvents, statusMap, jwkThumbprint, pemThumbprint, sameThumbprint, buildPep, engineSubject, engineAccess,
} from './pep/saml-pep.ts';
export type { AccessRequest, AccessDecision, Decision, Obligation, PepJson, PepSubject, PepHandle, PepEngine, BuiltPep } from './pep/saml-pep.ts';
export type { SubjectRef } from './ssf/events.ts';
