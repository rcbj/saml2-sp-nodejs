// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

/**
 * What kind of failure a {@link SamlError} is. An application usually answers every one of them the
 * same way (the sign-in failed, start again), and logs the code and message for the operator.
 *
 * - `config`: the configuration is incomplete or contradictory.
 * - `metadata`: the identity provider's metadata could not be fetched or does not describe what is needed.
 * - `binding`: the request at the assertion consumer service does not carry a SAML message in a binding
 *   this service provider accepts.
 * - `xml`: the message is not well-formed XML, or carries a DOCTYPE.
 * - `signature`: a signature is missing, uses an algorithm that is refused, or does not verify.
 * - `status`: the identity provider answered with a non-success status. {@link SamlError.status} has it.
 * - `validation`: the message verified but a check on its content failed (audience, recipient, time
 *   window, `InResponseTo`, issuer, ...).
 * - `replay`: the assertion has been accepted before.
 * - `artifact`: the artifact could not be resolved.
 * - `decryption`: an encrypted assertion or NameID could not be decrypted.
 * - `ssf`: the Shared Signals transmitter could not be found, or its stream created or polled.
 * - `cache_key_unavailable`: the `cacheKeyProvider` threw or rejected (a key-management outage). Nothing
 *   was deleted; the same call can succeed once the provider recovers. See {@link CacheKeyUnavailableError}.
 */
export type SamlErrorCode =
  | 'config'
  | 'metadata'
  | 'binding'
  | 'xml'
  | 'signature'
  | 'status'
  | 'validation'
  | 'replay'
  | 'artifact'
  | 'decryption'
  | 'ssf'
  | 'cache_key_unavailable';

/** The status an identity provider answered with, when it was not `Success`. */
export interface SamlStatus {
  /** The top-level `StatusCode`, e.g. `urn:oasis:names:tc:SAML:2.0:status:Responder`. */
  code: string;
  /** The second-level `StatusCode`, e.g. `urn:oasis:names:tc:SAML:2.0:status:AuthnFailed`. */
  subCode?: string;
  /** The `StatusMessage`, if there was one. It is the identity provider's text; do not show it as yours. */
  message?: string;
}

/** Every failure this module reports is one of these. */
export class SamlError extends Error {
  /** What kind of failure it is. */
  readonly code: SamlErrorCode;
  /** For `code === 'status'`: the status the identity provider answered with. */
  readonly status?: SamlStatus;

  constructor(code: SamlErrorCode, message: string, options: { cause?: unknown; status?: SamlStatus } = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = 'SamlError';
    this.code = code;
    if (options.status) this.status = options.status;
  }
}

/**
 * The `cacheKeyProvider` threw or rejected while a session index or the replay cache asked it for a
 * key. Nothing was deleted. The message is fixed and carries nothing from the provider; the provider's
 * own error is not attached, so it cannot reach a log through this one.
 */
export class CacheKeyUnavailableError extends SamlError {
  /**
   * From a lookup that went on past the entries it could not read: the local ids of those it could.
   * Undefined when nothing was looked up.
   */
  readonly readable: string[] | undefined;
  /**
   * From the same lookup: each entry it could not read, by its slot key (a hash) and its sign-in marker
   * (read from the row's clear metadata, never decrypted).
   */
  readonly unreadable: Array<{ slot: string; marker: string }> | undefined;

  constructor(readable?: string[], unreadable?: Array<{ slot: string; marker: string }>) {
    super('cache_key_unavailable', 'the cache key provider is unavailable');
    this.name = 'CacheKeyUnavailableError';
    this.readable = readable;
    this.unreadable = unreadable;
  }
}
