// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// A Shared Signals receiver for a server-side application (OpenID SSF 1.0, RFC 8936 poll delivery):
// the application's ONE stream at the transmitter carries CAEP and RISC events about every person who
// uses it, and each event is turned into the application's own sessions to end.
//
//   start()       finds the transmitter (/.well-known/ssf-configuration), finds the application's stream
//                 or creates it (poll delivery), and polls it;
//   track()       after a sign-in: this local session belongs to this person and this IdP session;
//   untrack()     after a sign-out;
//   onEndSessions the application's callback: these local sessions must end now;
//   on(type)      the application's handler for an event type, for everything else.
//
// AUTHENTICATION is the application's choice of headers or TLS client certificate (`auth`); with the
// service provider's own key pair as a TLS client certificate no secret is needed at all. Every SET is
// verified — signature against the transmitter's JWKS, `iss`, `aud`, `typ` — before anything acts on
// it, and acknowledged only once it has been handled.
//
// The poll loop is this module's own timer: it is the receiver, and polling is what an RFC 8936
// receiver does. stop() ends it.

import { DEFAULT_ABSOLUTE_LIFETIME_MS } from '../cache.ts';
import { CacheKeyUnavailableError, SamlError } from '../errors.ts';
import { send, type BackChannelOptions } from '../http.ts';
import { POLICIES_CHANGED_EVENT, sameThumbprint, wantsEvents, type PepHandle } from '../pep/saml-pep.ts';
import type { SamlLogin } from '../response.ts';
import { DEFAULT_ENDING_EVENTS, DEFAULT_EVENTS_REQUESTED, EVENT, subjectOf, type SubjectRef } from './events.ts';
import { verifyCompactJws, type Jwk } from './jws.ts';
import { MemorySessionIndex, StoreSessionIndex, trackedFrom, type SessionIndex, type TrackedSession } from './session-index.ts';

let warnedForeignIndex = false;

/**
 * `s` without its trailing slashes. A loop, not `replace(/\/+$/, '')`: that regex is retried at every
 * slash of a run that is not at the end, so a long run followed by any other character is quadratic.
 */
export function trimTrailingSlashes(s: string): string {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 0x2f) end--;
  return s.slice(0, end);
}

const POLL_METHOD = 'urn:ietf:rfc:8936';
/** How many applied jtis the receiver remembers, to acknowledge a redelivery without applying it again. */
const APPLIED_MAX = 10_000;
/** Default {@link SignalsReceiverOptions.retryWindowMs}: 15 minutes. */
export const DEFAULT_RETRY_WINDOW_MS = 15 * 60_000;
/** Default {@link SignalsReceiverOptions.retryListSize}. */
export const DEFAULT_RETRY_LIST_SIZE = 10_000;
/** Default {@link SignalsReceiverOptions.retryClockSkewMs}: 60 seconds. */
export const DEFAULT_RETRY_CLOCK_SKEW_MS = 60_000;
/** Default {@link SignalsReceiverOptions.failureTrackSize}. */
export const DEFAULT_FAILURE_TRACK_SIZE = APPLIED_MAX;
/** Default {@link SignalsReceiverOptions.retryBudget}. */
export const DEFAULT_RETRY_BUDGET = 100;
/** Default {@link SignalsReceiverOptions.retryBudgetMs}. */
export const DEFAULT_RETRY_BUDGET_MS = 2000;
/** What setErrs says about a SET refused after the retry window: fixed text, nothing about its subject. */
const NOT_APPLIED = { err: 'invalid_request', description: 'The event could not be applied' };

/** The library's own removal for an event failed (the index or a key): the SET is retried, not acknowledged. */
class RemovalFailed extends Error {
  readonly events: SignalEvent[];
  constructor(events: SignalEvent[]) {
    super('the sessions an event names could not be removed from the index');
    this.events = events;
  }
}

/**
 * One event on the retry list: the SET's `iat` (seconds), so that only sessions created at or before
 * it are removed when it is applied again, and the local ids already removed from the index whose
 * onEndSessions is still owed.
 */
/** What one attempt at an event read: the person's list, as unreadable slot key -> sign-in marker. */
interface Probe {
  listing?: Map<string, string>;
}

interface RetryItem {
  event: SignalEvent;
  iat: number | undefined;
  removed: Set<string>;
  /**
   * The entries this process could not read when the event first failed: slot key -> sign-in marker.
   * Past the bound only these are deleted, and only while they carry the same marker; an unreadable
   * entry not on it is a newer sign-in, and kept. Undefined while the person's list has not been read
   * yet: the item then stays pending, and the first listing a retry reads becomes the capture.
   */
  captured: Map<string, string> | undefined;
  /** When the item is dropped unapplied (milliseconds): see {@link SignalsReceiverOptions.absoluteLifetime}. */
  deadline: number;
}

/** One verified event, as handed to the application. */
export interface SignalEvent {
  /** The event type URI. */
  type: string;
  /** The event's own members (`initiating_entity`, `reason_admin`, `credential_type`, ...). */
  payload: Record<string, unknown>;
  /** Who and what it is about. */
  subject: SubjectRef;
  /** The SET's `jti`, `iat`, `txn`. */
  jti: string;
  iat?: number | undefined;
  txn?: string | undefined;
  /** The local sessions it names, whether or not they were ended. */
  sessions: string[];
  /** Whether the receiver ended them (the type is in `endOn`). */
  ended: boolean;
}

export interface SignalsReceiverOptions {
  /** The transmitter's issuer, e.g. `https://idp.example.com`; its configuration is read from `/.well-known/ssf-configuration` there. */
  transmitter: string;
  /** TLS for every call to the transmitter: `ca` to trust, and `cert` + `key` to present (mutual TLS). */
  tls?: BackChannelOptions;
  /** Extra headers for every call (e.g. an `authorization` header), for a transmitter that wants one. */
  headers?: () => Record<string, string> | Promise<Record<string, string>>;
  /** The event types to ask for. Default: CAEP's session and credential events and RISC's account events. */
  eventsRequested?: readonly string[];
  /** The event types that END the matching local sessions. Default: session-revoked, account-disabled, account-purged, credential-compromise, sessions-revoked. */
  endOn?: readonly string[];
  /** Called with the local sessions an event ends. End them in the application's session store. */
  onEndSessions: (localIds: string[], event: SignalEvent) => void | Promise<void>;
  /**
   * The session index; default one process's memory ({@link MemorySessionIndex}, its entries encrypted
   * under a random key of its own). For several processes, a {@link StoreSessionIndex} over a shared store.
   */
  sessionIndex?: SessionIndex;
  /** For the default index: milliseconds a tracked session may go unused. Default `0` (off), so a revocation always finds a session the application never touches. */
  idleTimeout?: number;
  /**
   * For the default index: milliseconds a tracked session may live. Default 30 days; `0` = off. It also
   * sets the retry deadline: an event on the retry list is dropped unapplied at its first failure plus
   * `retryWindowMs`, plus this lifetime (30 days when it is off), plus 60 seconds. With your own
   * `sessionIndex`, the receiver does not read its lifetime; set this to the index's, or events may leave
   * the retry list before the sessions they name expire.
   */
  absoluteLifetime?: number;
  /**
   * For the default index: called with a session's local id when the index is full of live sessions and
   * forgets it, so the application can end it too (a revocation can no longer find it). The first such
   * eviction is logged as a warning either way.
   */
  onEvict?: (localId: string) => void;
  /**
   * Milliseconds, from the first time ending a SET's sessions failed (a store or key error, a row this
   * process cannot read, or onEndSessions throwing), during which the SET is neither acknowledged nor
   * reported, so the transmitter delivers it again. After that it is reported in `setErrs` and its events
   * are kept on a retry list, applied again at the start of every later poll. Default 15 minutes.
   */
  retryWindowMs?: number;
  /** How many events the retry list holds; when it is full the oldest is dropped, and that is logged. Default 10000. */
  retryListSize?: number;
  /**
   * When an event is applied again from the retry list it ends only sessions created at or before the
   * SET's `iat` plus this many milliseconds. Transmitter and application clocks can differ, and signing a
   * re-sign-in out once more is the safer error than missing a revocation. Default 60000; `0` = none.
   */
  retryClockSkewMs?: number;
  /**
   * How many SETs' first failures the receiver remembers. Default 10000. A SET forgotten here is treated
   * as past the window when it fails again: refused and retry-listed at once, never given a new window.
   */
  failureTrackSize?: number;
  /** At most this many retry-list events are tried per poll; the next poll goes on after them. Default 100. */
  retryBudget?: number;
  /** At most this many milliseconds are spent on the retry list per poll. Default 2000. */
  retryBudgetMs?: number;
  /** The clock for `retryWindowMs`, in milliseconds. Default `Date.now`. */
  now?: () => number;
  /** The SAML attribute holding the person's subject. Default iya-sts's (and AD FS's) `nameidentifier` claim. */
  subjectAttribute?: string;
  /** A description of the stream, shown at the transmitter. */
  description?: string;
  /** How long to wait between polls when nothing was waiting, in milliseconds. Default 5000. */
  pollIntervalMs?: number;
  /** At most this many SETs per poll. Default 50. */
  maxEvents?: number;
  /** Where the receiver logs. Default console. */
  log?: Pick<Console, 'info' | 'warn' | 'error'>;
  /** The embedded PEP. Policy events are wired when {@link SignalsReceiver.start} runs, and only when it wants them. */
  pep?: PepHandle;
  /** Whether sign-in and sign-out send Add Subject and Remove Subject. On unless set false. */
  addSubjects?: boolean;
}

/** What an `ssf` block's `addSubjects` says: true when it is absent, an error when it is not a boolean. */
export function addSubjectsSetting(ssf: unknown): boolean {
  if (!ssf || typeof ssf !== 'object' || Array.isArray(ssf) || !Object.prototype.hasOwnProperty.call(ssf, 'addSubjects') || (ssf as { addSubjects?: unknown }).addSubjects == null) return true;
  const on = (ssf as { addSubjects?: unknown }).addSubjects;
  if (typeof on !== 'boolean') throw new SamlError('config', 'ssf.addSubjects must be true or false');
  return on;
}

const MAX_SUBJECT_CALLS = 1000;

interface SubjectCall {
  add: boolean;
  format: string;
  value: string;
}

interface Configuration {
  issuer: string;
  jwks_uri: string;
  configuration_endpoint: string;
  delivery_methods_supported?: string[];
  [k: string]: unknown;
}

interface StreamConfig {
  stream_id: string;
  aud?: string | string[];
  delivery?: { method?: string; endpoint_url?: string };
  events_delivered?: string[];
  events_requested?: string[];
  [k: string]: unknown;
}

export class SignalsReceiver {
  readonly #o: Required<Omit<SignalsReceiverOptions, 'headers' | 'tls' | 'subjectAttribute' | 'description' | 'pep' | 'addSubjects' | 'onEvict'>> & SignalsReceiverOptions;
  readonly #index: SessionIndex;
  #eventsRequested: string[];
  #addSubjects: boolean;
  #pep: PepHandle | undefined;
  #pepStream: 'requested' | 'excluded' | 'down' | undefined;
  #subjectCalls: SubjectCall[] = [];
  #subjectError: string | undefined;
  #config: Configuration | undefined;
  #stream: StreamConfig | undefined;
  #keys: Jwk[] = [];
  #keysAt = 0;
  #timer: NodeJS.Timeout | undefined;
  #running = false;
  /** Bumped by every start and stop: a loop or a start from an earlier generation stands down. */
  #generation = 0;
  #starting: Promise<void> | undefined;
  #pepArmed = false;
  #ack: string[] = [];
  #errs: Record<string, { err: string; description: string }> = {};
  readonly #handlers = new Map<string, Array<(e: SignalEvent) => void | Promise<void>>>();

  constructor(options: SignalsReceiverOptions) {
    if (!options || typeof options.onEndSessions !== 'function') throw new SamlError('config', 'onEndSessions is required');
    if (!/^https?:\/\//.test(options.transmitter ?? '')) throw new SamlError('config', 'transmitter must be an http(s) URL');
    this.#o = {
      eventsRequested: DEFAULT_EVENTS_REQUESTED,
      endOn: DEFAULT_ENDING_EVENTS,
      sessionIndex: options.sessionIndex ?? new MemorySessionIndex(undefined, {
        ...(options.idleTimeout !== undefined ? { idleTimeout: options.idleTimeout } : {}),
        ...(options.absoluteLifetime !== undefined ? { absoluteLifetime: options.absoluteLifetime } : {}),
        ...(options.onEvict ? { onEvict: options.onEvict } : {}),
        log: options.log ?? console,
      }),
      pollIntervalMs: 5000,
      retryWindowMs: DEFAULT_RETRY_WINDOW_MS,
      retryListSize: DEFAULT_RETRY_LIST_SIZE,
      retryClockSkewMs: DEFAULT_RETRY_CLOCK_SKEW_MS,
      failureTrackSize: DEFAULT_FAILURE_TRACK_SIZE,
      retryBudget: DEFAULT_RETRY_BUDGET,
      retryBudgetMs: DEFAULT_RETRY_BUDGET_MS,
      now: Date.now,
      maxEvents: 50,
      log: console,
      ...options,
      transmitter: trimTrailingSlashes(options.transmitter),
    } as never;
    this.#index = this.#o.sessionIndex;
    if (!(this.#index instanceof MemorySessionIndex) && !(this.#index instanceof StoreSessionIndex) && !warnedForeignIndex) {
      warnedForeignIndex = true;
      this.#o.log.warn('ssf: the sessionIndex is the application\'s own, so it keeps its entries as it always has; a StoreSessionIndex with a cacheKeyProvider keeps them encrypted under hashed keys');
    }
    this.#eventsRequested = [...this.#o.eventsRequested];
    this.#addSubjects = options.addSubjects !== false;
    this.#pep = options.pep;
  }

  /** The embedded PEP. Policy events are wired when {@link start} runs, and only when it wants them. */
  pep(pep: PepHandle | undefined): this {
    this.#pep = pep;
    return this;
  }

  /** Whether sign-in and sign-out send Add Subject and Remove Subject. On unless set false. */
  addSubjects(on: boolean): this {
    this.#addSubjects = on;
    return this;
  }

  /** The index of tracked local sessions ({@link ServiceProvider.decideSession}). */
  get sessionIndex(): SessionIndex {
    return this.#index;
  }

  /** The event types this receiver asks its stream for. */
  eventsRequested(): readonly string[] {
    return [...this.#eventsRequested];
  }

  /** The last Add/Remove Subject refusal or failure. These are never fatal and never retried. */
  get subjectError(): string | undefined {
    return this.#subjectError;
  }

  /** The stream the receiver is polling, once started. */
  get stream(): Readonly<StreamConfig> | undefined {
    return this.#stream;
  }

  /** Remembers a local session's person and identity provider session, after a sign-in. */
  async track(localId: string, login: SamlLogin, expiresAt?: Date): Promise<void> {
    const record = trackedFrom(localId, login, {
      ...(this.#o.subjectAttribute ? { subjectAttribute: this.#o.subjectAttribute } : {}),
      ...(expiresAt ? { expiresAt } : {}),
    });
    await this.#index.add(record);
    if (!this.#addSubjects) return;
    for (const identifier of identifiers(record)) this.#queueSubject({ add: true, format: identifier.format, value: identifier.value });
  }

  /** Forgets a local session, after a sign-out, and queues Remove Subject when nobody else shares the identifier. */
  async untrack(localId: string): Promise<void> {
    try {
      await this.#forget(localId);
    } catch (err) {
      // A sign-out never fails on a key problem: a row this process cannot open (a kid it does not hold,
      // a provider that failed) is deleted without being decrypted, and no Remove Subject is sent for it,
      // since nothing in it can be read.
      if (!(err instanceof CacheKeyUnavailableError)) throw err;
      try {
        await this.#index.remove(localId);
      } catch (again) {
        // Not even the slot can be named (the index key is unavailable): the sign-out still succeeds,
        // and the entry is left to its lifetime.
        if (!(again instanceof CacheKeyUnavailableError)) throw again;
        this.#o.log.warn('ssf: a signed-out session could not be removed from the index because its key is unavailable; it expires with its lifetime');
      }
    }
  }

  /** Adds a handler for one event type (`EVENT.*`), or `*` for every event. */
  on(type: string, handler: (event: SignalEvent) => void | Promise<void>): this {
    const list = this.#handlers.get(type) ?? [];
    list.push(handler);
    this.#handlers.set(type, list);
    return this;
  }

  async #call(method: string, url: string, body?: unknown): Promise<{ status: number; json: unknown }> {
    const headers: Record<string, string> = { accept: 'application/json', ...(await this.#o.headers?.()) };
    if (body !== undefined) headers['content-type'] = 'application/json';
    const answer = await send(url, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) }, this.#o.tls ?? {}, 'ssf');
    let json: unknown = undefined;
    if (answer.body) {
      try {
        json = JSON.parse(answer.body);
      } catch {
        json = answer.body;
      }
    }
    return { status: answer.status, json };
  }

  async #discover(): Promise<Configuration> {
    const url = `${this.#o.transmitter}/.well-known/ssf-configuration`;
    const r = await this.#call('GET', url);
    const c = r.json as Configuration;
    if (r.status !== 200 || !c || typeof c !== 'object' || !c.configuration_endpoint || !c.jwks_uri) {
      throw new SamlError('ssf', `${url} answered ${r.status} without a usable transmitter configuration`);
    }
    if (c.delivery_methods_supported && !c.delivery_methods_supported.includes(POLL_METHOD)) {
      throw new SamlError('ssf', 'the transmitter does not offer poll delivery (RFC 8936)');
    }
    return c;
  }

  async #jwks(force = false): Promise<Jwk[]> {
    if (!force && this.#keys.length && Date.now() - this.#keysAt < 3600_000) return this.#keys;
    const r = await this.#call('GET', this.#config!.jwks_uri);
    const keys = (r.json as { keys?: Jwk[] })?.keys;
    if (r.status !== 200 || !Array.isArray(keys)) throw new SamlError('ssf', `the transmitter's JWKS answered ${r.status}`);
    this.#keys = keys;
    this.#keysAt = Date.now();
    return keys;
  }

  /** Finds this receiver's poll stream at the transmitter, or creates it. */
  async #ensureStream(): Promise<StreamConfig> {
    const endpoint = this.#config!.configuration_endpoint;
    const listed = await this.#call('GET', endpoint);
    if (listed.status === 200) {
      const all = Array.isArray(listed.json) ? listed.json as StreamConfig[] : listed.json ? [listed.json as StreamConfig] : [];
      const mine = all.find((s) => s?.delivery?.method === POLL_METHOD && s.stream_id);
      if (mine) return this.#withRequestedEvents(mine, endpoint);
    } else if (listed.status !== 404) {
      throw new SamlError('ssf', `listing the streams at ${endpoint} answered ${listed.status}`);
    }
    const created = await this.#call('POST', endpoint, {
      delivery: { method: POLL_METHOD },
      events_requested: this.#eventsRequested,
      ...(this.#o.description ? { description: this.#o.description } : {}),
    });
    const s = created.json as StreamConfig;
    if (created.status !== 200 && created.status !== 201 || !s?.stream_id) {
      throw new SamlError('ssf', `creating a stream at ${endpoint} answered ${created.status}`);
    }
    return s;
  }

  /**
   * A stream found rather than created can predate an event type this receiver asks for now.
   * PATCH merges the missing types in. A transmitter that refuses leaves the stream as it was;
   * the receiver still starts.
   */
  async #withRequestedEvents(found: StreamConfig, endpoint: string): Promise<StreamConfig> {
    const requested = stringList(found.events_requested) ?? stringList(found.events_delivered);
    if (!requested) return found;
    const missing = this.#eventsRequested.filter((event) => !requested.includes(event));
    if (!missing.length) return found;
    const merged = [...requested, ...missing];
    const added = missing.join(', ');
    try {
      const patched = await this.#call('PATCH', endpoint, { stream_id: found.stream_id, events_requested: merged });
      const updated = patched.json as StreamConfig | undefined;
      if (patched.status === 200 && updated?.stream_id === found.stream_id) {
        if (!updated.delivery && found.delivery) updated.delivery = found.delivery;
        return updated;
      }
      this.#o.log.error(`ssf: adding ${added} to stream ${found.stream_id} answered ${patched.status}`);
    } catch (err) {
      this.#o.log.error(`ssf: adding ${added} to stream ${found.stream_id} failed: ${(err as Error).message}`);
    }
    return found;
  }

  /**
   * Finds the transmitter and the stream, then polls until stop(). Re-entrant: a call while a start is
   * in progress joins it, and a call while running does nothing, so concurrent callers never start two
   * poll loops. A stop() while a start is in progress wins: the start finishes without polling.
   */
  start(): Promise<void> {
    if (this.#running) return Promise.resolve();
    if (!this.#starting) {
      const starting: Promise<void> = this.#start().finally(() => {
        if (this.#starting === starting) this.#starting = undefined;
      });
      this.#starting = starting;
    }
    return this.#starting;
  }

  async #start(): Promise<void> {
    const generation = ++this.#generation;
    this.#armPep();
    const config = await this.#discover();
    if (generation !== this.#generation) return;
    this.#config = config;
    await this.#jwks(true);
    const stream = await this.#ensureStream();
    if (generation !== this.#generation) return;
    this.#stream = stream;
    this.#reportStreamAtStart();
    if (!this.#stream.delivery?.endpoint_url) throw new SamlError('ssf', 'the stream has no poll endpoint_url');
    this.#running = true;
    this.#queueApplicationSubject();
    this.#o.log.info(`ssf: polling stream ${this.#stream.stream_id} at ${this.#stream.delivery.endpoint_url}, delivering ${(this.#stream.events_delivered ?? []).length} event type(s)`);
    void this.#loop(generation);
  }

  /**
   * Stops polling. Acknowledgements not yet sent are sent by the next start's first poll. A poll in
   * flight finishes, but its loop does not schedule another: each loop belongs to one start, and a
   * stop() ends that start's loop even when start() is called again before the poll lands.
   */
  stop(): void {
    this.#generation++;
    this.#starting = undefined;
    this.#running = false;
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = undefined;
    if (this.#pep) this.#setPepStream('down');
  }

  async #loop(generation: number): Promise<void> {
    if (!this.#running || generation !== this.#generation) return;
    let delay = this.#o.pollIntervalMs;
    try {
      const more = await this.pollOnce();
      if (more) delay = 0;
    } catch (err) {
      this.#o.log.warn(`ssf: poll failed: ${(err as Error).message}`);
      delay = Math.min(this.#o.pollIntervalMs * 4, 60_000);
    }
    if (this.#running && generation === this.#generation) this.#timer = setTimeout(() => void this.#loop(generation), delay);
  }

  #inflight: Promise<boolean> | undefined;

  /**
   * One poll: acknowledges what was handled since the last, handles what arrives. Answers whether more
   * is waiting. A call while a poll is in flight joins it rather than starting a second one: two
   * overlapping polls are both handed every SET not yet acknowledged, and would handle each twice.
   */
  pollOnce(): Promise<boolean> {
    if (!this.#inflight) {
      const run = (async () => {
        try {
          const result = await this.#pollNow();
          this.#reportPepStream(true);
          return result;
        } catch (err) {
          this.#reportPepStream(false);
          throw err;
        }
      })();
      this.#inflight = run.finally(() => {
        this.#inflight = undefined;
      });
    }
    return this.#inflight;
  }

  async #pollNow(): Promise<boolean> {
    // Only when something is waiting: an empty list adds no turn before the subject calls go out.
    if (this.#retry.size) await this.#applyRetryList();
    await this.#sendSubjectCalls();
    const url = this.#stream!.delivery!.endpoint_url!;
    const ack = this.#ack.splice(0);
    const setErrs = this.#errs;
    this.#errs = {};
    const r = await this.#call('POST', url, {
      maxEvents: this.#o.maxEvents,
      returnImmediately: true,
      ...(ack.length ? { ack } : {}),
      ...(Object.keys(setErrs).length ? { setErrs } : {}),
    });
    if (r.status !== 200) {
      this.#ack.unshift(...ack);
      Object.assign(this.#errs, setErrs);
      throw new SamlError('ssf', `the poll answered ${r.status}`);
    }
    const body = (r.json ?? {}) as { sets?: Record<string, string>; moreAvailable?: boolean };
    for (const [jti, token] of Object.entries(body.sets ?? {})) {
      // Already applied (an acknowledgement that did not arrive): acknowledged again, not applied twice.
      if (this.#applied.has(jti)) {
        this.#ack.push(jti);
        continue;
      }
      // Refused after the retry window, and delivered again anyway: refused again, its events still
      // on the retry list.
      if (this.#retry.has(jti)) {
        this.#errs[jti] = NOT_APPLIED;
        continue;
      }
      try {
        await this.#handle(jti, token);
        this.#remember(jti);
        this.#retrying.delete(jti);
        this.#ack.push(jti);
      } catch (err) {
        if (err instanceof RemovalFailed) {
          if (this.#deferOrWait(jti, err.events) === 'deferred') this.#errs[jti] = NOT_APPLIED;
        } else if (err instanceof SamlError && (err.code === 'signature' || err.code === 'validation')) {
          // RFC 8936 section 2.4: a SET the receiver could not accept is reported, not acknowledged.
          const description = err.message;
          this.#o.log.warn(`ssf: SET ${jti} refused: ${description}`);
          this.#errs[jti] = { err: err.code === 'signature' ? 'invalid_key' : 'invalid_request', description };
        } else {
          // The SET is valid but could not be applied (a store or key error, a row this process cannot
          // read). Neither acknowledged nor reported, so the transmitter delivers it again: a SET in
          // setErrs is dropped, and an acknowledged one is gone.
          // Logged once per SET, with fixed text.
          if (!this.#noted.has(jti)) {
            this.#noted.add(jti);
            if (this.#noted.size > APPLIED_MAX) this.#noted.delete(this.#noted.values().next().value!);
            this.#o.log.warn('ssf: a SET could not be applied yet; it will be delivered again');
          }
        }
      }
    }
    return !!body.moreAvailable;
  }

  /**
   * jti -> when removing its sessions first failed, and per event the local ids already removed from
   * the index whose onEndSessions is still owed. At most {@link APPLIED_MAX}, oldest dropped.
   */
  readonly #retrying = new Map<string, { first: number; removed: Set<string>[]; past: boolean; captured: Array<Map<string, string> | undefined> }>();
  /** jti -> the events of a SET refused after the retry window, still to be applied. In memory only. */
  readonly #retry = new Map<string, RetryItem[]>();
  #retryCount = 0;
  /** jtis dropped from #retrying before their window ended, at most `failureTrackSize`. */
  readonly #pastWindow = new Set<string>();
  /** Whether running out of the retry budget has been logged (again once a pass gets through the list). */
  #budgetLogged = false;

  /** How many events are waiting on the retry list (see {@link SignalsReceiverOptions.retryWindowMs}). */
  get retryListLength(): number {
    return this.#retryCount;
  }

  /** The removed-but-not-yet-told ids of a SET's events, kept across its deliveries. */
  #removedFor(jti: string, count: number): Set<string>[] {
    let entry = this.#retrying.get(jti);
    if (!entry) {
      // Its mark is taken before anything else is evicted, so making room cannot push it out.
      entry = { first: Number.NaN, removed: [], past: this.#pastWindow.delete(jti), captured: [] };
      this.#retrying.set(jti, entry);
      const cap = Math.max(1, this.#o.failureTrackSize);
      if (this.#retrying.size > cap) {
        // Forgotten, but not forgiven: a later failure of this SET is past the window.
        const evicted = this.#retrying.keys().next().value!;
        this.#retrying.delete(evicted);
        this.#pastWindow.add(evicted);
        if (this.#pastWindow.size > cap) this.#pastWindow.delete(this.#pastWindow.values().next().value!);
      }
    }
    while (entry.removed.length < count) entry.removed.push(new Set());
    return entry.removed;
  }

  /**
   * A SET whose removal failed. Within retryWindowMs of its first failure the answer is `wait`: neither
   * acknowledged nor reported, whatever the number of deliveries. After it the events go on the retry
   * list, the SET is logged once, and the answer is `deferred`.
   */
  #deferOrWait(jti: string, events: SignalEvent[]): 'wait' | 'deferred' {
    const now = this.#o.now();
    const removed = this.#removedFor(jti, events.length);
    const entry = this.#retrying.get(jti)!;
    if (Number.isNaN(entry.first)) entry.first = now;
    // A SET issued longer ago than the window is past it too, whether or not its failures were remembered.
    const iats = events.map((event) => event.iat).filter((iat): iat is number => typeof iat === 'number');
    const old = iats.length > 0 && now - Math.min(...iats) * 1000 > this.#o.retryWindowMs;
    if (!entry.past && !old && now - entry.first < this.#o.retryWindowMs) return 'wait';
    this.#retrying.delete(jti);
    // The iat a re-apply is bounded by is the earlier of the SET's and the time it first failed, so a
    // skewed or missing iat cannot widen what a late re-apply ends.
    const failedAt = Math.floor(entry.first / 1000);
    const bound = (iat: number | undefined) => (iat === undefined ? failedAt : Math.min(iat, failedAt));
    // Dropped unapplied once nothing it could end can still be live: the first failure, the window, the
    // sessions' absolute lifetime (30 days when that is off), and a minute.
    const lifetime = this.#o.absoluteLifetime > 0 ? this.#o.absoluteLifetime : DEFAULT_ABSOLUTE_LIFETIME_MS;
    const deadline = entry.first + Math.max(0, this.#o.retryWindowMs) + lifetime + 60_000;
    this.#retry.set(jti, events.map((event, i) => ({ event, iat: bound(event.iat), removed: removed[i]!, captured: entry.captured[i], deadline })));
    this.#retryCount += events.length;
    let dropped = 0;
    while (this.#retryCount > this.#o.retryListSize && this.#retry.size) {
      const [oldest, list] = this.#retry.entries().next().value!;
      list.shift();
      this.#retryCount--;
      dropped++;
      if (!list.length) this.#retry.delete(oldest);
    }
    // Once per SET, with fixed text: no subject and no identifier.
    this.#o.log.error('ssf: a SET could not be applied in time; it was refused to the transmitter and will be applied again here');
    if (dropped) this.#o.log.error('ssf: the list of events to apply again is full; the oldest was dropped');
    return 'deferred';
  }

  /** Applies each event on the retry list again; one that succeeds leaves the list. */
  /**
   * Applies events on the retry list again, within a budget per poll (`retryBudget` events,
   * `retryBudgetMs`). Each SET tried moves to the back of the list, so the next poll goes on after it; an
   * event that succeeds leaves the list.
   */
  async #applyRetryList(): Promise<void> {
    const started = this.#o.now();
    let expired = 0;
    for (const [jti, list] of [...this.#retry]) {
      const live = list.filter((item) => started <= item.deadline);
      expired += list.length - live.length;
      this.#retryCount -= list.length - live.length;
      if (live.length) this.#retry.set(jti, live);
      else this.#retry.delete(jti);
    }
    if (expired) this.#o.log.error('ssf: events past their retry deadline were dropped from the retry list without being applied');
    const budget = Math.max(1, this.#o.retryBudget);
    let tried = 0;
    let spent = false;
    for (const [jti, list] of [...this.#retry]) {
      if (tried >= budget || this.#o.now() - started >= this.#o.retryBudgetMs) {
        spent = true;
        break;
      }
      this.#retry.delete(jti);
      while (list.length) {
        if (tried >= budget) {
          spent = true;
          break;
        }
        tried++;
        const item = list[0]!;
        const probe: Probe = {};
        try {
          await this.#apply(item.event, item.removed, item.iat, probe, item.captured);
        } catch {
          // Still cannot be applied: kept for the next poll. Logged once, when it was refused. A capture
          // that was missing is the first listing read, used from the next retry on.
          if (item.captured === undefined && probe.listing) item.captured = probe.listing;
          break;
        }
        list.shift();
        this.#retryCount--;
        await this.#runHandlers(item.event);
      }
      if (list.length) this.#retry.set(jti, list);
    }
    if (!spent) {
      this.#budgetLogged = false;
    } else if (!this.#budgetLogged) {
      this.#budgetLogged = true;
      this.#o.log.warn('ssf: the retry list holds more than one poll applies; the rest is applied at later polls');
    }
  }

  /** The jtis whose failure to apply (other than a removal) has been logged, at most {@link APPLIED_MAX}. */
  readonly #noted = new Set<string>();

  /** The jtis applied, newest last, at most {@link APPLIED_MAX}. */
  readonly #applied = new Set<string>();

  #remember(jti: string): void {
    this.#applied.add(jti);
    if (this.#applied.size > APPLIED_MAX) this.#applied.delete(this.#applied.values().next().value!);
  }

  async #handle(jti: string, token: string): Promise<void> {
    let verified;
    try {
      verified = await verifyCompactJws(token, await this.#jwks());
    } catch (err) {
      // A key the receiver has not seen yet: read the JWKS again, once, and retry.
      if (!(err instanceof SamlError) || !/publishes no|does not verify/.test(err.message)) throw err;
      verified = await verifyCompactJws(token, await this.#jwks(true));
    }
    const { header, payload } = verified;
    if (header.typ !== undefined && String(header.typ).toLowerCase() !== 'secevent+jwt') throw new SamlError('validation', `the SET's typ is ${String(header.typ)}`);
    if (payload.iss !== this.#config!.issuer) throw new SamlError('validation', `the SET was issued by ${String(payload.iss)}, not ${this.#config!.issuer}`);
    const want = ([] as string[]).concat(this.#stream!.aud ?? []);
    const aud = ([] as unknown[]).concat(payload.aud ?? []).map(String);
    if (want.length && !aud.some((a) => want.includes(a))) throw new SamlError('validation', `the SET is for ${aud.join(', ')}, not this stream`);
    if (payload.jti !== undefined && payload.jti !== jti) throw new SamlError('validation', 'the SET\'s jti is not the one it was delivered under');
    const events = payload.events as Record<string, Record<string, unknown>> | undefined;
    if (!events || typeof events !== 'object' || !Object.keys(events).length) throw new SamlError('validation', 'the SET carries no events');

    const all: SignalEvent[] = Object.entries(events).map(([type, body]) => ({
      type, payload: body ?? {}, subject: subjectOf(payload.sub_id ?? (body as Record<string, unknown>)?.subject, this.#config!.issuer),
      jti, sessions: [], ended: false,
      iat: typeof payload.iat === 'number' ? payload.iat : undefined,
      txn: typeof payload.txn === 'string' ? payload.txn : undefined,
    }));
    // First every event's sessions are ended; only when all of them were does any handler run, so a
    // SET that has to be delivered again does not run a handler twice.
    const removed = this.#retrying.get(jti)?.removed ?? [];
    for (const [i, event] of all.entries()) {
      const probe: Probe = {};
      try {
        await this.#apply(event, removed[i] ?? (removed[i] = new Set()), undefined, probe);
      } catch {
        // Why it failed is not logged here: the SET is retried, and logged once if it is refused. What
        // was removed before the failure is kept, so the application is still told about it.
        const kept = this.#removedFor(jti, all.length);
        removed.forEach((ids, n) => { for (const id of ids) kept[n]!.add(id); });
        // The first time the person's list is read, its unreadable entries are captured with their
        // sign-in markers (an empty capture when every entry opened): past the bound, only those are
        // deleted. A failure before the list was read captures nothing, and the capture stays missing.
        const entry = this.#retrying.get(jti);
        if (entry && entry.captured[i] === undefined && probe.listing) entry.captured[i] = probe.listing;
        throw new RemovalFailed(all);
      }
    }
    for (const event of all) await this.#runHandlers(event);
  }

  /**
   * Ends the local sessions one event names. The library's own removals come FIRST: each session is
   * removed from the index, and its id kept in `removed` until the application has been told. Then
   * onEndSessions is called with them. A failing removal throws (the SET is retried); a failing
   * onEndSessions is the application's, and is logged once with fixed text: the SET is acknowledged.
   * With `notAfter` (an event applied again from the retry list) only sessions created at or before
   * that time, in seconds, plus `retryClockSkewMs` are removed, so a later sign-in is not ended by an
   * old event.
   */
  async #apply(event: SignalEvent, removed: Set<string>, notAfter: number | undefined, probe: Probe, captured?: Map<string, string>): Promise<void> {
    event.ended = false;
    if (!this.#o.endOn.includes(event.type)) {
      event.sessions = await this.#sessionsFor(event.type, event.subject);
      return;
    }
    // A lookup that could not read every entry still hands back those it could: they are removed and
    // reported in this pass, and the failure is raised once, at the end.
    let found: string[];
    let pending: unknown;
    try {
      found = await this.#sessionsFor(event.type, event.subject);
      probe.listing = new Map();
    } catch (err) {
      if (!(err instanceof CacheKeyUnavailableError) || !err.readable) throw err;
      found = err.readable;
      pending = err;
      probe.listing = new Map((err.unreadable ?? []).map((u) => [u.slot, u.marker]));
    }
    if (notAfter !== undefined) found = await this.#createdBy(found, notAfter);
    for (const id of found) {
      try {
        await this.#forget(id);
      } catch (err) {
        // Those already removed have left the index, so a redelivery would never find them again: the
        // application is told about them now, and the failure is raised for the redelivery path.
        await this.#tell(event, removed);
        throw err;
      }
      removed.add(id);
    }
    if (captured && await this.#removeCaptured(captured)) pending = undefined;
    if (pending !== undefined) {
      await this.#tell(event, removed);
      throw pending;
    }
    await this.#tell(event, removed);
  }

  /**
   * Past the bound (an event applied again from the retry list): deletes the entries captured at the
   * event's first failure that still carry the same sign-in marker, by compare-and-set, by their slot
   * keys, whether or not this lookup listed them again. Any other unreadable entry is a newer sign-in,
   * and kept. Answers whether the event is settled by that; false when the index cannot delete by slot.
   */
  async #removeCaptured(captured: Map<string, string>): Promise<boolean> {
    const drop = this.#index.removeUnreadable?.bind(this.#index);
    if (!drop) return captured.size === 0;
    for (const [slot, marker] of captured) await drop(slot, marker);
    captured.clear();
    return true;
  }

  /**
   * Calls onEndSessions with the ids removed from the index, then forgets them. A failing callback is
   * the application's: the library's removals are done, so it is logged once with fixed text and the
   * SET goes on as it would have.
   */
  async #tell(event: SignalEvent, removed: Set<string>): Promise<void> {
    event.sessions = [...removed];
    if (!event.sessions.length) return;
    event.ended = true;
    try {
      await this.#o.onEndSessions(event.sessions, event);
    } catch {
      this.#o.log.error('ssf: onEndSessions threw; the sessions were removed from the index');
      event.ended = false;
    }
    removed.clear();
  }

  /**
   * The ids, of those given, whose session was created at or before `iat` plus `retryClockSkewMs`, or
   * of unknown age. `iat` is whole seconds, so the creation time is rounded down to whole seconds first:
   * a session created later in the same second as the iat is not spared.
   */
  async #createdBy(ids: string[], iat: number): Promise<string[]> {
    const since = this.#index.trackedSince?.bind(this.#index);
    if (!since) return ids;
    const limit = iat * 1000 + Math.max(0, this.#o.retryClockSkewMs);
    const out: string[] = [];
    for (const id of ids) {
      let at: number | undefined;
      try {
        at = await since(id);
      } catch {
        // Its age cannot be read: counted as covered, so the removal goes ahead for it.
        at = undefined;
      }
      if (at === undefined || Math.floor(at / 1000) * 1000 <= limit) out.push(id);
    }
    return out;
  }

  /**
   * A handler's failure is the APPLICATION's, not the SET's: it is logged, the other handlers still run,
   * and the SET is still acknowledged. Reporting it in setErrs would tell the transmitter a valid SET was
   * invalid, and the transmitter drops what it is told is invalid.
   */
  async #runHandlers(event: SignalEvent): Promise<void> {
    for (const h of [...(this.#handlers.get(event.type) ?? []), ...(this.#handlers.get('*') ?? [])]) {
      try {
        await h(event);
      } catch (err) {
        this.#o.log.error(`ssf: a handler for ${event.type} threw (SET ${event.jti} is still acknowledged): ${(err as Error).message}`);
      }
    }
  }

  /**
   * The local sessions an event names. Only CAEP session-revoked is narrowed by an IdP session: it
   * names the local sessions started from that session. Every other event is about the person, so a
   * complex subject's `session` does not narrow it: every local session of the person (by subject,
   * then email).
   */
  async #sessionsFor(type: string, subject: SubjectRef): Promise<string[]> {
    if (type === EVENT.verification || type === EVENT.streamUpdated) return [];
    if (type === EVENT.sessionRevoked && subject.idpSession) return this.#index.byIdpSession(subject.idpSession);
    if (subject.person) return this.#index.byPerson(subject.person);
    if (subject.email) return this.#index.byEmail(subject.email);
    if (subject.idpSession) return this.#ownersSessions(subject.idpSession);
    return [];
  }

  /**
   * An account-wide event that names only an identity provider session: every session of each person
   * who owns one of its local sessions, and only the session's own when no owner is known.
   */
  async #ownersSessions(idpSession: string): Promise<string[]> {
    // Every lookup is made, and what each found is merged: one that could not read every entry does not
    // lose what the others found. The entries none could read are raised once, at the end.
    const out = new Set<string>();
    const unreadable = new Map<string, string>();
    const merge = async (lookup: () => string[] | Promise<string[]>): Promise<string[]> => {
      try {
        const ids = await lookup();
        for (const id of ids) out.add(id);
        return ids;
      } catch (err) {
        if (!(err instanceof CacheKeyUnavailableError) || !err.readable) throw err;
        for (const id of err.readable) out.add(id);
        for (const u of err.unreadable ?? []) unreadable.set(u.slot, u.marker);
        return err.readable;
      }
    };
    const named = await merge(() => this.#index.byIdpSession(idpSession));
    const of = this.#index.sessionOf?.bind(this.#index);
    if (of) {
      const people = new Set<string>();
      const emails = new Set<string>();
      for (const id of named) {
        const owner = await of(id);
        if (owner?.person) people.add(owner.person);
        else if (owner?.email) emails.add(owner.email);
      }
      for (const person of people) await merge(() => this.#index.byPerson(person));
      for (const email of emails) await merge(() => this.#index.byEmail(email));
    }
    if (unreadable.size) {
      throw new CacheKeyUnavailableError([...out], [...unreadable].map(([slot, marker]) => ({ slot, marker })));
    }
    return [...out];
  }

  /** Asks the transmitter to send a verification event (SSF 1.0 section 8.1.4.2), to prove the stream end to end. */
  async verify(state?: string): Promise<void> {
    const endpoint = this.#config?.verification_endpoint;
    if (typeof endpoint !== 'string') throw new SamlError('ssf', 'the transmitter publishes no verification_endpoint');
    const r = await this.#call('POST', endpoint, { stream_id: this.#stream!.stream_id, ...(state ? { state } : {}) });
    if (r.status !== 200 && r.status !== 204) throw new SamlError('ssf', `verification answered ${r.status}`);
  }

  #armPep(): void {
    // Once per receiver: a stop() and start() again must not add a second policy-event handler.
    if (!this.#pep || this.#pepArmed) return;
    const tlsKey = this.#o.tls?.key;
    const thumbprint = this.#pep.keyThumbprint();
    if (tlsKey && sameThumbprint(tlsKey, thumbprint)) {
      throw new SamlError('config', "the receiver's TLS client key (ssf.clientKey, or the SP's privateKey it falls back to) is pep.assertionKey; the PEP needs a key of its own");
    }
    if (!wantsEvents(this.#pep)) {
      this.#pep = undefined;
      return;
    }
    if (!this.#eventsRequested.includes(POLICIES_CHANGED_EVENT)) this.#eventsRequested.push(POLICIES_CHANGED_EVENT);
    const bound = this.#pep;
    this.#pepArmed = true;
    this.on(POLICIES_CHANGED_EVENT, (event) => {
      try {
        const result = bound.onPolicyEvent(event.payload ?? {});
        if (result && typeof (result as Promise<unknown>).then === 'function') {
          void (result as Promise<unknown>).catch((err: unknown) => {
            this.#o.log.error(`ssf: the PEP refused a policy event (the SET is still acknowledged): ${(err as Error).message}`);
          });
        }
      } catch (err) {
        this.#o.log.error(`ssf: the PEP refused a policy event (the SET is still acknowledged): ${(err as Error).message}`);
      }
    });
  }

  #reportStreamAtStart(): void {
    if (!this.#pep || !this.#stream) return;
    const delivered = listed(this.#stream.events_delivered);
    const requested = listed(this.#stream.events_requested);
    const carried = delivered !== undefined ? delivered : requested !== undefined ? requested : true;
    const state = carried ? 'requested' as const : 'excluded' as const;
    this.#pepStream = state;
    this.#setPepStream(state);
  }

  #reportPepStream(ok: boolean): void {
    if (!this.#pep) return;
    if (ok) {
      if (this.#pepStream) this.#setPepStream(this.#pepStream);
    } else {
      this.#setPepStream('down');
    }
  }

  #setPepStream(state: 'requested' | 'excluded' | 'down'): void {
    try {
      this.#pep?.setEventStream?.(state);
    } catch (err) {
      this.#o.log.warn(`ssf: the PEP was not told the stream is ${state}: ${(err as Error).message}`);
    }
  }

  #queueApplicationSubject(): void {
    if (!this.#addSubjects || !this.#pep) return;
    const application = this.#pep.config?.().application;
    if (!application) return;
    this.#subjectCalls.unshift({ add: true, format: 'opaque', value: application });
  }

  async #forget(localId: string): Promise<void> {
    const record = typeof this.#index.takeAsync === 'function' ? await this.#index.takeAsync(localId)
      : typeof this.#index.take === 'function' ? this.#index.take(localId) : undefined;
    if (!record) {
      if (typeof this.#index.take !== 'function' && typeof this.#index.takeAsync !== 'function') await this.#index.remove(localId);
      return;
    }
    if (!this.#addSubjects) return;
    for (const identifier of identifiers(record)) {
      const others = identifier.format === 'email' ? await this.#index.byEmail(identifier.value) : await this.#index.byPerson(identifier.value);
      if (others.length === 0) this.#queueSubject({ add: false, format: identifier.format, value: identifier.value });
    }
  }

  async #stillHeld(call: SubjectCall): Promise<boolean> {
    if (call.format === 'opaque') return false;
    try {
      const held = call.format === 'email' ? await this.#index.byEmail(call.value) : await this.#index.byPerson(call.value);
      return held.length > 0;
    } catch (err) {
      this.#o.log.warn(`ssf: the session index could not be asked before Remove Subject: ${(err as Error).message}`);
      return false;
    }
  }

  #queueSubject(call: SubjectCall): void {
    if (this.#subjectCalls.length >= MAX_SUBJECT_CALLS) {
      this.#subjectCalls.shift();
      this.#o.log.warn('ssf: too many Add/Remove Subject calls waiting for the transmitter; dropped the oldest');
    }
    this.#subjectCalls.push(call);
  }

  async #sendSubjectCalls(): Promise<void> {
    const addEndpoint = textOf(this.#config, 'add_subject_endpoint');
    const removeEndpoint = textOf(this.#config, 'remove_subject_endpoint');
    const issuer = textOf(this.#config, 'issuer');
    const streamId = this.#stream?.stream_id ?? '';
    if (!streamId) return;
    const calls = this.#subjectCalls.splice(0);
    for (const call of calls) {
      const endpoint = call.add ? addEndpoint : removeEndpoint;
      const what = call.add ? 'adding' : 'removing';
      if (!endpoint) continue;
      const subject: Record<string, unknown> = { format: call.format };
      if (call.format === 'email') subject.email = call.value;
      else if (call.format === 'opaque') subject.id = call.value;
      else {
        subject.iss = issuer;
        subject.sub = call.value;
      }
      // A Remove decided while another sign-in of the same person was still being tracked is stale by
      // now: the index is asked again, here, where the calls go out one at a time in the order they were
      // queued. Without this an Add for a new session could be followed by a Remove for an old one.
      if (!call.add && await this.#stillHeld(call)) continue;
      const body: Record<string, unknown> = { stream_id: streamId, subject };
      if (call.add) body.verified = true;
      let unexpected = true;
      let line: string;
      try {
        const reply = await this.#call('POST', endpoint, body);
        if (reply.status === 200 || reply.status === 204) continue;
        if (reply.status === 403) {
          unexpected = false;
          line = `ssf: ${what} an ${call.format} subject on stream ${streamId} was refused (403; the transmitter may know no active session for it yet); not retried`;
        } else {
          line = `ssf: ${what} an ${call.format} subject on stream ${streamId} answered ${reply.status}`;
        }
      } catch (err) {
        line = `ssf: ${what} an ${call.format} subject on stream ${streamId} failed: ${(err as Error).message}`;
      }
      if (unexpected) this.#o.log.error(line);
      else this.#o.log.warn(line);
      this.#subjectError = line;
    }
  }
}

function textOf(source: Record<string, unknown> | undefined, name: string): string {
  if (!source || source[name] == null) return '';
  return String(source[name]);
}

function identifiers(record: TrackedSession): Array<{ format: string; value: string }> {
  const out: Array<{ format: string; value: string }> = [];
  if (record.person) out.push({ format: 'iss_sub', value: record.person });
  if (record.email) out.push({ format: 'email', value: record.email });
  return out;
}

/** Whether the event list carries the policy event, or undefined when it is not a list. */
function listed(events: unknown): boolean | undefined {
  if (!Array.isArray(events)) return undefined;
  return events.some((item) => String(item) === POLICIES_CHANGED_EVENT);
}

function stringList(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  return value.map((item) => String(item));
}
