// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The service provider: what an application calls. Three calls make a sign-in:
//
//   login()     builds a signed AuthnRequest and says how to send the browser to the identity provider;
//               the application keeps the request's id with the browser (a cookie) until it comes back;
//   acs()       reads the Response at the assertion consumer service, whichever binding brought it,
//               validates it against the ids that browser has outstanding, and returns who signed in;
//   metadata()  this service provider's metadata, for the identity provider.
//
// It speaks no web framework: acs() takes the method, the URL and the parsed or raw form body, which
// every framework (and node:http) has.

import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolveArtifact } from './artifact.ts';
import { postFormHtml, readPost, readRedirect, redirectQuery } from './bindings.ts';
import { readConfigFile, resolveConfig, type RequestBinding, type ResolvedConfig, type ResponseBinding, type SamlConfig } from './config.ts';
import { SamlError } from './errors.ts';
import { send, type BackChannelOptions } from './http.ts';
import { readIdpMetadata, writeSpMetadata, type IdpMetadata } from './metadata.ts';
import { HashedReplayCache, MemoryReplayCache, type ReplayCache } from './replay.ts';
import type { CacheKeyProvider } from './cache.ts';
import { buildPep, deny, engineAccess, engineSubject, loadDecision, subjectOf, unavailable, type AccessRequest, type Decision, type PepEngine, type PepHandle } from './pep/saml-pep.ts';
import { validateResponse, type SamlLogin } from './response.ts';
import { signEnveloped } from './signature.ts';
import { BINDING, NS, escapeXml, newId, parseXml } from './xml.ts';

/** Options that are code rather than configuration. */
export interface ServiceProviderOptions {
  /** Where accepted assertion IDs are remembered. Default: this process's memory. */
  replayCache?: ReplayCache;
  /**
   * The index key the replay cache's slot keys are made with (HMAC-SHA-256 of each assertion ID). Opt-in,
   * for a shared replay cache: give every process the same one. Default: SHA-256 of the ID, which needs
   * nothing shared.
   */
  cacheKeyProvider?: CacheKeyProvider;
  /**
   * For a rolling upgrade of an application `replayCache` shared with processes of an earlier version,
   * which key it by the assertion's issuer and ID as they are: each assertion is checked and recorded
   * under that key too, after its hashed slots, so a replay is caught whichever version saw it first.
   * Default true. Set false once every process is upgraded, so the cache holds hashes only. The default
   * in-memory cache is never shared and ignores it.
   */
  legacyReplayKeys?: boolean;
}

/** Per sign-in choices; each defaults to the configuration. */
export interface LoginOptions {
  /** Opaque state the identity provider returns unchanged (at most 80 bytes, Bindings 3.4.3). Typically where to go after sign-in. */
  relayState?: string;
  /** Ask the identity provider to authenticate the person again even if it has a session. */
  forceAuthn?: boolean;
  /** Ask the identity provider not to interact with the person. */
  isPassive?: boolean;
  /**
   * Who the request is for: sent as the AuthnRequest's `<saml:Subject><saml:NameID>` (Core 3.4.1), a
   * hint like OIDC's `login_hint`. An identity provider holding several accounts in one browser uses it
   * to pick that account, or pre-fills its sign-in screen with it. It is never proof of who signs in:
   * the Response's assertion says that.
   */
  subjectHint?: string;
  /** The hint's NameID Format, e.g. the one the identity provider issued it in (`SamlLogin.nameIdFormat`). */
  subjectHintFormat?: string;
  requestBinding?: RequestBinding;
  responseBinding?: ResponseBinding;
  /** For `requestBinding: 'post'`: a CSP nonce for the auto-submit script on the form page. */
  nonce?: string;
}

/** How to send the browser to the identity provider. Keep `id` with the browser until it returns. */
export type LoginRequest =
  | { id: string; binding: 'redirect'; responseBinding: ResponseBinding; url: string; xml: string }
  | { id: string; binding: 'post'; responseBinding: ResponseBinding; url: string; fields: Record<string, string>; html: string; xml: string };

/** The parts of an HTTP request at the assertion consumer service that this module reads. */
export interface AcsRequest {
  /** `GET` or `POST`. */
  method: string;
  /** The request URL: the path and query as received (`req.url`, `req.originalUrl`), or an absolute URL. */
  url: string;
  /** For POST: the form body, raw (`application/x-www-form-urlencoded` text) or already parsed. */
  body?: string | Record<string, unknown> | undefined;
}

export interface AcsOptions {
  /** The AuthnRequest id(s) this browser has outstanding, as kept from {@link ServiceProvider.login}. */
  requestId?: string | readonly string[] | undefined;
}

const BINDING_URI: Record<ResponseBinding, string> = {
  post: BINDING.post,
  redirect: BINDING.redirect,
  artifact: BINDING.artifact,
};

export class ServiceProvider {
  readonly config: ResolvedConfig;
  #idp: IdpMetadata | undefined;
  readonly #replayCache: ReplayCache;
  #pep: PepHandle | undefined;
  #engine: PepEngine | undefined;

  constructor(config: ResolvedConfig, idp: IdpMetadata | undefined, options: ServiceProviderOptions = {}) {
    this.config = config;
    this.#idp = idp;
    this.#replayCache = new HashedReplayCache(options.replayCache ?? new MemoryReplayCache(), options.cacheKeyProvider, {
      legacyRawKeys: options.replayCache !== undefined && options.legacyReplayKeys !== false,
    });
  }

  /** Builds a service provider from a configuration object and loads the identity provider's metadata. */
  static async create(config: SamlConfig, options: ServiceProviderOptions & { baseDir?: string } = {}): Promise<ServiceProvider> {
    const sp = new ServiceProvider(resolveConfig(config, options.baseDir), undefined, options);
    await sp.refreshMetadata();
    await sp.startPep();
    return sp;
  }

  /** Builds a service provider from a JSON configuration file and loads the identity provider's metadata. */
  static async fromFile(path: string, overrides: Partial<SamlConfig> = {}, options: ServiceProviderOptions = {}): Promise<ServiceProvider> {
    const sp = new ServiceProvider(readConfigFile(path, overrides), undefined, options);
    await sp.refreshMetadata();
    await sp.startPep();
    return sp;
  }

  /**
   * Builds and starts the embedded PEP once the identity provider's entityID (the `pdpUrl` default)
   * is known. An unreachable service is retried on the PEP's own schedule. The constructor does not do this.
   */
  async startPep(): Promise<void> {
    if (!this.config.pep) return;
    const built = await buildPep(this.config.pep, this.#idp?.entityId ?? '', this.config.entityId, this.config.privateKeyPem, this.config.ssfClientKey);
    this.#pep = built.pep;
    this.#engine = built.engine;
    try {
      await this.#pep.start();
    } catch (err) {
      if (err instanceof SamlError) throw err;
      const detail = err && typeof err === 'object' && typeof (err as { detail?: unknown }).detail === 'function'
        ? String((err as { detail: () => string }).detail())
        : (err as Error).message;
      throw new SamlError('config', detail, { cause: err });
    }
  }

  /** The embedded PEP, when the configuration has a `pep` section and it has been started. */
  pep(): PepHandle | undefined {
    return this.#pep;
  }

  /**
   * Decides one access for a validated sign-in. With no `pep` section the answer is Unavailable:
   * nothing here permits by default. Resolves, because the engine's decision is asynchronous.
   */
  async decide(login: SamlLogin, access: AccessRequest): Promise<Decision> {
    if (!this.#pep || !this.#engine) {
      await loadDecision();
      return unavailable('no pep section is configured');
    }
    return this.#pep.decide(engineSubject(this.#engine, subjectOf(login)), engineAccess(this.#engine, access));
  }

  /**
   * {@link decide} for the local session `localId` in `sessions` (the receiver's index). A session
   * that ended, or was never tracked, is denied without asking the engine. An index with
   * `containsAsync` (a {@link StoreSessionIndex}) is asked that; otherwise its synchronous `contains`.
   */
  async decideSession(sessions: { contains?(localId: string): boolean; containsAsync?(localId: string): Promise<boolean> } | undefined, localId: string | undefined, login: SamlLogin, access: AccessRequest): Promise<Decision> {
    const live = !sessions || localId == null ? false
      : typeof sessions.containsAsync === 'function' ? (await sessions.containsAsync(localId)) === true
        : typeof sessions.contains === 'function' ? sessions.contains(localId) === true : false;
    if (!live) {
      await loadDecision();
      return deny('no signed-in session');
    }
    return this.decide(login, access);
  }

  /** The identity provider, as its metadata describes it. */
  get idp(): IdpMetadata {
    if (!this.#idp) throw new SamlError('metadata', 'the identity provider\'s metadata has not been loaded');
    return this.#idp;
  }

  get #tls(): BackChannelOptions {
    return this.config.idpCa ? { ca: this.config.idpCa } : {};
  }

  /** (Re)reads the identity provider's metadata from where the configuration says it is. Call it to pick up a key rollover. */
  async refreshMetadata(): Promise<IdpMetadata> {
    const source = this.config.idpMetadata;
    let xml: string;
    if (source.startsWith('<')) {
      xml = source;
    } else if (/^https?:\/\//.test(source)) {
      const answer = await send(source, { headers: { accept: 'application/samlmetadata+xml, application/xml, text/xml' } }, this.#tls, 'metadata');
      if (answer.status !== 200) throw new SamlError('metadata', `${source} answered HTTP ${answer.status}`);
      xml = answer.body;
    } else {
      try {
        xml = readFileSync(source, 'utf8');
      } catch (err) {
        throw new SamlError('metadata', `the identity provider metadata file ${source} cannot be read`, { cause: err });
      }
    }
    this.#idp = readIdpMetadata(xml, this.config.idpEntityId);
    return this.#idp;
  }

  /** This service provider's metadata. Serve it at the entityID, or give it to the identity provider. */
  metadata(): string {
    const xml = writeSpMetadata({
      entityId: this.config.entityId,
      acsUrl: this.config.acsUrl,
      certificate: this.config.certificate,
      ...(this.config.decryptionCertificate ? { encryptionCertificate: this.config.decryptionCertificate } : {}),
      allowCbc: this.config.allowCbcEncryption,
      wantAssertionsSigned: this.config.wantAssertionsSigned,
      ...(this.config.nameIdFormat ? { nameIdFormat: this.config.nameIdFormat } : {}),
      ...(this.config.signMetadata ? { id: metadataId(this.config.entityId) } : {}),
    });
    if (!this.config.signMetadata) return xml;
    return signEnveloped(xml, metadataId(this.config.entityId), this.config.privateKey, this.config.certificate, this.config.signatureAlgorithm);
  }

  /** Builds a signed AuthnRequest. Send the browser where the answer says, and keep `id` with that browser. */
  login(options: LoginOptions = {}): LoginRequest {
    const binding = options.requestBinding ?? this.config.requestBinding;
    const responseBinding = options.responseBinding ?? this.config.responseBinding;
    if (responseBinding === 'artifact' && !this.idp.artifactResolutionServices.size) {
      throw new SamlError('config', 'the identity provider has no SOAP ArtifactResolutionService, so the Response cannot come by artifact');
    }
    const destination = this.idp.ssoUrls[binding];
    if (!destination) throw new SamlError('config', `the identity provider has no SingleSignOnService on HTTP-${binding === 'post' ? 'POST' : 'Redirect'}`);
    if (options.relayState !== undefined && Buffer.byteLength(options.relayState) > 80) {
      throw new SamlError('config', 'relayState is longer than the 80 bytes the bindings allow');
    }
    const id = newId(randomBytes(20).toString('hex'));
    const forceAuthn = options.forceAuthn ? ' ForceAuthn="true"' : '';
    const isPassive = options.isPassive ? ' IsPassive="true"' : '';
    const subject = options.subjectHint
      ? `<saml:Subject><saml:NameID${options.subjectHintFormat ? ` Format="${escapeXml(options.subjectHintFormat)}"` : ''}>${escapeXml(options.subjectHint)}</saml:NameID></saml:Subject>`
      : '';
    const policy = this.config.nameIdFormat
      ? `<samlp:NameIDPolicy Format="${escapeXml(this.config.nameIdFormat)}" AllowCreate="true"/>`
      : '<samlp:NameIDPolicy AllowCreate="true"/>';
    const xml = `<samlp:AuthnRequest xmlns:samlp="${NS.samlp}" xmlns:saml="${NS.saml}" ID="${id}" Version="2.0"`
      + ` IssueInstant="${new Date().toISOString()}" Destination="${escapeXml(destination)}"`
      + ` AssertionConsumerServiceURL="${escapeXml(this.config.acsUrl)}" ProtocolBinding="${BINDING_URI[responseBinding]}"${forceAuthn}${isPassive}>`
      + `<saml:Issuer>${escapeXml(this.config.entityId)}</saml:Issuer>`
      + subject
      + policy
      + '</samlp:AuthnRequest>';

    if (binding === 'redirect') {
      const query = redirectQuery('SAMLRequest', xml, options.relayState, this.config.privateKey, this.config.signatureAlgorithm);
      const url = `${destination}${destination.includes('?') ? '&' : '?'}${query}`;
      return { id, binding, responseBinding, url, xml };
    }
    const signed = signEnveloped(xml, id, this.config.privateKey, this.config.certificate, this.config.signatureAlgorithm);
    const fields: Record<string, string> = { SAMLRequest: Buffer.from(signed, 'utf8').toString('base64') };
    if (options.relayState !== undefined) fields.RelayState = options.relayState;
    const html = postFormHtml(destination, fields, options.nonce ? { nonce: options.nonce } : {});
    return { id, binding, responseBinding, url: destination, fields, html, xml: signed };
  }

  /**
   * Reads and validates the Response at the assertion consumer service, on whichever binding it came:
   * a POSTed `SAMLResponse`, a `SAMLResponse` in the query (HTTP-Redirect), or a `SAMLart` in the query
   * or the form (HTTP-Artifact, resolved here over SOAP). Returns who signed in; throws a
   * {@link SamlError} otherwise.
   */
  async acs(request: AcsRequest, options: AcsOptions = {}): Promise<SamlLogin> {
    const idp = this.idp;
    const method = request.method.toUpperCase();
    const rawQuery = request.url.includes('?') ? request.url.slice(request.url.indexOf('?') + 1).split('#')[0]! : '';
    const query = new URLSearchParams(rawQuery);
    const form = method === 'POST' ? formOf(request.body) : new URLSearchParams();
    const expectedRequestIds = options.requestId === undefined ? [] : ([] as string[]).concat(options.requestId);
    const ctx = {
      entityId: this.config.entityId,
      acsUrl: this.config.acsUrl,
      idpEntityId: idp.entityId,
      idpCertificates: idp.signingCertificates,
      decryptionKey: this.config.decryptionKey,
      allowCbcEncryption: this.config.allowCbcEncryption,
      clockSkewMs: this.config.clockSkewMs,
      wantAssertionsSigned: this.config.wantAssertionsSigned,
      wantAssertionsEncrypted: this.config.wantAssertionsEncrypted,
      allowUnsolicited: this.config.allowUnsolicited,
      replayCache: this.#replayCache,
      expectedRequestIds,
    };

    const samlArt = form.get('SAMLart') ?? query.get('SAMLart');
    if (samlArt) {
      const resolved = await resolveArtifact({
        artifact: samlArt,
        entityId: this.config.entityId,
        idpEntityId: idp.entityId,
        artifactResolutionServices: idp.artifactResolutionServices,
        idpCertificates: idp.signingCertificates,
        key: this.config.privateKey,
        certificate: this.config.certificate,
        signatureMethod: this.config.signatureAlgorithm,
        tls: this.#tls,
      });
      const relayState = form.get('SAMLart') ? form.get('RelayState') : query.get('RelayState');
      return validateResponse({ ...resolved, binding: 'artifact', relayState: relayState ?? undefined, authenticatedByBinding: true }, ctx);
    }
    if (method === 'POST' && form.get('SAMLResponse')) {
      const xml = readPost(form.get('SAMLResponse')!, 'SAMLResponse');
      const doc = parseXml(xml, 'the Response');
      return validateResponse({ xml, response: doc.documentElement, binding: 'post', relayState: form.get('RelayState') ?? undefined, authenticatedByBinding: false }, ctx);
    }
    if (query.get('SAMLResponse')) {
      const message = readRedirect(rawQuery, 'SAMLResponse', idp.signingCertificates);
      const doc = parseXml(message.xml, 'the Response');
      return validateResponse({ xml: message.xml, response: doc.documentElement, binding: 'redirect', relayState: message.relayState, authenticatedByBinding: message.signed }, ctx);
    }
    throw new SamlError('binding', 'the request carries no SAMLResponse or SAMLart');
  }
}

function formOf(body: AcsRequest['body']): URLSearchParams {
  if (body === undefined || body === null) return new URLSearchParams();
  if (typeof body === 'string') return new URLSearchParams(body);
  const out = new URLSearchParams();
  for (const [k, v] of Object.entries(body)) if (typeof v === 'string') out.set(k, v);
  return out;
}

/** The metadata's ID when it is signed: stable for one entityID. */
function metadataId(entityId: string): string {
  return `_md-${createHash('sha256').update(entityId, 'utf8').digest('hex').slice(0, 32)}`;
}
