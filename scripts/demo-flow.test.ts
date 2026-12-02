// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The demo's HTTP handler, in its own process, against a local PDP and a local verification
// transmitter. Signed-out pages are 401. A verification event counts only as a log row. The orders
// policy then permits and refuses the two users the way the rules say.

import assert from 'node:assert/strict';
import { type ChildProcess, spawn } from 'node:child_process';
import { createSign, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { inflateRawSync } from 'node:zlib';
import { idpMetadata, responseXml, signedAssertion } from '../packages/saml2-sp-nodejs/test/stub-idp.ts';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ALLOWED = 'saml-demo-user';
const DENIED = 'saml-demo-denied';
const PEP = 'pep-saml-node';
const fixture = (name: string) => fileURLToPath(new URL(`../packages/saml2-sp-nodejs/test/fixtures/${name}`, import.meta.url));
const VERIFY = 'https://schemas.openid.net/secevent/ssf/event-type/verification';
const LONG = 3_600_000;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function freePort(): Promise<number> {
  return new Promise((ok, fail) => {
    const probe = createServer();
    probe.once('error', fail);
    probe.listen(0, '127.0.0.1', () => {
      const address = probe.address();
      probe.close(() => ok(typeof address === 'object' && address ? address.port : 0));
    });
  });
}

function header(req: http.IncomingMessage, name: string): string {
  const value = req.headers[name];
  return Array.isArray(value) ? value[0] ?? '' : value ?? '';
}

function readBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((ok, fail) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > 1 << 20) {
        req.destroy();
        fail(new Error('body too large'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => ok(Buffer.concat(chunks).toString('utf8')));
    req.on('error', fail);
  });
}

function sendJson(res: http.ServerResponse, status: number, value: unknown, extra: Record<string, string | number> = {}): void {
  res.writeHead(status, { 'content-type': 'application/json', ...extra });
  res.end(JSON.stringify(value));
}

const XS = 'http://www.w3.org/2001/XMLSchema#string';
const ACTION = 'urn:oasis:names:tc:xacml:3.0:attribute-category:action';
const RESOURCE = 'urn:oasis:names:tc:xacml:3.0:attribute-category:resource';
const SUBJECT = 'urn:oasis:names:tc:xacml:1.0:subject-category:access-subject';
const MATCH = 'urn:oasis:names:tc:xacml:1.0:function:string-equal';

function equals(category: string, id: string, value: string): string {
  return `<Match MatchId="${MATCH}"><AttributeValue DataType="${XS}">${value}</AttributeValue><AttributeDesignator Category="${category}" AttributeId="${id}" DataType="${XS}" MustBePresent="false"/></Match>`;
}

function ordersPolicy(): Record<string, unknown> {
  const readOrder = `<Rule RuleId="readOrder" Effect="Permit"><Target><AnyOf><AllOf>${
    equals(ACTION, 'urn:oasis:names:tc:xacml:1.0:action:action-id', 'read')
  }${equals(RESOURCE, 'urn:sts:xacml:authzen:resource-type', 'order')}</AllOf></AnyOf></Target><Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:integer-greater-than"><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-bag-size"><AttributeDesignator Category="${SUBJECT}" AttributeId="urn:example:acr" DataType="${XS}" MustBePresent="false"/></Apply><AttributeValue DataType="http://www.w3.org/2001/XMLSchema#integer">0</AttributeValue></Apply></Condition></Rule>`;
  const readAttr = `<Rule RuleId="readAttributeProtected" Effect="Permit"><Target><AnyOf><AllOf>${
    equals(ACTION, 'urn:oasis:names:tc:xacml:1.0:action:action-id', 'read')
  }${equals(RESOURCE, 'urn:sts:xacml:authzen:resource-type', 'attribute-protected')}</AllOf></AnyOf></Target><Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-is-in"><AttributeValue DataType="${XS}">abc123</AttributeValue><AttributeDesignator Category="${SUBJECT}" AttributeId="urn:sts:xacml:attribute:attr1" DataType="${XS}" MustBePresent="false"/></Apply></Condition></Rule>`;
  const document = `<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="urn:example:pepdemo-orders" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable"><Target/>${readOrder}${readAttr}<Rule RuleId="otherwise" Effect="Deny"/></Policy>`;
  return {
    name: 'orders', policyId: 'urn:example:pepdemo-orders', kind: 'Policy', version: '1.0',
    combiningAlgId: 'urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable',
    isRoot: true, description: '', document,
  };
}

function pipAttr1(value: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?><PIPResponse xmlns="urn:sts:xacml:pip:1.0"><Attributes xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" Category="${SUBJECT}"><Attribute AttributeId="urn:sts:xacml:attribute:attr1" IncludeInResult="false"><AttributeValue DataType="${XS}">${value}</AttributeValue></Attribute></Attributes></PIPResponse>`;
}

function catalogue(): Record<string, unknown> {
  return {
    syncToken: 'c1', realm: 'demo', apiObject: null,
    rows: [{ object: 'subject', property: 'acr', attributeId: 'urn:example:acr' }],
    leftOut: 0,
    settings: {
      enabled: true, resolveSubjectTypes: ['user'], batchEnabled: true,
      maxEvaluations: 100, maxBodyBytes: 65536, returnReasons: false,
      obligationsProfile: false, tokenExchange: false,
      tokenExchangeDetailTypes: [], tokenExchangeTokenTypes: [],
    },
    note: '',
  };
}

interface OrdersPdp { url: string; close(): Promise<void> }

async function startOrdersPdp(allowed: string): Promise<OrdersPdp> {
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://pdp.invalid');
    let raw = '';
    try {
      raw = await readBody(req);
    } catch {
      sendJson(res, 400, { error: 'bad_request' });
      return;
    }
    if (req.method === 'POST' && url.pathname === '/oauth2/token') {
      sendJson(res, 200, { access_token: 'tok-xacml-pep', token_type: 'DPoP', expires_in: 300 });
      return;
    }
    if (!header(req, 'authorization').startsWith('DPoP ') || header(req, 'dpop') === '') {
      sendJson(res, 401, { error: 'invalid_token' });
      return;
    }
    if (req.method === 'POST' && url.pathname === '/xacml/pep/register') {
      sendJson(res, 201, { registered: true, name: PEP, created: true });
      return;
    }
    if (req.method === 'POST' && url.pathname === '/xacml/pep/heartbeat') {
      sendJson(res, 200, { acknowledged: true, name: PEP, syncToken: 'p1', current: true, action: '' });
      return;
    }
    if (req.method === 'GET' && url.pathname === '/xacml/pep/policies') {
      const tag = header(req, 'if-none-match');
      if (tag === '"p1"' || tag === 'p1') {
        res.writeHead(304, { etag: '"p1"' });
        res.end();
        return;
      }
      sendJson(res, 200, { syncToken: 'p1', root: 'orders', policies: [ordersPolicy()], withheld: [], note: '' }, { etag: '"p1"' });
      return;
    }
    if (req.method === 'GET' && url.pathname === '/xacml/pep/authzen-catalogue') {
      const tag = header(req, 'if-none-match');
      if (tag === '"c1"' || tag === 'c1') {
        res.writeHead(304, { etag: '"c1"' });
        res.end();
        return;
      }
      sendJson(res, 200, catalogue(), { etag: '"c1"' });
      return;
    }
    if (req.method === 'POST' && url.pathname === '/xacml/pip') {
      res.writeHead(200, { 'content-type': 'application/xml' });
      res.end(pipAttr1(raw.includes(`>${allowed}<`) ? 'abc123' : 'not-abc123'));
      return;
    }
    if (req.method === 'POST' && url.pathname === '/admin-api/pep-audit') {
      sendJson(res, 200, { acknowledged: 1, recorded: 1, duplicates: 0, ignored: 0, recording: true });
      return;
    }
    sendJson(res, 404, { error: 'not_found', path: url.pathname });
  });
  const url = await listen(server);
  return { url, close: () => closeServer(server) };
}

interface VerificationTx { url: string; close(): Promise<void> }

function startVerificationTransmitter(requireAuthorization: boolean): Promise<VerificationTx> {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
  jwk.kid = 'k1';
  jwk.alg = 'RS256';
  jwk.use = 'sig';
  const queue = new Map<string, string>();
  const order: string[] = [];
  let url = '';

  const signSet = (payload: object): string => {
    const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'secevent+jwt' })).toString('base64url');
    const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const sig = createSign('RSA-SHA256').update(`${h}.${p}`).sign(privateKey).toString('base64url');
    return `${h}.${p}.${sig}`;
  };
  const enqueue = (state: string): void => {
    const jti = randomBytes(16).toString('hex');
    queue.set(jti, signSet({
      iss: url, jti, iat: Math.floor(Date.now() / 1000),
      events: { [VERIFY]: { state } },
    }));
    order.push(jti);
  };
  const poll = (ack: unknown): string => {
    if (Array.isArray(ack)) for (const jti of ack) if (typeof jti === 'string') queue.delete(jti);
    const sets: Record<string, string> = {};
    for (const jti of order) {
      const token = queue.get(jti);
      if (token) sets[jti] = token;
    }
    return JSON.stringify({ sets, moreAvailable: false });
  };

  const server = http.createServer(async (req, res) => {
    const path = new URL(req.url ?? '/', 'http://tx.invalid').pathname;
    let raw = '';
    try {
      raw = await readBody(req);
    } catch {
      sendJson(res, 400, { error: 'bad_request' });
      return;
    }
    if (requireAuthorization && header(req, 'authorization') === '') {
      sendJson(res, 401, { error: 'invalid_token' });
      return;
    }
    if (path === '/.well-known/ssf-configuration' && req.method === 'GET') {
      sendJson(res, 200, {
        issuer: url,
        jwks_uri: `${url}/jwks`,
        configuration_endpoint: `${url}/ssf/stream`,
        verification_endpoint: `${url}/ssf/verify`,
        add_subject_endpoint: `${url}/ssf/subjects/add`,
        remove_subject_endpoint: `${url}/ssf/subjects/remove`,
        delivery_methods_supported: ['urn:ietf:rfc:8936'],
      });
      return;
    }
    if (path === '/jwks' && req.method === 'GET') {
      sendJson(res, 200, { keys: [jwk] });
      return;
    }
    if (path === '/ssf/stream' && req.method === 'GET') {
      sendJson(res, 200, []);
      return;
    }
    if (path === '/ssf/stream' && req.method === 'POST') {
      const doc = raw ? JSON.parse(raw) as { delivery?: { method?: string }; events_requested?: unknown } : {};
      sendJson(res, 201, {
        stream_id: 'ssf-demo', iss: url,
        delivery: { method: doc.delivery?.method ?? 'urn:ietf:rfc:8936', endpoint_url: `${url}/ssf/poll/ssf-demo` },
        events_requested: doc.events_requested, events_delivered: doc.events_requested,
      });
      return;
    }
    if (path === '/ssf/stream' && req.method === 'PATCH') {
      const doc = raw ? JSON.parse(raw) as Record<string, unknown> : {};
      doc.delivery = { method: 'urn:ietf:rfc:8936', endpoint_url: `${url}/ssf/poll/ssf-demo` };
      doc.events_delivered = doc.events_requested;
      sendJson(res, 200, doc);
      return;
    }
    if ((path === '/ssf/subjects/add' || path === '/ssf/subjects/remove') && req.method === 'POST') {
      res.writeHead(204);
      res.end();
      return;
    }
    if (path === '/ssf/verify' && req.method === 'POST') {
      const doc = raw ? JSON.parse(raw) as { state?: unknown } : {};
      enqueue(typeof doc.state === 'string' ? doc.state : '');
      res.writeHead(204);
      res.end();
      return;
    }
    if (path.startsWith('/ssf/poll/') && req.method === 'POST') {
      const doc = raw ? JSON.parse(raw) as { ack?: unknown } : {};
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(poll(doc.ack));
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  });
  return listen(server).then((base) => {
    url = base;
    return { url, close: () => closeServer(server) };
  });
}

function listen(server: http.Server): Promise<string> {
  return new Promise((ok, fail) => {
    server.once('error', fail);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') return fail(new Error('no port'));
      ok(`http://127.0.0.1:${address.port}`);
    });
  });
}

function closeServer(server: http.Server): Promise<void> {
  return new Promise((ok) => {
    server.closeAllConnections?.();
    server.close(() => ok());
  });
}

function writePepKey(dir: string): string {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const path = join(dir, 'pep-key.pem');
  writeFileSync(path, privateKey.export({ type: 'pkcs8', format: 'pem' }));
  return path;
}

class Browser {
  jar = new Map<string, { value: string; path: string; sameSite: string }>();
  readonly base: string;
  constructor(base: string) {
    this.base = base;
  }
  header(path = '/', crossSite = false): string {
    const at = path.split('?')[0]!;
    return [...this.jar]
      .filter(([, c]) => c.path === '/' || at === c.path || at.startsWith(`${c.path}/`))
      .filter(([, c]) => !crossSite || c.sameSite === 'none')
      .map(([k, c]) => `${k}=${c.value}`).join('; ');
  }
  take(res: Response): void {
    for (const line of res.headers.getSetCookie()) {
      const [pair = '', ...attributes] = line.split(';');
      const eq = pair.indexOf('=');
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      const attr = (key: string) => attributes.map((a) => a.trim()).find((a) => a.toLowerCase().startsWith(`${key}=`))?.slice(key.length + 1);
      if (/Max-Age=0/i.test(line) || value === '') this.jar.delete(name);
      else this.jar.set(name, { value, path: attr('path') || '/', sameSite: (attr('samesite') ?? 'lax').toLowerCase() });
    }
  }
  async get(path: string, method = 'GET', body?: string): Promise<Response> {
    const crossSite = method === 'POST' && path.startsWith('/saml/acs');
    const res = await fetch(this.base + path, {
      method, redirect: 'manual',
      headers: {
        cookie: this.header(path, crossSite),
        ...(body ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
      },
      ...(body ? { body } : {}),
      signal: AbortSignal.timeout(10_000),
    });
    this.take(res);
    return res;
  }
}

function outline(html: string): string {
  const heads = [...html.matchAll(/<h1>[^<]*<\/h1>/g)].map((m) => m[0]);
  const rows = [...html.matchAll(/<tr><th>[^<]*<\/th><td>[^<]{0,80}<\/td>/g)].map((m) => m[0]).slice(0, 16);
  return [...heads, ...rows].join(' | ').slice(0, 900);
}

function safe(text: string): string {
  return text
    .replace(/-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g, '[redacted]')
    .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, '[redacted]')
    .replace(/\b(Bearer|GNAP|DPoP) \S+/g, '$1 [redacted]')
    .slice(-1500);
}

function assertCounts(html: string, decisions: number, allowed: number, refused: number): void {
  for (const [key, value] of [['Decisions', decisions], ['Allowed', allowed], ['Denied', refused]] as const) {
    assert.ok(html.includes(`<th>${key}</th><td>${value}</td>`), `${key} ${value}: ${outline(html)}`);
  }
  for (const id of ['pep-decisions', 'pep-cached-policy', 'pep-the-pep', 'pep-control-plane']) {
    assert.ok(html.includes(`id="${id}"`), `${id}: ${outline(html)}`);
  }
}

describe('demo flow', () => {
  it('matches the orders policy', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'saml-demo-flow-'));
    let log = '';
    let child: ChildProcess | undefined;
    let pdp: OrdersPdp | undefined;
    let tx: VerificationTx | undefined;
    let entity = '';
    let acs = '';
    const note = (chunk: Buffer) => {
      log += chunk.toString();
      if (log.length > 20_000) log = log.slice(-20_000);
    };
    try {
      pdp = await startOrdersPdp(ALLOWED);
      tx = await startVerificationTransmitter(false);
      const port = await freePort();
      const base = `http://127.0.0.1:${port}`;
      entity = `${base}/saml/metadata`;
      acs = `${base}/saml/acs`;
      writeFileSync(join(dir, 'idp-metadata.xml'), idpMetadata());
      const configFile = join(dir, 'saml.json');
      writeFileSync(configFile, JSON.stringify({
        entityId: entity, acsUrl: acs, privateKey: fixture('sp.key'), certificate: fixture('sp.crt'),
        idpMetadata: join(dir, 'idp-metadata.xml'), responseBinding: 'post',
        ssf: { transmitter: tx.url, pollIntervalMs: 50 },
        pep: {
          name: PEP, mode: 'local', assertionKey: writePepKey(dir), pdpUrl: pdp.url,
          heartbeatIntervalMs: LONG, pollIntervalMs: LONG, fallbackPollMs: LONG,
        },
      }));
      child = spawn(process.execPath, ['--import', join(ROOT, 'demo/test/source-hooks.mjs'), join(ROOT, 'demo/server.ts')], {
        cwd: ROOT,
        env: { ...process.env, PORT: String(port), SAML_CONFIG: configFile, SESSION_SECRET: 'demo-flow-secret' },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      child.stdout!.on('data', note);
      child.stderr!.on('data', note);
      for (let i = 0; i < 200; i++) {
        try {
          if ((await fetch(`${base}/healthz`)).ok) break;
        } catch {
          // not listening yet
        }
        if (i === 199 || child.exitCode !== null) assert.fail(`the demo did not start: ${safe(log)}`);
        await sleep(50);
      }

      for (const path of ['/attribute-protected', '/orders/42']) {
        const res = await fetch(`${base}${path}`, { redirect: 'manual' });
        const html = await res.text();
        assert.equal(res.status, 401, outline(html));
        assert.ok(html.includes('<h1>Sign in first</h1>'), outline(html));
      }

      const acsBody = (person: string, requestId: string): string => {
        const assertion = signedAssertion({
          inResponseTo: requestId, nameId: person, audience: entity, recipient: acs,
          mail: `${person}@example.com`, sessionIndex: `idp-${person}`,
          extraAttributes: `<saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"><saml:AttributeValue>urn:uuid:${person}</saml:AttributeValue></saml:Attribute>`,
        }).xml;
        const xml = responseXml({ inResponseTo: requestId, destination: acs, assertion });
        return new URLSearchParams({ SAMLResponse: Buffer.from(xml).toString('base64'), RelayState: '/' }).toString();
      };
      const signIn = async (person: string): Promise<{ browser: Browser; account: string }> => {
        const browser = new Browser(base);
        const login = await browser.get('/login');
        assert.equal(login.status, 302, safe(log));
        const requestXml = inflateRawSync(Buffer.from(new URL(login.headers.get('location')!).searchParams.get('SAMLRequest')!, 'base64')).toString();
        const requestId = /\bID="([^"]+)"/.exec(requestXml)![1]!;
        const callback = await browser.get('/saml/acs', 'POST', acsBody(person, requestId));
        assert.equal(callback.status, 303, safe(log));
        const account = (callback.headers.get('location') ?? '').split('/')[2] ?? '';
        assert.ok(account, safe(log));
        return { browser, account };
      };
      const text = async (browser: Browser, path: string, method = 'GET'): Promise<{ status: number; html: string }> => {
        const res = await browser.get(path, method);
        return { status: res.status, html: await res.text() };
      };
      const until = async (label: string, check: () => Promise<string | undefined>): Promise<void> => {
        const end = Date.now() + 8_000;
        let why = label;
        while (Date.now() < end) {
          const problem = await check();
          if (!problem) return;
          why = problem;
          await sleep(40);
        }
        assert.fail(`${label}: ${why}\n${safe(log)}`);
      };

      const allowed = await signIn(ALLOWED);
      const denied = await signIn(DENIED);
      const home = await text(allowed.browser, `/u/${allowed.account}/`);
      assert.equal(home.status, 200, outline(home.html));
      assert.ok(home.html.includes('role="tablist"'), outline(home.html));
      assert.ok(home.html.includes('>Identity<'), outline(home.html));
      assert.ok(home.html.includes('CAEP &amp; RISC events'), outline(home.html));
      assert.ok(home.html.includes('>Policy enforcement<'), outline(home.html));
      assert.ok(home.html.includes(`<h1>Signed in as ${ALLOWED}</h1>`), outline(home.html));

      let events = '';
      await until('the verification button', async () => {
        const page = await text(allowed.browser, `/u/${allowed.account}/?tab=events`);
        events = page.html;
        if (page.status !== 200) return `status ${page.status}`;
        if (!events.includes('>Request verification event</button>')) return outline(events);
        return undefined;
      });
      assert.equal(events.split('class="log-item"').length - 1, 0, outline(events));
      await until('the orders policy', async () => {
        const page = await text(allowed.browser, `/u/${allowed.account}/?tab=pep`);
        if (!page.html.includes('<th>Policies held</th><td>1</td>')) return outline(page.html);
        if (!page.html.includes(`<th>Name</th><td>${PEP}</td>`)) return outline(page.html);
        for (const id of ['pep-decisions', 'pep-cached-policy', 'pep-the-pep', 'pep-control-plane']) {
          if (!page.html.includes(`id="${id}"`)) return outline(page.html);
        }
        assertCounts(page.html, 0, 0, 0);
        return undefined;
      });

      const asked = await allowed.browser.get(`/u/${allowed.account}/signals/verify`, 'POST');
      assert.equal(asked.status, 303, safe(log));
      assert.ok((asked.headers.get('location') ?? '').includes('verify=sent'), safe(log));
      await until('the verification log row', async () => {
        const page = await text(allowed.browser, `/u/${allowed.account}/?tab=events`);
        const rows = page.html.split('class="log-item"').length - 1;
        if (rows === 1 && page.html.includes('<strong>verification</strong>')) return undefined;
        return `${rows} log rows: ${outline(page.html)}`;
      });

      const attribute = await text(allowed.browser, '/attribute-protected');
      assert.equal(attribute.status, 200, outline(attribute.html));
      assert.ok(attribute.html.includes('<h1>Allowed</h1>'), outline(attribute.html));
      assert.ok(attribute.html.includes('your <code>attr1</code> is <code>abc123</code>'), outline(attribute.html));
      const order = await text(allowed.browser, '/orders/42');
      assert.equal(order.status, 200, outline(order.html));
      assert.ok(order.html.includes('<h1>Order 42</h1>'), outline(order.html));
      assert.ok(order.html.includes('The PEP permitted <code>read</code>.'), outline(order.html));
      const writePage = await text(allowed.browser, '/orders/42', 'POST');
      assert.equal(writePage.status, 403, outline(writePage.html));
      assert.ok(writePage.html.includes('<h1>Not allowed</h1>'), outline(writePage.html));
      const afterAllowed = await text(allowed.browser, `/u/${allowed.account}/?tab=pep`);
      assertCounts(afterAllowed.html, 3, 2, 1);

      const deniedHome = await text(denied.browser, `/u/${denied.account}/`);
      assert.equal(deniedHome.status, 200, outline(deniedHome.html));
      assert.ok(deniedHome.html.includes('>Policy enforcement<'), outline(deniedHome.html));
      assert.ok(deniedHome.html.includes(`<h1>Signed in as ${DENIED}</h1>`), outline(deniedHome.html));
      const still = await text(denied.browser, `/u/${denied.account}/?tab=pep`);
      assertCounts(still.html, 3, 2, 1);

      const deniedAttribute = await text(denied.browser, '/attribute-protected');
      assert.equal(deniedAttribute.status, 403, outline(deniedAttribute.html));
      assert.ok(deniedAttribute.html.includes('<h1>Not allowed</h1>'), outline(deniedAttribute.html));
      const deniedOrder = await text(denied.browser, '/orders/42');
      assert.equal(deniedOrder.status, 200, outline(deniedOrder.html));
      assert.ok(deniedOrder.html.includes('<h1>Order 42</h1>'), outline(deniedOrder.html));
      assert.ok(deniedOrder.html.includes('The PEP permitted <code>read</code>.'), outline(deniedOrder.html));
      const deniedWrite = await text(denied.browser, '/orders/42', 'POST');
      assert.equal(deniedWrite.status, 403, outline(deniedWrite.html));
      assert.ok(deniedWrite.html.includes('<h1>Not allowed</h1>'), outline(deniedWrite.html));
      const done = await text(denied.browser, `/u/${denied.account}/?tab=pep`);
      assertCounts(done.html, 6, 3, 3);
    } finally {
      child?.kill('SIGKILL');
      await pdp?.close();
      await tx?.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
