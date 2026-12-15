// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Concurrency through the demo itself: the server runs as its own process against the stub identity
// provider and a stub Shared Signals transmitter, and each "browser" is a cookie jar of its own. Requests
// from many browsers go at once, and each browser must see only its own people.
//
//   multiple users     N browsers sign N people in at once; each sees itself, none can open another's
//                      account; one browser signing out leaves the others signed in
//   one browser        two tabs adding two people, finishing at once or one after the other, keep all;
//                      a new browser finishing two first sign-ins at once keeps one, nothing of the other
//   across browsers    nothing joins or drops another browser's sign-in, planted set ids included
//   one-time values    one AuthnRequest answered by N Responses at once: exactly one sign-in
//   protected pages    decide for the account in the URL, never the browser's first account
//   SSF                session-revoked for A ends A's sessions only, also when no SessionIndex matches

import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { inflateRawSync } from 'node:zlib';
import { idpMetadata, redirectResponseQuery, responseXml, signedAssertion } from '../../packages/saml2-sp-nodejs/test/stub-idp.ts';
import { queueSet, startTransmitter, type Transmitter } from '../../packages/saml2-sp-nodejs/test/stub-transmitter.ts';

const N = 12;
const SESSION_REVOKED = 'https://schemas.openid.net/secevent/caep/event-type/session-revoked';
const fixture = (name: string) => fileURLToPath(new URL(`../../packages/saml2-sp-nodejs/test/fixtures/${name}`, import.meta.url));
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

async function freePort(): Promise<number> {
  for (;;) {
    const port = await new Promise<number>((resolve, reject) => {
      const s = net.createServer();
      s.once('error', reject);
      s.listen(0, '127.0.0.1', () => {
        const p = (s.address() as net.AddressInfo).port;
        s.close(() => resolve(p));
      });
    });
    // Never a port a developer's own services hold on this machine.
    if (port !== 3000 && port !== 8081 && (port < 18481 || port > 18495)) return port;
  }
}

let DEMO = '';
let ENTITY = '';
let ACS_URL = '';

interface Cookie {
  value: string;
  path: string;
  sameSite: string;
}

/**
 * A cookie jar that sends a cookie only under its Path, as a browser does, and on a cross-site POST (the
 * identity provider's HTTP-POST binding) only a SameSite=None one.
 */
class Browser {
  jar = new Map<string, Cookie>();
  cookieHeader(path = '/', crossSitePost = false): string {
    const at = path.split('?')[0]!;
    return [...this.jar]
      .filter(([, c]) => c.path === '/' || at === c.path || at.startsWith(`${c.path}/`))
      .filter(([, c]) => !crossSitePost || c.sameSite === 'none')
      .map(([k, c]) => `${k}=${c.value}`).join('; ');
  }
  set(name: string, value: string): void {
    this.jar.set(name, { value, path: '/', sameSite: 'lax' });
  }
  value(name: string): string | undefined {
    return this.jar.get(name)?.value;
  }
  take(res: Response): void {
    for (const line of res.headers.getSetCookie()) {
      const [pair, ...attributes] = line.split(';').map((x) => x.trim());
      const eq = pair!.indexOf('=');
      const k = pair!.slice(0, eq).trim();
      const v = pair!.slice(eq + 1).trim();
      const attr = (name: string) => attributes.find((a) => a.toLowerCase().startsWith(`${name}=`))?.slice(name.length + 1);
      if (/Max-Age=0/i.test(line) || v === '') this.jar.delete(k);
      else this.jar.set(k, { value: v, path: attr('path') || '/', sameSite: (attr('samesite') || 'lax').toLowerCase() });
    }
  }
  copy(): Browser {
    const b = new Browser();
    b.jar = new Map(this.jar);
    return b;
  }
  /** A request from this browser; a POST to the ACS is the identity provider's cross-site POST. */
  async get(path: string, init: { method?: string; keep?: boolean; body?: string } = {}): Promise<Response> {
    const crossSite = (init.method ?? 'GET') === 'POST' && path.startsWith('/saml/acs');
    const res = await fetch(DEMO + path, {
      method: init.method ?? 'GET', redirect: 'manual',
      headers: { cookie: this.cookieHeader(path, crossSite), ...(init.body ? { 'content-type': 'application/x-www-form-urlencoded' } : {}) },
      ...(init.body ? { body: init.body } : {}),
    });
    if (init.keep !== false) this.take(res);
    return res;
  }
}

/** The AuthnRequest ID in /login's redirect. */
function requestIdOf(location: string): string {
  const xml = inflateRawSync(Buffer.from(new URL(location).searchParams.get('SAMLRequest')!, 'base64')).toString();
  return /\bID="([^"]+)"/.exec(xml)![1]!;
}

/** The form body an identity provider's HTTP-POST binding would bring back for this person. */
function acsBody(person: string, requestId: string, sessionIndex = `idp-${person}`): string {
  const assertion = signedAssertion({
    inResponseTo: requestId, nameId: person, audience: ENTITY, recipient: ACS_URL, mail: `${person}@example.com`, sessionIndex,
    extraAttributes: `<saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"><saml:AttributeValue>urn:uuid:${person}</saml:AttributeValue></saml:Attribute>`,
  }).xml;
  const xml = responseXml({ inResponseTo: requestId, destination: ACS_URL, assertion });
  return new URLSearchParams({ SAMLResponse: Buffer.from(xml).toString('base64'), RelayState: '/' }).toString();
}

const accountIn = (res: Response) => (res.headers.get('location') ?? '').split('/')[2] ?? '';

async function startLogin(b: Browser, add = false): Promise<string> {
  const login = await b.get(add ? '/login?add=1' : '/login');
  assert.equal(login.status, 302);
  return requestIdOf(login.headers.get('location')!);
}

async function signIn(b: Browser, person: string, add = false, sessionIndex?: string): Promise<{ status: number; account: string }> {
  const id = await startLogin(b, add);
  const res = await b.get('/saml/acs', { method: 'POST', body: acsBody(person, id, sessionIndex) });
  return { status: res.status, account: accountIn(res) };
}

/** Posts each Response to the ACS at once, with the cookies the browser holds now, as a cross-site POST. */
function postTogether(b: Browser, answers: Array<[string, string]>): Promise<Response[]> {
  const cookie = b.cookieHeader('/saml/acs', true);
  return Promise.all(answers.map(([who, id]) => fetch(`${DEMO}/saml/acs`, {
    method: 'POST', redirect: 'manual', body: acsBody(who, id),
    headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
  })));
}

const status = async (b: Browser) => (await (await b.get('/live-status')).json()) as { signedIn: boolean; subject: string | null; events: unknown[] };
const canOpen = async (b: Browser, account: string) => (await b.get(`/u/${account}/`, { keep: false })).status === 200;

function assertHomeTabs(page: string, account: string, active: 'identity' | 'events' | 'pep'): void {
  const base = `/u/${account}`;
  assert.ok(page.includes('<nav class="page-tabs" role="tablist" aria-label="Sections">'), 'tablist');
  for (const id of ['identity', 'events', 'pep'] as const) {
    const selected = id === active ? 'true' : 'false';
    assert.ok(page.includes(`href="${base}/?tab=${id}" aria-selected="${selected}"`), `${id} ${selected}`);
  }
  assert.ok(page.includes('>Identity</a>'));
  assert.ok(page.includes('CAEP &amp; RISC events <span class="count" id="signal-count">'));
  assert.ok(page.includes('>Policy enforcement</a>'));
  assert.ok(page.includes(`<div role="tabpanel" id="panel" data-base="${base}" data-tab="${active}"`), 'panel');
}

async function until(what: string, check: () => Promise<boolean>, ms = 5000): Promise<void> {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await check()) return;
    await sleep(25);
  }
  assert.fail(`timed out waiting for ${what}`);
}

describe('concurrency: the demo', () => {
  let server: ChildProcess;
  let transmitter: Transmitter;
  let dir: string;
  let log = '';
  /** How many Add Subject calls the transmitter received that name this person. */
  const subjectsNaming = (who: string) => transmitter.subjects.filter((s) => s.add && JSON.stringify(s.subject).includes(who)).length;

  before(async () => {
    transmitter = await startTransmitter();
    const port = await freePort();
    DEMO = `http://127.0.0.1:${port}`;
    ENTITY = `${DEMO}/saml/metadata`;
    ACS_URL = `${DEMO}/saml/acs`;
    dir = mkdtempSync(join(tmpdir(), 'saml-demo-conc-'));
    writeFileSync(join(dir, 'idp-metadata.xml'), idpMetadata());
    writeFileSync(join(dir, 'saml.json'), JSON.stringify({
      entityId: ENTITY, acsUrl: ACS_URL, privateKey: fixture('sp.key'), certificate: fixture('sp.crt'),
      idpMetadata: join(dir, 'idp-metadata.xml'), responseBinding: 'post',
      ssf: { transmitter: transmitter.url, pollIntervalMs: 25 },
    }));
    server = spawn(process.execPath, ['--import', fileURLToPath(new URL('./source-hooks.mjs', import.meta.url)), fileURLToPath(new URL('../server.ts', import.meta.url))], {
      env: { ...process.env, PORT: String(port), SAML_CONFIG: join(dir, 'saml.json'), SESSION_SECRET: 'concurrency-test-secret' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    server.stdout!.on('data', (c) => { log += c; });
    server.stderr!.on('data', (c) => { log += c; });
    await until('the demo to listen', async () => {
      try {
        return (await fetch(`${DEMO}/healthz`)).ok;
      } catch {
        return false;
      }
    }, 20_000);
    // The service provider and the receiver start on first use.
    await fetch(`${DEMO}/saml/metadata`);
    await until('the receiver to poll', async () => /polling/.test(String((await (await fetch(`${DEMO}/live-status`)).json()).receiver)));
  });

  after(async () => {
    server?.kill();
    await transmitter?.close();
    if (dir) rmSync(dir, { recursive: true, force: true });
    if (process.exitCode) console.log(log.slice(-4000));
  });

  it('the signed-in home has Identity, events, and policy tabs', async () => {
    const b = new Browser();
    const signed = await signIn(b, 'tab-ada');
    assert.equal(signed.status, 303, log);
    const home = await (await b.get(`/u/${signed.account}/`, { keep: false })).text();
    assertHomeTabs(home, signed.account, 'identity');
    const events = await (await b.get(`/u/${signed.account}/?tab=events`, { keep: false })).text();
    assertHomeTabs(events, signed.account, 'events');
    assert.match(events, /<h2>Event log<\/h2>/);
    assert.doesNotMatch(events, /verification event requested/i);
    const policy = await (await b.get(`/u/${signed.account}/?tab=pep`, { keep: false })).text();
    assertHomeTabs(policy, signed.account, 'pep');
    assert.match(policy, /<h2>Policy enforcement<\/h2>/);
    assert.match(policy, /No policy enforcement point is configured\./);
  });

  it(`concurrency: ${N} browsers sign ${N} people in at once; each sees only itself`, async () => {
    const people = Array.from({ length: N }, (_, i) => ({ b: new Browser(), who: `user${i}` }));
    const done = await Promise.all(people.map((p) => signIn(p.b, p.who)));
    for (let i = 0; i < N; i++) {
      assert.equal(done[i]!.status, 303, `${people[i]!.who} signed in`);
      assert.equal((await status(people[i]!.b)).subject, people[i]!.who);
      assert.equal(await canOpen(people[(i + 1) % N]!.b, done[i]!.account), false, 'a neighbour cannot open the account');
      assert.equal(await canOpen(people[i]!.b, done[i]!.account), true);
    }
    // One browser signs out; the others are still signed in.
    const out = await people[0]!.b.get('/logout', { method: 'POST' });
    assert.equal(out.status, 303);
    assert.equal((await status(people[0]!.b)).signedIn, false);
    for (const p of people.slice(1)) assert.equal((await status(p.b)).subject, p.who);
  });

  it('concurrency: two tabs adding two people at once keep all three, whichever response lands last', async () => {
    for (let round = 0; round < 4; round++) {
      const b = new Browser();
      const alice = await signIn(b, `alice${round}`);
      const id1 = await startLogin(b, true);
      const id2 = await startLogin(b, true); // the pending cookie now holds both requests
      const [r1, r2] = await postTogether(b, [[`bob${round}`, id1], [`carol${round}`, id2]]);
      assert.equal(r1!.status, 303);
      assert.equal(r2!.status, 303);
      const accounts = [alice.account, accountIn(r1!), accountIn(r2!)];
      for (const [label, order] of [['bob last', [r2, r1]], ['carol last', [r1, r2]]] as const) {
        const view = b.copy();
        for (const res of order) view.take(res!);
        for (const account of accounts) assert.equal(await canOpen(view, account), true, `round ${round}, ${label}: ${account} still open`);
      }
    }
  });

  it('concurrency: a new browser finishing two first sign-ins at once keeps one, and nothing of the other', async () => {
    for (let round = 0; round < 4; round++) {
      const b = new Browser();
      const id1 = await startLogin(b);
      const id2 = await startLogin(b);
      const who = [`dora${round}`, `ed${round}`];
      const responses = await postTogether(b, [[who[0]!, id1], [who[1]!, id2]]);
      for (const r of responses) assert.equal(r.status, 303);
      const placed = responses.map((r) => r.headers.get('location') ?? '');
      const kept = placed.findIndex((l) => l.startsWith('/u/'));
      assert.ok(kept >= 0, `round ${round}: one sign-in is placed: ${placed.join(', ')}`);
      assert.equal(placed[1 - kept], '/?again=1', `round ${round}: the other is told to sign in again`);
      const account = accountIn(responses[kept]!);
      for (const order of [[0, 1], [1, 0]]) {
        const view = b.copy();
        for (const i of order) view.take(responses[i]!);
        assert.equal(await canOpen(view, account), true, `round ${round}: the kept account, whichever response came last`);
        assert.equal((await status(view)).subject, who[kept], `round ${round}: only the kept person is signed in here`);
        const page = await (await view.get(`/u/${account}/`, { keep: false })).text();
        assertHomeTabs(page, account, 'identity');
        assert.match(page, new RegExp(`>${who[kept]}<`));
        assert.doesNotMatch(page, new RegExp(`>${who[1 - kept]}<`), `round ${round}: the other person is not in the account list`);
      }
      await until(`${who[kept]} to be tracked`, async () => subjectsNaming(who[kept]!) > 0);
      assert.equal(subjectsNaming(who[1 - kept]!), 0, `round ${round}: the other person was never tracked by the receiver`);
      assert.match(log, new RegExp(`sign-in of ${who[1 - kept]} not kept`), `round ${round}: and no session was made for them`);
    }
  });

  it('concurrency: nothing joins or drops a sign-in across browsers', async () => {
    // Two new browsers finishing at the same moment are each placed, in a set of their own.
    const a = new Browser();
    const z = new Browser();
    const ia = await startLogin(a);
    const iz = await startLogin(z);
    const [[ra], [rz]] = await Promise.all([postTogether(a, [['oscar', ia]]), postTogether(z, [['peggy', iz]])]);
    a.take(ra!);
    z.take(rz!);
    assert.equal((await status(a)).subject, 'oscar');
    assert.equal((await status(z)).subject, 'peggy');
    assert.equal(await canOpen(a, accountIn(rz!)), false);
    assert.equal(await canOpen(z, accountIn(ra!)), false);

    // A set id planted before the sign-in: /login gives the set a fresh id, and the planted id reaches
    // nothing, not even through a later sign-in of the browser that planted it.
    const mallory = new Browser();
    await signIn(mallory, 'mallory');
    const planted = mallory.value('saml2_sp_nodejs_sid')!;
    const victim = new Browser();
    victim.set('saml2_sp_nodejs_sid', planted);
    const signedIn = await signIn(victim, 'trent');
    assert.equal(signedIn.status, 303);
    assert.notEqual(victim.value('saml2_sp_nodejs_sid'), planted, 'the set has a new id');
    assert.equal(await canOpen(victim, signedIn.account), true);
    assert.equal(await canOpen(mallory, signedIn.account), false, 'the planted id does not reach the person who signed in');
    const again = await signIn(mallory, 'mallory');
    assert.equal(again.status, 303);
    assert.equal(await canOpen(mallory, signedIn.account), false, 'nor does a sign-in carrying it');
    assert.equal(await canOpen(victim, again.account), false, 'and the planter is not added to the victim\'s set');

    // A set id planted between /login and the ACS, on a binding that brings the browser back with a GET
    // (so the Lax cookie is sent): refused, not merged into it.
    const other = new Browser();
    const login = await other.get('/login?binding=redirect');
    assert.equal(login.status, 302);
    const id = requestIdOf(login.headers.get('location')!);
    other.set('saml2_sp_nodejs_sid', mallory.value('saml2_sp_nodejs_sid')!);
    const xml = responseXml({ inResponseTo: id, destination: ACS_URL, assertion: signedAssertion({ inResponseTo: id, nameId: 'victor', audience: ENTITY, recipient: ACS_URL, mail: 'victor@example.com', sessionIndex: 'idp-victor' }).xml });
    const refused = await other.get(`/saml/acs?${redirectResponseQuery(xml, '/')}`);
    assert.equal(refused.status, 400, await refused.text());
    assert.equal((await status(mallory)).subject, 'mallory', 'the planted set is unchanged');
    const page = await (await mallory.get(`/u/${again.account}/`, { keep: false })).text();
    assert.match(page, />mallory</);
    assert.doesNotMatch(page, />victor</);
    assert.equal(subjectsNaming('victor'), 0, 'and the refused person has no session to track');
  });

  it('concurrency: two tabs adding two people, finishing one after the other, both sign in', async () => {
    const b = new Browser();
    const dave = await signIn(b, 'dave');
    const id1 = await startLogin(b, true);
    const id2 = await startLogin(b, true);
    const first = await b.get('/saml/acs', { method: 'POST', body: acsBody('erin', id1) });
    const second = await b.get('/saml/acs', { method: 'POST', body: acsBody('frank', id2) });
    assert.equal(first.status, 303);
    assert.equal(second.status, 303, 'the second tab\'s sign-in still finishes');
    for (const account of [dave.account, accountIn(first), accountIn(second)]) assert.equal(await canOpen(b, account), true);
  });

  it(`concurrency: one AuthnRequest answered by ${N} Responses at once signs in exactly once`, async () => {
    for (let round = 0; round < 5; round++) {
      const b = new Browser();
      const id = await startLogin(b);
      const cookie = b.cookieHeader('/saml/acs', true);
      const answers = await Promise.all(Array.from({ length: N }, (_, i) => fetch(`${DEMO}/saml/acs`, {
        method: 'POST', redirect: 'manual', body: acsBody(`mallory${round}-${i}`, id),
        headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
      })));
      assert.equal(answers.filter((r) => r.status === 303).length, 1, `round ${round}`);
    }
  });

  it('concurrency: a protected page decides for the account in its URL', async () => {
    const b = new Browser();
    await signIn(b, 'grace');
    const heidi = await signIn(b, 'heidi', true);
    const ambiguous = await b.get('/orders/42', { keep: false });
    assert.equal(ambiguous.status, 409, 'with two accounts, the unscoped page asks which');
    const page = await (await b.get(`/u/${heidi.account}/orders/42`, { keep: false })).text();
    assert.match(page, /Decided for heidi/);
    const attr = await (await b.get(`/u/${heidi.account}/attribute-protected`, { keep: false })).text();
    assert.match(attr, /Decided for heidi/);
    const other = new Browser();
    assert.equal((await other.get(`/u/${heidi.account}/orders/42`, { keep: false })).status, 303, 'another browser cannot use the account');
  });

  it('concurrency: session-revoked for A, matched by no SessionIndex, ends A only', async () => {
    const a = new Browser();
    const b = new Browser();
    const only = new Browser();
    await Promise.all([signIn(a, 'ivan'), signIn(b, 'judy')]);
    // The event names ivan and an IdP session no assertion carried.
    queueSet(transmitter, SESSION_REVOKED, { format: 'complex', user: { format: 'iss_sub', iss: transmitter.url, sub: 'urn:uuid:ivan' }, session: { format: 'opaque', id: 'not-a-session-index' } });
    await until('ivan to be signed out', async () => !(await status(a)).signedIn);
    assert.equal((await status(b)).subject, 'judy', 'judy is still signed in');

    // With one other person signed in, an event about someone not signed in here ends nobody.
    await signIn(only, 'karl');
    const jti = queueSet(transmitter, SESSION_REVOKED, { format: 'complex', user: { format: 'iss_sub', iss: transmitter.url, sub: 'urn:uuid:nobody-here' }, session: { format: 'opaque', id: 'unknown' } });
    await until('the event to be received', async () => (await status(only)).events.some((e) => (e as { jti: string }).jti === jti));
    await sleep(100);
    assert.equal((await status(only)).subject, 'karl', 'karl is still signed in');
    assert.equal((await status(b)).subject, 'judy');
  });

  it('concurrency: the accepted-events list on /live-status is bounded', async () => {
    const b = new Browser();
    await signIn(b, 'liz');
    const jtis = Array.from({ length: 60 }, () => queueSet(transmitter, 'https://schemas.openid.net/secevent/caep/event-type/credential-change', { format: 'iss_sub', iss: transmitter.url, sub: 'urn:uuid:nobody' }));
    await until('the events to arrive', async () => (await status(b)).events.some((e) => (e as { jti: string }).jti === jtis.at(-1)));
    assert.ok((await status(b)).events.length <= 50);
  });
});
