// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// A stub Shared Signals transmitter for the concurrency tests (and the demo's): discovery, one poll stream,
// Add/Remove Subject, and SETs signed with its own key through node:crypto. It counts what it is asked, so
// a test can see a second poll loop or a Remove Subject that arrived after an Add.

import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' };

function jws(payload: object): string {
  const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'secevent+jwt' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${h}.${p}.${sign('sha256', Buffer.from(`${h}.${p}`), privateKey).toString('base64url')}`;
}

export interface Transmitter {
  url: string;
  queue: Map<string, string>;
  discoveries: number;
  polls: number;
  /** Add/Remove Subject calls, in the order they arrived. */
  subjects: Array<{ add: boolean; subject: Record<string, unknown> }>;
  /** Every setErrs member a poll reported, by jti. */
  setErrs: Record<string, unknown>;
  /** Every jti a poll acknowledged. */
  acked: string[];
  /** Milliseconds each poll waits before it answers. */
  pollDelay: number;
  close(): Promise<void>;
}

export async function startTransmitter(): Promise<Transmitter> {
  const t = { queue: new Map<string, string>(), discoveries: 0, polls: 0, subjects: [], pollDelay: 0, setErrs: {}, acked: [] } as unknown as Transmitter;
  const streams: Record<string, unknown>[] = [];
  let base = '';
  const server = http.createServer((req, res) => {
    let text = '';
    req.on('data', (c) => { text += c; });
    req.on('end', async () => {
      const out = (status: number, body?: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(body === undefined ? '' : JSON.stringify(body));
      };
      const url = new URL(req.url ?? '/', base);
      if (url.pathname === '/.well-known/ssf-configuration') {
        t.discoveries++;
        return out(200, {
          issuer: base, jwks_uri: `${base}/jwks`, configuration_endpoint: `${base}/ssf/stream`, delivery_methods_supported: ['urn:ietf:rfc:8936'],
          add_subject_endpoint: `${base}/ssf/subjects:add`, remove_subject_endpoint: `${base}/ssf/subjects:remove`,
        });
      }
      if (url.pathname === '/jwks') return out(200, { keys: [jwk] });
      if (url.pathname === '/ssf/stream' && req.method === 'GET') return out(200, streams);
      if (url.pathname === '/ssf/stream' && req.method === 'POST') {
        const body = JSON.parse(text);
        const s = { stream_id: 's1', iss: base, aud: 'my-app', delivery: { method: body.delivery.method, endpoint_url: `${base}/ssf/poll` }, events_requested: body.events_requested, events_delivered: body.events_requested };
        streams.push(s);
        return out(201, s);
      }
      if (url.pathname.startsWith('/ssf/subjects:')) {
        t.subjects.push({ add: url.pathname.endsWith(':add'), subject: JSON.parse(text).subject });
        return out(204);
      }
      if (url.pathname === '/ssf/poll') {
        t.polls++;
        const body = JSON.parse(text || '{}');
        for (const jti of body.ack ?? []) {
          t.queue.delete(jti);
          t.acked.push(jti);
        }
        Object.assign(t.setErrs, body.setErrs ?? {});
        for (const jti of Object.keys(body.setErrs ?? {})) t.queue.delete(jti);
        if (t.pollDelay) await sleep(t.pollDelay);
        return out(200, { sets: Object.fromEntries(t.queue), moreAvailable: false });
      }
      return out(404, { err: 'not found' });
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  t.url = base;
  t.close = () => new Promise((r) => { server.closeAllConnections(); server.close(() => r()); });
  return t;
}

export function queueSet(t: Transmitter, type: string, subId: object): string {
  const jti = randomUUID();
  t.queue.set(jti, jws({ iss: t.url, aud: 'my-app', jti, iat: Math.floor(Date.now() / 1000), sub_id: subId, events: { [type]: { event_timestamp: 1 } } }));
  return jti;
}

