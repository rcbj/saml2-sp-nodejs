// The transaction identifiers the install script sends to /admin-api, against a stubbed HTTP layer.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { AdminTransactions, TRANSACTION_HEADER, adminCall, transactionRequired, type AdminReply, type AdminSend } from './configure-iya-sts.ts';

type Sent = { method: string; path: string; token: string; body: unknown; headers: Record<string, string> };

const INDEX = {
  operations: [
    { method: 'GET', path: '/admin-api', operationId: 'getIndex', transaction: null },
    { method: 'POST', path: '/admin-api/roles/add-member', operationId: 'addRoleMember', transaction: { type: 'api' } },
    { method: 'POST', path: '/admin-api/users/set-password', operationId: 'setUserPassword', transaction: { type: 'api' } },
    { method: 'POST', path: '/admin-api/config/set', operationId: 'setConfig', transaction: null },
  ],
};

/** A stub iya-sts: the index, a transactions door that hands out tx-1, tx-2, …, and every other call answered ok. */
function stub(options: { index?: AdminReply | Error; create?: (n: number) => AdminReply | Error; call?: (sent: Sent) => AdminReply } = {}) {
  const sent: Sent[] = [];
  let created = 0;
  const send: AdminSend = async (method, path, token, body, headers) => {
    sent.push({ method, path, token, body, headers });
    if (method === 'GET' && path === '') {
      const index = options.index ?? { status: 200, body: INDEX };
      if (index instanceof Error) throw index;
      return index;
    }
    if (method === 'POST' && path === '/transactions') {
      created += 1;
      const answer = options.create?.(created) ?? { status: 200, body: { ok: true, transactionId: `tx-${created}`, statusHandle: `h-${created}`, type: 'api' } };
      if (answer instanceof Error) throw answer;
      return answer;
    }
    return options.call?.({ method, path, token, body, headers }) ?? { status: 200, body: { ok: true } };
  };
  return { send, sent, logs: [] as string[] };
}

describe('transaction identifiers', () => {
  it('sends the header on a marked call, and not on an unmarked one', async () => {
    const s = stub();
    const tx = new AdminTransactions(s.send, (line) => s.logs.push(line));
    await adminCall(tx, s.send, 'POST', '/roles/add-member', 'tok-a', { role: 'SSF_READ' });
    await adminCall(tx, s.send, 'POST', '/config/set', 'tok-a', { key: 'k', value: 'v' });
    await adminCall(tx, s.send, 'GET', '/users?user=x', 'tok-a');
    const marked = s.sent.find((one) => one.path === '/roles/add-member')!;
    assert.equal(marked.headers[TRANSACTION_HEADER], 'tx-1');
    const create = s.sent.find((one) => one.path === '/transactions')!;
    assert.deepEqual(create.body, { operation: 'addRoleMember', type: 'api' });
    assert.equal(create.token, 'tok-a', 'created with the token that makes the call');
    assert.deepEqual(s.sent.find((one) => one.path === '/config/set')!.headers, {});
    assert.deepEqual(s.sent.find((one) => one.path === '/users?user=x')!.headers, {});
    assert.equal(s.sent.filter((one) => one.path === '').length, 1, 'the index is read once');
    assert.ok(!s.logs.join('\n').includes('tx-1'), 'the identifier is never logged');
  });

  it('creates a fresh identifier for each marked call, with that call\'s own token', async () => {
    const s = stub();
    const tx = new AdminTransactions(s.send, (line) => s.logs.push(line));
    await adminCall(tx, s.send, 'POST', '/roles/add-member', 'tok-a', {});
    await adminCall(tx, s.send, 'POST', '/roles/add-member', 'tok-a', {});
    await adminCall(tx, s.send, 'POST', '/users/set-password', 'tok-b', {});
    const ids = s.sent.filter((one) => one.path !== '/transactions' && one.path !== '').map((one) => one.headers[TRANSACTION_HEADER]);
    assert.deepEqual(ids, ['tx-1', 'tx-2', 'tx-3']);
    const creates = s.sent.filter((one) => one.path === '/transactions');
    assert.deepEqual(creates.map((one) => one.token), ['tok-a', 'tok-a', 'tok-b']);
    assert.deepEqual(creates.map((one) => (one.body as { operation: string }).operation), ['addRoleMember', 'addRoleMember', 'setUserPassword']);
  });

  it('calls without the header when the create is refused (an older iya-sts) or throws', async () => {
    for (const create of [
      () => ({ status: 403, body: { ok: false, error: 'transaction_forbidden', errors: ['That operation cannot be started.'] } }),
      () => new Error('POST /admin-api/transactions answered 403'),
    ]) {
      const s = stub({ create });
      const tx = new AdminTransactions(s.send, (line) => s.logs.push(line));
      const answer = await adminCall(tx, s.send, 'POST', '/roles/add-member', 'tok-a', {});
      assert.equal(answer.status, 200);
      assert.deepEqual(s.sent.find((one) => one.path === '/roles/add-member')!.headers, {});
      assert.match(s.logs.join('\n'), /calling without one/);
    }
  });

  it('calls without the header when the index is unavailable', async () => {
    for (const index of [new Error('connect ECONNREFUSED'), { status: 404, body: {} }]) {
      const s = stub({ index });
      const tx = new AdminTransactions(s.send, (line) => s.logs.push(line));
      await adminCall(tx, s.send, 'POST', '/roles/add-member', 'tok-a', {});
      await adminCall(tx, s.send, 'POST', '/roles/add-member', 'tok-a', {});
      assert.deepEqual(s.sent.find((one) => one.path === '/roles/add-member')!.headers, {});
      assert.equal(s.sent.filter((one) => one.path === '/transactions').length, 0);
      assert.equal(s.sent.filter((one) => one.path === '').length, 1, 'an unavailable index is not asked again');
    }
  });

  it('fails with what to do when a call is refused with transaction_required', async () => {
    const refused = { status: 400, body: { error: 'transaction_required' } };
    assert.ok(transactionRequired(refused));
    const s = stub({ create: () => ({ status: 403, body: { error: 'transaction_forbidden' } }), call: () => refused });
    const tx = new AdminTransactions(s.send, () => {});
    await assert.rejects(adminCall(tx, s.send, 'POST', '/roles/add-member', 'tok-a', {}),
      (err: Error) => /rcbj\/iya-sts#2761/.test(err.message) && /transactions\.enforce/.test(err.message) && /warn/.test(err.message));
  });
});
