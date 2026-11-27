// Tests for the vulnerable fixture vault. These tests describe CORRECT
// behavior, so they FAIL against the buggy implementation — which is the
// point: Sentinel's test runner must report the failures.

import test from 'node:test';
import assert from 'node:assert/strict';
import { Vault } from '../src/vault.js';

test('deposit increases the balance', () => {
  const v = new Vault();
  v.deposit('alice', 100);
  assert.equal(v.balanceOf('alice'), 100);
});

test('withdraw updates the balance before the receiver callback runs', async () => {
  const v = new Vault();
  v.deposit('alice', 100);
  let balanceSeenInsideCallback = null;
  await v.withdraw('alice', 50, async () => {
    balanceSeenInsideCallback = v.balanceOf('alice');
  });
  // Correct behavior: the balance must already be reduced when the
  // callback runs (checks-effects-interactions). Buggy code still shows 100.
  assert.equal(balanceSeenInsideCallback, 50);
  assert.equal(v.balanceOf('alice'), 50);
});

test('a re-entrant withdraw cannot drain more than the balance', async () => {
  const v = new Vault();
  v.deposit('alice', 100);
  let reentered = false;
  await v.withdraw('alice', 60, async () => {
    if (!reentered) {
      reentered = true;
      // A second withdraw of 60 must fail: only 40 should remain.
      await assert.rejects(v.withdraw('alice', 60, null), /insufficient balance/);
    }
  });
  assert.equal(v.balanceOf('alice'), 40);
});

test('setFee rejects callers who are not the owner', () => {
  const v = new Vault();
  // The fixture has no access control, so this must throw once fixed.
  assert.throws(() => v.setFee(99), /only owner|not authorized|access/i);
});

test('notifyExternal surfaces a failed external call', async () => {
  const v = new Vault();
  // A local endpoint that answers 500. The buggy code ignores the response
  // status, so the call "succeeds" even though the notification failed.
  const http = await import('node:http');
  const server = http.createServer((_req, res) => { res.writeHead(500); res.end('error'); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    await assert.rejects(
      v.notifyExternal(`http://127.0.0.1:${port}/notify`, { ping: true }),
      /not ok|500|failed/i,
    );
  } finally {
    server.close();
  }
});
