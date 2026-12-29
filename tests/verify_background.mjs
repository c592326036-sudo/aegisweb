import assert from 'node:assert/strict';
import { DEFAULT_MANIFEST, verifyAuditBundle } from '../core/aegis-engine.mjs';

// MV3 storage returns copies. Keep the actual worker, message routing, signer
// and verifier in the loop and replace only the browser APIs.
async function startWorker() {
  const data = {};
  let installed, receive, failWrite = false;
  globalThis.browser = {
    runtime: {
      onInstalled: { addListener(fn) { installed = fn; } },
      onMessage: { addListener(fn) { receive = fn; } }
    },
    storage: { local: {
      async get(keys) {
        return structuredClone(Object.fromEntries([keys].flat().map((key) => [key, data[key]])));
      },
      async set(update) {
        if (failWrite) {
          failWrite = false;
          throw new Error('Storage unavailable');
        }
        Object.assign(data, structuredClone(update));
      }
    } }
  };
  try {
    await import('../extension/background.js');
  } finally {
    delete globalThis.browser;
  }
  const send = (kind, fields = {}, sender = { origin: 'https://shop.northwind.example' }) =>
    new Promise((resolve) => {
      assert.equal(receive({ kind: 'AEGIS_' + kind, ...fields }, sender, resolve), true);
    });
  return { data, installed, send, failNextWrite() { failWrite = true; } };
}

export async function testBackground(test) {
  const { data, installed, send, failNextWrite } = await startWorker();
  const read = (target) => send('EVALUATE_ACTION', { payload: { type: 'read', target } });
  const checkout = { type: 'checkout', args: { amountUsd: 189 } };
  const ledgerKey = 'aegisweb_ledger_v1';

  await test('Worker cold start and concurrent evaluation preserve one signing identity and ordered receipts', async () => {
    installed();
    const events = await Promise.all(Array.from({ length: 10 }, (_, n) => read('row-' + n)));
    assert.deepEqual(events.map((e) => e.entry.seq), Array.from({ length: 10 }, (_, i) => i));
    const state = await send('GET_STATE');
    assert.equal(state.stats.allowed, 10);
    assert.equal(state.verification.valid, true);
    assert.equal(state.verification.signatureStatus, 'verified');
    const { bundle } = await send('EXPORT_BUNDLE');
    assert.equal((await verifyAuditBundle(bundle)).valid, true);
    assert.deepEqual(bundle.publicKeyJwk, state.publicKeyJwk);
  });

  await test('Clear and snapshot have defined order relative to pending writes', async () => {
    const [, before, clear, after, last] = await Promise.all([
      read('before'), send('GET_STATE'), send('CLEAR_LEDGER'), send('GET_STATE'), read('after')
    ]);
    assert.equal(before.ledger.at(-1).target, 'before');
    assert.equal(clear.ok, true);
    assert.equal(after.ledgerCount, 0);
    assert.equal(last.entry.seq, 0);
    assert.equal((await send('GET_STATE')).ledgerCount, 1);
  });

  await test('Worker uses the browser origin and handles invalid messages, approvals and policy changes', async () => {
    assert.equal((await send('EVALUATE_ACTION', { payload: null })).ok, false);
    assert.equal((await send('SET_MODE', { mode: 'invalid' })).ok, false);
    const result = await send('EVALUATE_ACTION', { payload: { ...checkout, pageOrigin: 'https://other.example' } });
    assert.equal(result.verdict.decision, 'ask');
    assert.equal(result.entry, undefined);
    const approve = (approved) => send('RECORD_APPROVAL', { payload: checkout, approved });
    assert.equal((await approve('false')).ok, false);
    const deny = await approve(false);
    assert.equal(deny.entry.decision, 'block');
    assert.equal(deny.entry.origin, 'https://shop.northwind.example');
    assert.equal((await approve(true)).entry.decision, 'allow');
    await send('SAVE_MANIFEST', { manifest: { ...DEFAULT_MANIFEST, spendLimitUsd: 100 } });
    const stale = await approve(true);
    assert.equal(stale.ok, false);
    assert.equal(stale.verdict.decision, 'block');
    assert.equal((await send('GET_STATE')).ledgerCount, 3);
    await send('RESET_MANIFEST');
    const fromUrl = await send('EVALUATE_ACTION', { payload: { type: 'read' } }, { url: 'https://store.example/cart' });
    assert.equal(fromUrl.entry.origin, 'https://store.example');
    const opaque = await send('EVALUATE_ACTION', { payload: { type: 'read', pageOrigin: 'https://store.example' } }, { origin: 'null' });
    assert.equal(opaque.verdict.decision, 'block');
  });

  await test('A failed write does not poison the queue or return an approval receipt', async () => {
    const state = await send('GET_STATE');
    failNextWrite();
    const failed = await send('RECORD_APPROVAL', { payload: checkout, approved: true });
    assert.equal(failed.ok, false);
    assert.match(failed.error, /Storage unavailable/);
    assert.equal(failed.entry, undefined);
    assert.equal((await read('recovered')).entry.seq, state.ledgerCount);
    assert.equal((await send('VERIFY_LEDGER')).verification.valid, true);
  });

  await test('Worker reports damaged storage and full capacity without replacing saved entries', async () => {
    const saved = data[ledgerKey];
    try {
      data[ledgerKey] = [null];
      assert.equal((await send('GET_STATE')).verification.valid, false);
      data[ledgerKey] = 'unreadable';
      assert.equal((await read('not-saved')).ok, false);
      assert.equal(data[ledgerKey], 'unreadable');
      data[ledgerKey] = Array(5000).fill(null);
      const full = await read('over-capacity');
      assert.equal(full.ok, false);
      assert.match(full.capacityWarning, /5,000/);
      assert.equal((await send('GET_STATE')).capacityWarning, full.capacityWarning);
      assert.equal(data[ledgerKey].length, 5000);
    } finally {
      data[ledgerKey] = saved;
    }
  });
}
