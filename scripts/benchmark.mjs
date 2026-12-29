import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import {
  evaluateAction, createLedger, generateSigningKeyPair, appendLedgerEntry, verifyLedger
} from '../core/aegis-engine.mjs';

const action = {
  type: 'checkout', pageOrigin: 'https://shop.northwind.example',
  targetUrl: 'https://shop.northwind.example/api/orders', target: 'button#complete-purchase',
  args: { amountUsd: 189 }, domText: 'Review your order. Standard shipping is included.'
};
const verdict = evaluateAction(action);
assert.equal(verdict.decision, 'ask');
for (let i = 0; i < 100; i++) evaluateAction(action);
const latencies = Array.from({ length: 1000 }, () => {
  const start = performance.now();
  evaluateAction(action);
  return performance.now() - start;
}).sort((a, b) => a - b);
const ledger = createLedger();
const keys = await generateSigningKeyPair();
const event = { ...verdict, origin: action.pageOrigin, url: action.targetUrl, action: action.type, target: action.target };
const start = performance.now();
for (let i = 0; i < 200; i++) await appendLedgerEntry(ledger, event, keys);
const signed = performance.now();
const check = await verifyLedger(ledger, keys.publicKeyJwk, { requireSignatures: true });
const verified = performance.now();
assert.ok(check.valid && check.signedCount === 200);
console.log(`Node ${process.version} | checkout x1000 | p50 ${latencies[499].toFixed(3)} ms | p95 ${latencies[949].toFixed(3)} ms`);
console.log(`200 entries | sign ${(signed - start).toFixed(1)} ms | verify ${(verified - signed).toFixed(1)} ms`);
