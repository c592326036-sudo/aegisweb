/**
 * AegisWeb MV3 Background Service Worker
 * Authoritative local-only policy evaluator, ECDSA P-256 signer, and
 * append-only SHA-256 hash-chained audit ledger.
 * Zero cloud calls, zero telemetry.
 */

import {
  DEFAULT_MANIFEST,
  cloneJson,
  evaluateAction,
  appendLedgerEntry,
  verifyLedger,
  exportSignedBundle,
  generateSigningKeyPair,
  importSigningKeyPair,
  validateManifest
} from './core/aegis-engine.mjs';

const api = typeof browser !== 'undefined' ? browser : chrome;

const STORAGE_KEYS = {
  MANIFEST: 'aegisweb_manifest_v1',
  LEDGER: 'aegisweb_ledger_v1',
  KEYS: 'aegisweb_signing_keys_v1',
  STATS: 'aegisweb_stats_v1'
};

const MAX_LEDGER_ENTRIES = 5000;
const CAPACITY_WARNING = 'Audit ledger reached 5,000 entries. Export a signed bundle and reset to continue.';

async function storageSet(obj) {
  await api.storage.local.set(obj);
}

async function ensureState() {
  const { MANIFEST, LEDGER, KEYS } = STORAGE_KEYS;
  const state = await api.storage.local.get([MANIFEST, LEDGER, KEYS]);
  const defaults = {};
  if (state[MANIFEST] === undefined) defaults[MANIFEST] = cloneJson(DEFAULT_MANIFEST);
  else if (!validateManifest(state[MANIFEST]).valid) throw new Error('Stored manifest is invalid. Edit or reset it in Options.');
  if (state[LEDGER] === undefined) defaults[LEDGER] = [];
  else if (!Array.isArray(state[LEDGER])) throw new Error('Stored ledger is unreadable. No data was changed.');
  if (state[KEYS] === undefined && !state[LEDGER]?.length) {
    const { publicKeyJwk, privateKeyJwk } = await generateSigningKeyPair();
    defaults[KEYS] = { publicKeyJwk, privateKeyJwk };
  } else if (!state[KEYS]?.publicKeyJwk || !state[KEYS]?.privateKeyJwk) {
    throw new Error('Signing keys are missing or incomplete. No data was changed.');
  }
  if (Object.keys(defaults).length) await storageSet(defaults);
  return {
    manifest: state[MANIFEST] ?? defaults[MANIFEST],
    ledger: state[LEDGER] ?? defaults[LEDGER],
    storedKeys: state[KEYS] ?? defaults[KEYS]
  };
}

async function recordDecision({ ledger, storedKeys }, actionPayload, verdict, approval = null) {
  const { privateKey } = await importSigningKeyPair(
    storedKeys.publicKeyJwk,
    storedKeys.privateKeyJwk
  );

  const entry = await appendLedgerEntry(
    ledger,
    {
      sessionId: actionPayload.sessionId || 'browser-ext',
      agentId: actionPayload.agentId || 'dom-observer',
      origin: actionPayload.pageOrigin || actionPayload.origin || '',
      url: actionPayload.targetUrl || actionPayload.url || actionPayload.args?.url || '',
      action: actionPayload.type || actionPayload.action || 'unknown',
      target: actionPayload.target || actionPayload.selector || '',
      decision: approval ? (approval.approved ? 'allow' : 'block') : verdict.decision,
      wouldDecision: verdict.wouldDecision,
      riskScore: verdict.riskScore,
      matchedRuleId: verdict.matchedRuleId,
      reason: approval
        ? `${verdict.reason} Human decision: ${approval.approved ? 'APPROVED' : 'DENIED'}.`
        : verdict.reason,
      approval,
      redactedArgs: verdict.redactedArgs,
      injectionFindings: verdict.injectionFindings
    },
    { privateKey }
  );

  const stats = computeStats(ledger);
  await storageSet({
    [STORAGE_KEYS.LEDGER]: ledger,
    [STORAGE_KEYS.STATS]: stats
  });
  return { entry, stats };
}

function computeStats(ledger) {
  const stats = {
    total: ledger.length,
    allowed: 0,
    asked: 0,
    blocked: 0,
    injectionsBlocked: 0
  };
  for (const e of ledger) {
    if (!e || typeof e !== 'object') continue;
    if (e.decision === 'allow') stats.allowed += 1;
    else if (e.decision === 'block') stats.blocked += 1;
    else stats.asked += 1;
    if (e.matchedRuleId === 'builtin-prompt-injection-guard' && e.decision === 'block') {
      stats.injectionsBlocked += 1;
    }
  }
  return stats;
}

// Serialize initialization, policy changes and ledger writes in arrival order.
// Read-only operations queue just the storage snapshot, then verify it independently.
let writeChain = Promise.resolve();
function enqueueWrite(task) {
  const next = writeChain.then(task);
  writeChain = next.then(() => {}, () => {});
  return next;
}

api.runtime.onInstalled.addListener(() => {
  enqueueWrite(ensureState).catch(() => {});
});

function resolveSenderOrigin(sender) {
  if (sender && typeof sender.origin === 'string' && sender.origin) {
    return sender.origin;
  }
  const rawUrl = (sender && sender.url) || (sender && sender.tab && sender.tab.url) || '';
  if (rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      if (parsed.origin && parsed.origin !== 'null') return parsed.origin;
    } catch {
      // fall through
    }
  }
  return 'null';
}

api.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const handler = async () => {
    if (!message || typeof message.kind !== 'string') {
      return { ok: false, error: 'Malformed message.' };
    }

    switch (message.kind) {
      case 'AEGIS_EVALUATE_ACTION':
      case 'AEGIS_RECORD_APPROVAL': {
        const reviewing = message.kind === 'AEGIS_RECORD_APPROVAL';
        if (!message.payload || typeof message.payload !== 'object' || Array.isArray(message.payload) ||
            (reviewing && typeof message.approved !== 'boolean')) {
          return { ok: false, error: 'Malformed action or approval.' };
        }
        const state = await ensureState();
        if (state.ledger.length >= MAX_LEDGER_ENTRIES) {
          return { ok: false, error: CAPACITY_WARNING, capacityWarning: CAPACITY_WARNING };
        }
        const payload = { ...message.payload, pageOrigin: resolveSenderOrigin(sender) };
        const verdict = evaluateAction(payload, state.manifest);
        if (reviewing && verdict.decision !== 'ask') {
          return { ok: false, verdict, error: 'Action no longer requires approval. Re-evaluate it.' };
        }
        if (!reviewing && verdict.decision === 'ask' && !message.recordAsk) return { ok: true, verdict };
        const approval = reviewing ? {
          approved: message.approved,
          reviewer: 'human-operator',
          decidedAt: new Date().toISOString()
        } : null;
        const saved = await recordDecision(state, payload, verdict, approval);
        return { ok: true, verdict, entry: saved.entry, stats: saved.stats };
      }

      case 'AEGIS_GET_STATE': {
        const { manifest, ledger, storedKeys } = await enqueueWrite(ensureState);
        const verification = await verifyLedger(ledger, storedKeys.publicKeyJwk, { requireSignatures: true });
        return {
          ok: true,
          manifest,
          ledger: ledger.slice(-200),
          ledgerCount: ledger.length,
          capacityWarning: ledger.length >= MAX_LEDGER_ENTRIES ? CAPACITY_WARNING : null,
          stats: computeStats(ledger),
          verification,
          publicKeyJwk: storedKeys.publicKeyJwk
        };
      }

      case 'AEGIS_SET_MODE': {
        const { manifest } = await ensureState();
        if (!['enforce', 'strict', 'audit'].includes(message.mode)) {
          return { ok: false, error: 'Invalid firewall mode.' };
        }
        manifest.mode = message.mode;
        await storageSet({ [STORAGE_KEYS.MANIFEST]: manifest });
        return { ok: true, manifest };
      }

      case 'AEGIS_SAVE_MANIFEST': {
        const result = validateManifest(message.manifest);
        if (!result.valid) {
          return { ok: false, errors: result.errors };
        }
        await storageSet({ [STORAGE_KEYS.MANIFEST]: result.manifest });
        return { ok: true, manifest: result.manifest };
      }

      case 'AEGIS_RESET_MANIFEST': {
        const fresh = cloneJson(DEFAULT_MANIFEST);
        await storageSet({ [STORAGE_KEYS.MANIFEST]: fresh });
        return { ok: true, manifest: fresh };
      }

      case 'AEGIS_VERIFY_LEDGER': {
        const { ledger, storedKeys } = await enqueueWrite(ensureState);
        const verification = await verifyLedger(ledger, storedKeys.publicKeyJwk, { requireSignatures: true });
        return { ok: true, verification };
      }

      case 'AEGIS_EXPORT_BUNDLE': {
        const { manifest, ledger, storedKeys } = await enqueueWrite(ensureState);
        const keyPair = await importSigningKeyPair(
          storedKeys.publicKeyJwk,
          storedKeys.privateKeyJwk
        );
        const bundle = await exportSignedBundle(
          ledger,
          { manifest },
          {
            publicKeyJwk: storedKeys.publicKeyJwk,
            privateKey: keyPair.privateKey
          }
        );
        return { ok: true, bundle };
      }

      case 'AEGIS_CLEAR_LEDGER': {
        await storageSet({
          [STORAGE_KEYS.LEDGER]: [],
          [STORAGE_KEYS.STATS]: computeStats([])
        });
        return { ok: true };
      }

      default:
        return { ok: false, error: `Unknown message kind: ${message.kind}` };
    }
  };

  const readOnly = ['AEGIS_GET_STATE', 'AEGIS_VERIFY_LEDGER', 'AEGIS_EXPORT_BUNDLE'].includes(message?.kind);
  (readOnly ? handler() : enqueueWrite(handler))
    .then(sendResponse)
    .catch((err) => sendResponse({ ok: false, error: String(err && err.message ? err.message : err) }));

  return true;
});
