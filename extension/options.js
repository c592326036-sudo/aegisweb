import { verifyAuditBundle } from './core/aegis-engine.mjs';
import { send, exportLedger } from './ui-messaging.js';

const editor = document.getElementById('manifestEditor');
const manifestMsg = document.getElementById('manifestMsg');
const save = document.getElementById('btnSave');
const reset = document.getElementById('btnReset');
const clear = document.getElementById('btnClearLedger');
const ledgerMsg = document.getElementById('ledgerMsg');
const out = document.getElementById('verifyOutput');
const fileInput = document.getElementById('bundleFile');
let editVersion = 0;
let fileVersion = 0;

editor.addEventListener('input', () => {
  editVersion++;
  manifestMsg.textContent = 'Unsaved changes.';
});

async function loadState(initial = false) {
  const res = await send({ kind: 'AEGIS_GET_STATE' });
  if (!res.ok || !res.manifest || typeof res.verification?.valid !== 'boolean') {
    const message = res.error || 'Unable to load local AegisWeb state.';
    if (initial && !editVersion) manifestMsg.textContent = message;
    if (!fileInput.files.length) out.textContent = message;
    return;
  }
  // Neither a slow initial response nor a ledger refresh should undo edits.
  if (initial && !editVersion) editor.value = JSON.stringify(res.manifest, null, 2);
  document.getElementById('capacityWarning').textContent = res.capacityWarning || '';
  if (!fileInput.files.length) {
    out.textContent = JSON.stringify({ localEntries: res.ledgerCount, verification: res.verification }, null, 2);
  }
}

async function updateManifest(resetPolicy) {
  const message = { kind: resetPolicy ? 'AEGIS_RESET_MANIFEST' : 'AEGIS_SAVE_MANIFEST' };
  if (!resetPolicy) {
    try {
      message.manifest = JSON.parse(editor.value);
    } catch (err) {
      manifestMsg.textContent = `JSON syntax error: ${err.message}`;
      return;
    }
  }
  const version = editVersion;
  save.disabled = reset.disabled = true;
  const res = await send(message);
  save.disabled = reset.disabled = false;
  if (!res.ok || (resetPolicy && !res.manifest)) {
    const errors = Array.isArray(res.errors) && res.errors.join(' ');
    manifestMsg.textContent = errors || res.error || 'Unable to update manifest.';
    return;
  }
  if (version !== editVersion) {
    manifestMsg.textContent = 'Local policy updated. Newer edits remain unsaved.';
    return;
  }
  if (resetPolicy) editor.value = JSON.stringify(res.manifest, null, 2);
  manifestMsg.textContent = resetPolicy
    ? 'Reset to default zero-trust policy.'
    : 'Manifest validated & saved locally.';
}

save.addEventListener('click', () => updateManifest(false));
reset.addEventListener('click', () => updateManifest(true));

fileInput.addEventListener('change', async () => {
  const version = ++fileVersion;
  const file = fileInput.files[0];
  const status = document.getElementById('bundleMsg');
  status.textContent = file ? 'VERIFYING' : '';
  out.textContent = '';
  if (!file) return;
  try {
    const bundle = JSON.parse(await file.text());
    if (version !== fileVersion) return;
    const result = await verifyAuditBundle(bundle);
    if (version !== fileVersion) return;
    status.textContent = result.valid ? 'VERIFIED' : 'VERIFICATION FAILED';
    out.textContent = JSON.stringify(result, null, 2);
  } catch (err) {
    if (version !== fileVersion) return;
    status.textContent = 'ERROR';
    out.textContent = `Could not verify audit bundle: ${err.message}`;
  }
});

document.getElementById('btnExportLocal').addEventListener('click', async () => {
  ledgerMsg.textContent = await exportLedger();
});

clear.addEventListener('click', async () => {
  if (!confirm('Clear all local ledger entries? Export first to keep a signed copy.')) return;
  clear.disabled = true;
  const res = await send({ kind: 'AEGIS_CLEAR_LEDGER' });
  ledgerMsg.textContent = res.ok ? 'Local ledger cleared.' : res.error || 'Unable to clear local ledger.';
  if (res.ok) await loadState();
  clear.disabled = false;
});

save.disabled = reset.disabled = clear.disabled = true;
loadState(true).finally(() => { save.disabled = reset.disabled = clear.disabled = false; });
