import { runtime, send, exportLedger } from './ui-messaging.js';

function setStatus(msg) {
  document.getElementById('statusMsg').textContent = msg;
}

function render(state) {
  const badge = document.getElementById('chainBadge');
  if (!state.ok || typeof state.verification?.valid !== 'boolean' ||
      !state.stats || !state.manifest || !Array.isArray(state.ledger)) {
    badge.textContent = 'UNAVAILABLE';
    badge.className = 'badge badge-err';
    setStatus(state.error || 'Unable to read local AegisWeb state.');
    return;
  }

  document.getElementById('capacityWarning').textContent = state.capacityWarning || '';
  document.getElementById('statTotal').textContent = String(state.stats.total);
  document.getElementById('statBlocked').textContent = String(state.stats.blocked);
  document.getElementById('statInjections').textContent = String(state.stats.injectionsBlocked);

  if (state.verification.valid) {
    badge.textContent = 'CHAIN VERIFIED';
    badge.className = 'badge badge-ok';
  } else {
    badge.textContent = 'TAMPER DETECTED';
    badge.className = 'badge badge-err';
  }

  const head = typeof state.verification.headHash === 'string' ? state.verification.headHash : '';
  document.getElementById('headHash').textContent = head ? `${head.slice(0, 10)}...` : 'genesis';

  document.querySelectorAll('.pill[data-mode]').forEach((btn) => {
    const selected = btn.dataset.mode === state.manifest.mode;
    btn.classList.toggle('active', selected);
    btn.setAttribute('aria-pressed', String(selected));
  });

  const list = document.getElementById('recentList');
  list.innerHTML = '';
  const items = state.ledger.slice(-6).reverse();
  if (items.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = 'No agent actions recorded yet.';
    list.appendChild(empty);
    return;
  }

  for (const item of items) {
    const card = document.createElement('div');
    card.className = 'entry';
    if (!item || typeof item !== 'object') {
      card.textContent = 'Invalid ledger entry.';
      list.appendChild(card);
      continue;
    }
    const top = document.createElement('div');
    top.className = 'entry-top';
    const act = document.createElement('span');
    act.textContent = `#${item.seq} ${item.action}`;
    const dec = document.createElement('span');
    dec.className = `decision ${item.decision}`;
    dec.textContent = item.decision;
    top.append(act, dec);
    const reason = document.createElement('div');
    reason.className = 'entry-reason';
    reason.textContent = item.reason;
    card.append(top, reason);
    list.appendChild(card);
  }
}

// GET_STATE already verifies the full local ledger. Keep mode changes and
// refreshes ordered, and render each result from a single verified snapshot.
async function refresh(mode = null, report = false) {
  const controls = document.querySelectorAll('.pill[data-mode], #btnVerify');
  controls.forEach((btn) => { btn.disabled = true; });
  try {
    if (mode) {
      const res = await send({ kind: 'AEGIS_SET_MODE', mode });
      if (!res.ok) return render(res);
    }
    const state = await send({ kind: 'AEGIS_GET_STATE' });
    if (mode) setStatus(`Mode switched to ${mode.toUpperCase()}.`);
    else if (report) setStatus(state.verification?.reason || '');
    render(state);
  } finally {
    controls.forEach((btn) => { btn.disabled = false; });
  }
}

document.querySelectorAll('.pill[data-mode]').forEach((btn) => {
  btn.addEventListener('click', () => refresh(btn.dataset.mode));
});

document.getElementById('btnVerify').addEventListener('click', () => refresh(null, true));

document.getElementById('btnExport').addEventListener('click', async () => {
  setStatus(await exportLedger());
});

document.getElementById('btnOptions').addEventListener('click', async () => {
  try {
    await runtime.openOptionsPage();
  } catch {
    setStatus('Unable to open the AegisWeb options page.');
  }
});

refresh();
