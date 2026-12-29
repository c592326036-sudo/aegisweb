// Both Firefox and Chromium MV3 expose a promise-based runtime.
export const runtime = globalThis.browser?.runtime ?? globalThis.chrome?.runtime;

export async function send(message) {
  try {
    const response = await runtime?.sendMessage(message);
    if (typeof response?.ok === 'boolean') return response;
    return { ok: false, error: 'AegisWeb background service unavailable.' };
  } catch (err) {
    return { ok: false, error: err?.message || 'AegisWeb request failed.' };
  }
}

export async function exportLedger() {
  const res = await send({ kind: 'AEGIS_EXPORT_BUNDLE' });
  if (!res.ok || !res.bundle?.bundleSignature) return res.error || 'Export failed.';
  try {
    const blob = new Blob([JSON.stringify(res.bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegisweb-audit-${new Date().toISOString().replace(/[:.]/g, '-')}.json`;
    a.click();
    return `Signed bundle prepared (${res.bundle.entryCount} entries).`;
  } catch {
    return 'Unable to prepare the JSON download.';
  }
}
