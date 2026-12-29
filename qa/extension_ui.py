"""Exercise MV3 UI pages with local, promise-only runtime doubles in Chromium."""

import functools
import http.server
import json
import threading
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

EXTENSION = Path(__file__).resolve().parents[1] / "extension"

RUNTIME = """
window.state = {
  ok: true, manifest: {mode: 'enforce'}, ledgerCount: 5000,
  verification: {valid: true, reason: 'Verified.', headHash: 'abcdef'},
  stats: {total: 5000, blocked: 8, injectionsBlocked: 2},
  ledger: [{seq: 4999, action: 'read', decision: 'allow', reason: 'x'.repeat(150)}],
  capacityWarning: 'Ledger full. Export and reset.'
};
window.hold = 'AEGIS_GET_STATE';
window.runtimeMock = {
  async sendMessage(msg) {
    if (arguments.length !== 1) throw Error('Unexpected callback');
    if (window.offline) throw Error('Disconnected');
    if (window.hold === msg.kind) {
      window.hold = null;
      await new Promise(resolve => { window.release = resolve; });
    }
    switch (msg.kind) {
      case 'AEGIS_GET_STATE': return state;
      case 'AEGIS_SET_MODE': state.manifest.mode = msg.mode; break;
      case 'AEGIS_CLEAR_LEDGER': state.ledgerCount = 0; state.capacityWarning = null; break;
      case 'AEGIS_SAVE_MANIFEST': state.manifest = msg.manifest; break;
      case 'AEGIS_RESET_MANIFEST': state.manifest = {mode:'enforce'}; break;
      case 'AEGIS_EXPORT_BUNDLE': return {ok: true, bundle: window.signedBundle};
      default: throw Error('Unexpected message');
    }
    return {ok: true, manifest: state.manifest};
  }
};
"""


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def check_layout(page):
    assert page.evaluate(r"""() => document.documentElement.scrollWidth <= innerWidth &&
        [...document.querySelectorAll('button, .pane, .badge, input, .recent-list')].every(el =>
            el.getBoundingClientRect().right <= innerWidth && el.scrollWidth <= el.clientWidth + 1) &&
        !/\p{Extended_Pictographic}/u.test(document.body.innerText)""")


def check_popup(page, base):
    page.goto(base + "popup.html")
    badge = page.locator("#chainBadge")
    expect(badge).to_have_text("CHECKING")
    page.evaluate("release()")
    expect(badge).to_have_text("CHAIN VERIFIED")
    expect(page.locator("#capacityWarning")).to_contain_text("Ledger full")
    check_layout(page)
    page.get_by_role("button", name="Strict").click()
    expect(page.locator('[data-mode="strict"]')).to_have_attribute("aria-pressed", "true")
    page.evaluate("window.offline = true")
    page.click("#btnVerify")
    expect(badge).to_have_text("UNAVAILABLE")
    expect(page.locator("#statusMsg")).to_have_text("Disconnected")
    page.evaluate("window.offline = false; state.verification = {valid:'invalid'}")
    page.click("#btnVerify")
    expect(badge).to_have_text("UNAVAILABLE")
    expect(page.locator("#statusMsg")).to_contain_text("Unable to read")
    page.evaluate("state.verification = {valid:false, reason:'Mismatch'}; state.ledger = [null]")
    page.click("#btnVerify")
    expect(badge).to_have_text("TAMPER DETECTED")
    expect(page.locator("#statusMsg")).to_have_text("Mismatch")
    expect(page.locator("#recentList")).to_contain_text("Invalid ledger entry")
    check_layout(page)


def check_options(page, base):
    page.goto(base + "options.html")
    editor = page.locator("#manifestEditor")
    msg = page.locator("#manifestMsg")
    draft = '{"mode":"audit"}'
    editor.fill(draft)
    page.evaluate("release()")
    expect(page.locator("#capacityWarning")).to_contain_text("Ledger full")
    expect(editor).to_have_value(draft)
    page.once("dialog", lambda d: d.dismiss())
    page.click("#btnClearLedger")
    assert page.evaluate("state.ledgerCount") == 5000
    page.once("dialog", lambda d: d.accept())
    page.click("#btnClearLedger")
    expect(page.locator("#verifyOutput")).to_contain_text('"localEntries": 0')
    expect(page.locator("#capacityWarning")).to_be_empty()
    expect(editor).to_have_value(draft)

    editor.fill("{")
    page.click("#btnSave")
    expect(msg).to_contain_text("JSON syntax error")
    editor.fill(draft)
    page.evaluate("window.offline = true")
    page.click("#btnSave")
    expect(msg).to_have_text("Disconnected")
    page.click("#btnExportLocal")
    expect(page.locator("#ledgerMsg")).to_have_text("Disconnected")
    page.evaluate("window.offline = false")
    page.click("#btnSave")
    expect(msg).to_contain_text("saved locally")
    assert page.evaluate("state.manifest.mode") == "audit"
    page.evaluate("window.hold = 'AEGIS_RESET_MANIFEST'")
    page.click("#btnReset")
    expect(page.locator("#btnSave")).to_be_disabled()
    editor.fill("newer draft")
    page.evaluate("release()")
    expect(msg).to_contain_text("remain unsaved")
    expect(editor).to_have_value("newer draft")

    page.evaluate("""async () => {
      const engine = await import('./core/aegis-engine.mjs');
      const keys = await engine.generateSigningKeyPair();
      window.signedBundle = await engine.exportSignedBundle([], {manifest: engine.DEFAULT_MANIFEST},
        {publicKeyJwk: keys.publicKeyJwk, privateKey: keys.keyPair.privateKey});
      const read = File.prototype.text;
      File.prototype.text = function () {
        if (this.name === 'slow.json') return new Promise(resolve => { window.finishRead = resolve; });
        return read.call(this);
      };
    }""")
    with page.expect_download() as download:
        page.click("#btnExportLocal")
    bundle = download.value.path().read_bytes()
    assert json.loads(bundle)["entryCount"] == 0
    files = page.get_by_label("Verify audit bundle JSON")
    status = page.locator("#bundleMsg")
    files.set_input_files({"name": "bad.json", "mimeType": "application/json", "buffer": b"{"})
    expect(status).to_have_text("ERROR")
    files.set_input_files({"name": "empty.json", "mimeType": "application/json", "buffer": b"{}"})
    expect(status).to_have_text("VERIFICATION FAILED")
    files.set_input_files({"name": "slow.json", "mimeType": "application/json", "buffer": b"{}"})
    expect(status).to_have_text("VERIFYING")
    files.set_input_files({"name": "ok.json", "mimeType": "application/json", "buffer": bundle})
    expect(status).to_have_text("VERIFIED")
    page.evaluate("finishRead('{')")
    expect(status).to_have_text("VERIFIED")
    expect(page.locator("#verifyOutput")).to_contain_text("self_signed_unpinned")
    check_layout(page)
    page.set_viewport_size({"width": 1120, "height": 800})
    check_layout(page)


def run_qa():
    errors = []
    handler = functools.partial(QuietHandler, directory=str(EXTENSION))
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server, sync_playwright() as p:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_port}/"
        browser = p.chromium.launch()
        try:
            for api in ("browser", "chrome", None):
                page = browser.new_page(viewport={"width": 320, "height": 640})
                page.on("pageerror", lambda exc: errors.append(str(exc)))
                page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
                if api:
                    page.add_init_script(RUNTIME + f"globalThis.{api} = {{runtime: runtimeMock}};")
                    check_popup(page, base)
                    check_options(page, base)
                else:
                    page.goto(base + "popup.html")
                    expect(page.locator("#chainBadge")).to_have_text("UNAVAILABLE")
                    page.goto(base + "options.html")
                    expect(page.locator("#manifestMsg")).to_contain_text("unavailable")
                    check_layout(page)
                page.close()
            assert not errors, errors
        finally:
            browser.close()
            server.shutdown()
    print("EXTENSION_UI_PASS (Chromium, 320px, browser/chrome promise mocks and offline)")


if __name__ == "__main__":
    run_qa()
