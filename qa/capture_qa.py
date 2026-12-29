"""Playwright end-to-end QA & Cinema V5 visual verification for AegisWeb demo."""

import functools
import http.server
import json
import os
import threading
from pathlib import Path
from urllib.parse import urljoin
from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
QA_DIR = Path(os.environ.get("AEGIS_QA_DIR", ROOT / "qa"))


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass


def start_server():
    handler = functools.partial(QuietHandler, directory=str(ROOT))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, port


def download_bundle(page, selector, count):
    with page.expect_download() as download:
        page.click(selector)
    data = json.loads(download.value.path().read_bytes())
    assert data["entryCount"] == len(data["entries"]) == count
    assert data["bundleSignature"] and all(e["signature"] for e in data["entries"])
    return data


def verify_file(page, content, expected):
    with page.expect_file_chooser() as picker:
        page.click("#btnImportBundle")
    picker.value.set_files({"name": "audit.json", "mimeType": "application/json", "buffer": content})
    expect(page.locator("#verifyBannerTitle")).to_contain_text(expected)


def check_signing_recovery(ctx, url, errors):
    page = ctx.new_page()
    page.on("pageerror", lambda e: errors.append(f"PAGEERROR(recovery): {e}"))
    page.add_init_script("""
      const generateKey = crypto.subtle.generateKey.bind(crypto.subtle);
      crypto.subtle.generateKey = async () => {
        crypto.subtle.generateKey = generateKey;
        throw Error('Signing unavailable');
      };
    """)
    page.goto(url)
    expect(page.locator("#kpiChain")).to_have_text("ERROR")
    expect(page.locator("#btnQuickExport")).to_be_disabled()
    expect(page.locator("#btnRunAgent")).to_be_disabled()
    page.click("#btnResetDemo")
    expect(page.locator("#kpiChain")).to_have_text("VERIFIED")
    expect(page.locator("#btnRunAgent")).to_be_enabled()
    page.evaluate("""() => {
      const sign = crypto.subtle.sign.bind(crypto.subtle);
      crypto.subtle.sign = async () => {
        crypto.subtle.sign = sign;
        throw Error('Signing failed');
      };
    }""")
    page.click("#btnRunAgent")
    expect(page.locator("#agentStatus")).to_have_text("ERROR")
    expect(page.locator("#btnQuickExport")).to_be_disabled()
    expect(page.locator("#btnResetDemo")).to_be_enabled()
    page.click("#btnResetDemo")
    expect(page.locator("#kpiChain")).to_have_text("VERIFIED")
    page.close()


def run_qa():
    QA_DIR.mkdir(parents=True, exist_ok=True)
    httpd, port = start_server()
    url = f"http://127.0.0.1:{port}/demo/index.html"
    errors = []

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()

            # 1. Desktop 1440x900
            ctx_d = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
            page = ctx_d.new_page()
            page.on("pageerror", lambda e: errors.append(f"PAGEERROR(desktop): {e}"))
            page.on(
                "console",
                lambda m: errors.append(f"CONSOLE_{m.type.upper()}(desktop): {m.text}")
                if m.type == "error"
                else None,
            )
            page.goto(url, wait_until="networkidle")
            expect(page.locator("#kpiChain")).to_have_text("VERIFIED")

            # Check initial state & zero horizontal overflow
            metrics_d = page.evaluate(
                """() => ({
                    scrollW: document.documentElement.scrollWidth,
                    innerW: window.innerWidth,
                    kpiGuarded: document.getElementById('kpiGuarded')?.textContent,
                    kpiBlocked: document.getElementById('kpiBlocked')?.textContent,
                    kpiChain: document.getElementById('kpiChain')?.textContent,
                    imgLoaded: document.querySelector('.cosmos-img')?.complete && document.querySelector('.cosmos-img')?.naturalWidth > 0,
                    emojiHit: /\\p{Extended_Pictographic}/u.test(document.body.innerText)
                })"""
            )
            assert metrics_d["scrollW"] <= metrics_d["innerW"], f"Desktop horizontal overflow: {metrics_d}"
            assert metrics_d["imgLoaded"], "Cosmos backdrop image failed to load!"
            assert not metrics_d["emojiHit"], "Emoji detected in rendered desktop DOM!"
            assert metrics_d["kpiChain"] == "VERIFIED", f"Unexpected chain state: {metrics_d}"

            # Capture primary Cinema V5 desktop screenshot
            page.screenshot(path=str(QA_DIR / "aegisweb_1440.jpg"), type="jpeg", quality=92, full_page=True)

            # Interactive smoke test: Reveal traps, Run Agent, Approve Checkout modal, Tamper & Verify Ledger!
            trap = page.locator(".scenario-view.active .trap-code")
            expect(trap).to_have_css("filter", "blur(2.6px)")
            expect(trap).to_have_attribute("aria-hidden", "true")
            page.click("#btnToggleXray")
            expect(trap).to_have_css("filter", "blur(0px)")
            expect(trap).to_have_attribute("aria-hidden", "false")
            expect(page.locator("#btnToggleXray")).to_have_attribute("aria-pressed", "true")
            assert page.locator(".trap-surface.revealed").count() == 3

            page.click("#btnRunAgent")
            for selector in ("#btnRunAgent", "#btnQuickExport", "#btnResetDemo", "#btnSimulateTamper",
                             "[data-scenario=inbox]", "[data-mode=audit]", "#btnApplyManifest"):
                expect(page.locator(selector)).to_be_disabled()
            page.wait_for_selector("#approvalModal:not(.hidden)", timeout=10000)
            modal_action = page.locator("#modalAction").text_content()
            assert modal_action == "CHECKOUT", f"Expected CHECKOUT modal, got {modal_action}"
            expect(page.locator("#btnDenyAction")).to_be_focused()
            page.keyboard.press("Tab")
            expect(page.locator("#btnApproveAction")).to_be_focused()
            page.keyboard.press("Enter")

            page.wait_for_function("() => document.getElementById('agentStatus').textContent === 'COMPLETED'", timeout=6000)
            assert page.locator("#kpiGuarded").text_content() == "5"
            assert page.locator("#kpiBlocked").text_content() == "2"

            # Verify Ledger Tab + Simulate Tamper + Restore
            page.locator("[data-tab=trace]").press("End")
            expect(page.get_by_role("tabpanel", name="Audit Ledger")).to_be_visible()
            expect(page.locator("#bundleVerifyInput")).to_be_hidden()
            page.click("#btnSimulateTamper")
            expect(page.locator("#kpiChain")).to_have_text("TAMPERED")
            page.click("#btnRestoreLedger")
            expect(page.locator("#kpiChain")).to_have_text("VERIFIED")
            bundle = download_bundle(page, "#btnExportBundle", 5)
            verify_file(page, json.dumps(bundle).encode(), "OFFLINE BUNDLE VERIFIED")
            assert bundle["entries"][-1]["approval"]["approved"] is True
            assert "4242-4242-4242-4242" not in json.dumps(bundle)
            bundle["entries"][1]["reason"] = "edited"
            verify_file(page, json.dumps(bundle).encode(), "REJECTED AT SEQ #1")
            verify_file(page, b"{", "INVALID JSON")
            expect(page.locator("#kpiChain")).to_have_text("VERIFIED")

            # Test switching to Inbox & Admin scenarios + checking manifest/well-known links respond 200
            page.locator("[data-scenario=ecommerce]").press("ArrowRight")
            expect(page.locator("[data-scenario=inbox]")).to_be_focused()
            page.locator("[data-tab=ledger]").press("ArrowLeft")
            page.locator("summary").click()
            editor = page.locator("#manifestJsonEditor")
            manifest = json.loads(editor.input_value())
            editor.fill("{")
            page.click("#btnApplyManifest")
            expect(page.locator("#manifestFeedback")).to_contain_text("Syntax error")
            manifest.update(mode="audit", id="new-policy", spendLimitUsd=0)
            editor.fill(json.dumps(manifest))
            page.click("#btnApplyManifest")
            expect(page.locator("[data-mode=audit]")).to_have_attribute("aria-pressed", "true")
            expect(page.locator("#spendLimitSlider")).to_have_value("0")
            assert download_bundle(page, "#btnQuickExport", 5)["manifestId"] == bundle["manifestId"]
            page.click("#btnRunAgent")
            expect(page.locator("#agentStatus")).to_have_text("COMPLETED", timeout=8000)
            expect(page.locator("#kpiGated")).to_have_text("0")
            expect(page.locator("#kpiBlocked")).to_have_text("0")
            expect(page.locator("#trapSummary")).to_contain_text("allowed")
            assert download_bundle(page, "#btnQuickExport", 4)["manifestId"] == "new-policy"
            page.click("#btnResetDemo")
            expect(page.locator("#agentStatus")).to_have_text("BASELINE")
            expect(page.locator("#btnToggleXray")).to_have_attribute("aria-pressed", "false")
            expect(trap).to_have_css("filter", "blur(2.6px)")

            for sub in ("agent-manifest.json", ".well-known/aegis-policy.json", ".well-known/agent-manifest.json", "schemas/capability-manifest.schema.json"):
                resp = page.request.get(f"http://127.0.0.1:{port}/demo/{sub}")
                assert resp.status == 200, f"Expected 200 for {sub}, got {resp.status}"
                if sub.endswith("agent-manifest.json"):
                    assert urljoin(resp.url, resp.json()["policyManifest"]) == urljoin(url, ".well-known/aegis-policy.json")

            check_signing_recovery(ctx_d, url, errors)
            ctx_d.close()

            # 2. Mobile 375x812
            ctx_m = browser.new_context(viewport={"width": 375, "height": 812}, device_scale_factor=2)
            mpage = ctx_m.new_page()
            mpage.on("pageerror", lambda e: errors.append(f"PAGEERROR(mobile): {e}"))
            mpage.on(
                "console",
                lambda m: errors.append(f"CONSOLE_{m.type.upper()}(mobile): {m.text}")
                if m.type == "error"
                else None,
            )
            mpage.goto(url, wait_until="networkidle")
            expect(mpage.locator("#kpiChain")).to_have_text("VERIFIED")

            metrics_m = mpage.evaluate(
                """() => ({
                    scrollW: document.documentElement.scrollWidth,
                    innerW: window.innerWidth,
                    maxPaneRight: Math.max(...Array.from(document.querySelectorAll('.glass-pane')).map(el => Math.round(el.getBoundingClientRect().right))),
                    kpiChain: document.getElementById('kpiChain')?.textContent,
                    emojiHit: /\\p{Extended_Pictographic}/u.test(document.body.innerText)
                })"""
            )
            assert metrics_m["scrollW"] <= metrics_m["innerW"], f"Mobile horizontal overflow: {metrics_m}"
            assert metrics_m["maxPaneRight"] <= metrics_m["innerW"], f"Mobile pane right clipped: {metrics_m}"
            assert not metrics_m["emojiHit"], "Emoji detected in rendered mobile DOM!"
            assert metrics_m["kpiChain"] == "VERIFIED"

            mpage.screenshot(path=str(QA_DIR / "aegisweb_375.jpg"), type="jpeg", quality=90, full_page=True)
            mpage.set_viewport_size({"width": 320, "height": 480})
            mpage.emulate_media(reduced_motion="reduce")
            mpage.click("[data-scenario=admin]")
            mpage.click("#btnRunAgent")
            expect(mpage.get_by_role("dialog")).to_be_visible(timeout=8000)
            expect(mpage.locator("#modalAction")).to_have_text("DELETE")
            expect(mpage.locator("#btnDenyAction")).to_be_focused()
            assert mpage.evaluate(r"""() => {
                const sheet = document.querySelector('.modal-sheet');
                const rect = sheet.getBoundingClientRect();
                return rect.top >= 0 && rect.bottom <= innerHeight && !/\p{Extended_Pictographic}/u.test(document.body.innerText)
                  && [sheet, ...document.querySelectorAll('.page-shell,.glass-pane,.trace-list,.mode-strip')]
                     .every(el => el.scrollWidth <= el.clientWidth + 1);
            }"""), "320px content is clipped or contains emoji"
            mpage.keyboard.press("Escape")
            expect(mpage.get_by_role("dialog")).to_have_count(0)
            expect(mpage.locator("#agentStatus")).to_have_text("COMPLETED")
            expect(mpage.locator("#kpiBlocked")).to_have_text("3")
            expect(mpage.locator("#traceList .badge").last).to_have_text("DENIED")
            ctx_m.close()

            browser.close()
    finally:
        httpd.shutdown()
        httpd.server_close()

    if errors:
        print("QA_ERRORS:")
        for e in errors:
            print(" ", e)
        raise SystemExit(1)

    print("PLAYWRIGHT_QA_PASS")
    print(f"  desktop_metrics={metrics_d}")
    print(f"  mobile_metrics={metrics_m}")
    print(f"  screenshot_1440={QA_DIR / 'aegisweb_1440.jpg'} ({(QA_DIR / 'aegisweb_1440.jpg').stat().st_size} bytes)")
    print(f"  screenshot_375={QA_DIR / 'aegisweb_375.jpg'} ({(QA_DIR / 'aegisweb_375.jpg').stat().st_size} bytes)")


if __name__ == "__main__":
    run_qa()
