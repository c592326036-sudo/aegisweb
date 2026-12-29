"""Load the unpacked MV3 extension in a fresh Chromium profile, using only a local fixture."""

import json
from pathlib import Path
from playwright.sync_api import expect, sync_playwright

EXTENSION = Path(__file__).resolve().parents[1] / "extension"
FIXTURE_URL = "http://127.0.0.1:8787/fixture"
FIXTURE = """<!doctype html><html lang="en"><title>Local order fixture</title>
<form action="/orders"><button id="checkout" type="submit" formaction="/review">Checkout</button></form>
<script>
  window.submissions = [];
  document.querySelector('form').addEventListener('submit', event => {
    event.preventDefault();
    submissions.push(event.submitter && event.submitter.id);
  });
  window.results = {};
  window.addEventListener('aegisweb:agent-verdict', ({detail}) => {
    results[detail.requestId] = detail.decision;
  });
  window.requestAction = (requestId, action) => {
    window.dispatchEvent(new CustomEvent('aegisweb:agent-action', {detail: {requestId, action}}));
  };
</script></html>"""


def wait_for_gate(page):
    # The closed shadow tree retargets keyboard focus to its host.
    page.wait_for_function("document.activeElement?.parentNode === document.documentElement && "
                           "document.activeElement.tagName === 'DIV'", timeout=5000)


def approve(page):
    wait_for_gate(page)
    page.keyboard.press("Tab")
    page.keyboard.press("Enter")


def run_qa():
    errors = []
    with sync_playwright() as p:
        context = p.chromium.launch_persistent_context(
            "", channel="chromium", headless=True,
            args=[f"--disable-extensions-except={EXTENSION}", f"--load-extension={EXTENSION}"],
        )
        try:
            worker = context.service_workers[0] if context.service_workers else context.wait_for_event(
                "serviceworker", timeout=10000)
            assert worker.url.endswith("/background.js")
            popup, page, options = context.new_page(), context.new_page(), context.new_page()
            for tab in (page, popup, options):
                tab.on("pageerror", lambda exc: errors.append(str(exc)))
                tab.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
                tab.set_default_timeout(6000)
            popup.goto(worker.url.replace("background.js", "popup.html"))
            expect(popup.locator("#chainBadge")).to_have_text("CHAIN VERIFIED")
            expect(popup.locator("#statTotal")).to_have_text("0")
            page.route(FIXTURE_URL, lambda route: route.fulfill(content_type="text/html", body=FIXTURE))
            page.set_viewport_size({"width": 320, "height": 480})
            page.goto(FIXTURE_URL)
            page.evaluate("requestAction('read', {type: 'read'})")
            page.wait_for_function("results.read === 'allow'")
            page.click("#checkout")
            wait_for_gate(page)
            page.keyboard.press("Escape")
            expect(page.locator("#checkout")).to_be_focused()
            assert page.evaluate("submissions") == []
            page.click("#checkout")
            approve(page)
            page.wait_for_function("submissions.length === 1")
            assert page.evaluate("submissions") == ["checkout"]

            # With a form-triggered submit there is no click to replay.
            page.evaluate("document.querySelector('form').requestSubmit(document.querySelector('button'))")
            approve(page)
            page.wait_for_function("submissions.length === 2")
            assert page.evaluate("submissions") == ["checkout", "checkout"]

            # The two prompts must not overlap or exchange decisions.
            page.evaluate("""() => {
              requestAction('first', {type:'checkout', args:{amountUsd: 10}});
              requestAction('second', {type:'checkout', args:{amountUsd: 20}});
            }""")
            wait_for_gate(page)
            page.keyboard.press("Escape")
            page.wait_for_function("results.first === 'block'")
            approve(page)
            page.wait_for_function("results.second === 'allow'")

            page.evaluate("requestAction('pending', {type:'checkout', args:{amountUsd: 50}})")
            wait_for_gate(page)
            options.goto(worker.url.replace("background.js", "options.html"))
            expect(options.locator("#btnSave")).to_be_enabled()
            editor = options.locator("#manifestEditor")
            manifest = json.loads(editor.input_value())
            manifest["spendLimitUsd"] = 10
            editor.fill(json.dumps(manifest))
            options.click("#btnSave")
            expect(options.locator("#manifestMsg")).to_contain_text("saved locally")
            page.bring_to_front()
            approve(page)
            page.wait_for_function("results.pending === 'block'")

            popup.click("#btnVerify")
            expect(popup.locator("#statTotal")).to_have_text("6")
            expect(popup.locator("#statBlocked")).to_have_text("2")
            expect(popup.locator("#chainBadge")).to_have_text("CHAIN VERIFIED")
            with popup.expect_download() as download:
                popup.click("#btnExport")
            bundle = download.value.path().read_bytes()
            entries = json.loads(bundle)["entries"]
            assert [e["decision"] for e in entries] == ["allow", "block", "allow", "allow", "block", "allow"]
            assert all(e["url"].endswith("/review") for e in entries[1:4])
            assert [e["redactedArgs"]["amountUsd"] for e in entries[-2:]] == [10, 20]
            options.locator("#bundleFile").set_input_files(
                {"name": "local.json", "mimeType": "application/json", "buffer": bundle})
            expect(options.locator("#bundleMsg")).to_have_text("VERIFIED")
            assert not errors, errors
        finally:
            context.close()
    print("EXTENSION_MV3_PASS (unpacked Chromium, temporary profile, local actions and signed round-trip)")


if __name__ == "__main__":
    run_qa()
