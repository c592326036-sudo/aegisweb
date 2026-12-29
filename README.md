# AegisWeb

**A Browser-Local Zero-Trust Policy Firewall & Tamper-Evident Audit Ledger for Web AI Agents**

MIT open-source entry for the **Open Agentic Web Challenge** (Cognizant AI Lab / Mozilla / AWS / MIT Media Lab NANDA).

- **Live Interactive Demo (Zero-CDN, Strict CSP):** https://starfable.ai/aegisweb/
- **Published Discovery Artifacts:** [`agent-manifest.json`](demo/agent-manifest.json) · [`.well-known/aegis-policy.json`](demo/.well-known/aegis-policy.json) · [`capability-manifest.schema.json`](schemas/capability-manifest.schema.json)
- **Local verification** includes **26/26 Node.js tests**, Playwright desktop and mobile checks, and an unpacked Chromium MV3 run in a disposable profile.

---

## Architecture & Trust Boundaries

```mermaid
flowchart LR
    Page["Untrusted Webpage (Main World DOM)"] -.->|Untrusted Text / Hidden Nodes / CustomEvents| CS["Content Script (MV3 Isolated World)<br/>WeakMap Approval + Quarantine State<br/>TOCTOU Digest Guard"]
    CS -->|chrome/browser.runtime.sendMessage| BG["MV3 Background Worker (Policy Authority)<br/>Authoritative sender.origin<br/>Zero-Dep Core Engine + ECDSA P-256 Signer"]
    Manifest["Capability Manifest (aegisweb/v1)<br/>User Policy + Published Schema"] --> BG
    BG --> DEC{"Deterministic Policy Gate"}
    DEC -->|ALLOW| Exec["Permit Mediated Action"]
    DEC -->|ASK| Gate["Serialized Closed Shadow-DOM Gate<br/>isTrusted Check · Escape=Deny"]
    DEC -->|BLOCK| Drop["Block + Redact Secrets"]
    Gate --> Exec
    Gate --> Drop
    Exec --> Ledger["SHA-256 Hash Chain + ECDSA P-256 Ledger"]
    Drop --> Ledger
    Ledger --> Export["Offline Verifiable JSON Bundle<br/>(RFC 7638 JWK Thumbprint + Optional Key Pinning)"]
```

## Key Capabilities

1. **Zero-Dependency Shared Core (`core/aegis-engine.mjs`, 27 exports)**
   - Runs identically across the Chrome/Firefox MV3 WebExtension, the standalone web playground (`demo/`), and the Node.js verification suite (`tests/verify_aegis.mjs`), kept in sync via `npm run sync`.
   - **Fail-Closed Origin Matching:** Structured `{ scheme, hostname, port }` comparison (rejecting malformed URLs, opaque `"null"` origins, trailing-dot tricks, scheme downgrades, and spoofed suffixes like `a.corp.example.evil.com`).
   - The evaluator requires a named action and an HTTP(S) page origin. Invalid manifests, malformed actions and unavailable origins return a block verdict. For financial actions with an explicit `amountUsd`, the lower of the global and matching rule limits applies. The amount must be a finite non-negative number.
   - **Full-URL & Payload Exfiltration Guard:** Scans both `action.args` and raw + URL-decoded `targetUrl` across cross-origin requests (catching short GET API-key beacons, `javascript:`/`data:` schemes, unauthorized cross-origin POSTs, and oversized query beacons) while redacting API keys, JWTs, Bearer tokens, private keys, and Luhn-validated cards.

2. **Indirect Prompt-Injection Sanitizer & Quarantine**
   - Normalizes Unicode (`NFKC`), strips zero-width & Unicode Tag (`U+E0000..U+E007F`) smuggling, decodes numeric HTML entities (`&#105;gnore`), inspects HTML comments, ARIA/alt attributes, hidden CSS nodes, and Markdown image beacons.
   - Completely quarantines hidden-DOM injection payloads (`sanitizedText = ""`) so concealed directives do not leak into downstream trusted context.

3. **Hardened Chrome & Firefox Manifest V3 Extension (`extension/`)**
   - **Least-Privilege API Permissions:** Declares only `permissions: ["storage"]` (no `tabs`, `cookies`, `webRequest`, `activeTab`, or `scripting`). *(Content-script site matching `<all_urls>` is declared explicitly as part of the browser trust surface.)*
   - **Isolated-World Anti-Spoofing & TOCTOU Defense:** Stores one-time approvals and quarantine state in isolated-world `WeakMap`s (page scripts cannot bypass via DOM `dataset` attributes), re-verifies action digests before replay, serializes closed Shadow-DOM approval prompts in a queue (`Escape` denies, synthetic `isTrusted === false` clicks ignored), and derives authoritative origin from browser `sender.origin` / `sender.url` in `background.js`.

4. **Tamper-Evident Audit Ledger & Built-In Offline Verifier (`WebCrypto`)**
   - Canonicalizes every redacted event into a `SHA-256` hash chain (`prevHash -> hash` from zero genesis) signed locally with `ECDSA P-256`.
   - Detects payload edits, deleted entries, tail truncation, swapped signatures, **partial signature stripping** (`signatureStatus: "partial"`), and missing `bundleSignature`.
   - Computes **RFC 7638 JWK thumbprints** and explicitly distinguishes `self_signed_unpinned` (internal integrity verified) from `pinned_trusted` (authenticated against an out-of-band pinned thumbprint).
   - Built-in **Verify JSON File** offline verifier right inside the Audit Ledger tab of `demo/index.html` and `extension/options.html`.

---

## Verified Benchmarks & Test Evidence

Measured locally on **Node.js `v24.18.1`** with native WebCrypto. Run `npm run benchmark` to repeat the timing sample.

| Metric | Measured Result | Scope / Method |
|---|---|---|
| Runtime dependencies | **0** | `package.json` + pure WebCrypto / ESM |
| Automated tests (`npm test`) | **26 / 26 passed** | Core, generated artifacts and worker integration with in-memory storage |
| `evaluateAction()` median latency (p50) | **0.040 ms** | 1,000 checkout evaluations with DOM text |
| `evaluateAction()` tail latency (p95) | **0.095 ms** | Same sample, after 100 warm-up calls |
| Sign 200 SHA-256 + ECDSA P-256 entries | **32.5 ms** | `appendLedgerEntry()` with P-256 private key |
| Verify 200 SHA-256 + ECDSA P-256 entries | **49.3 ms** | `verifyLedger()` full hash + signature verify |
| Demo (`python qa/capture_qa.py`) | **PASS** | 1440×900, 375×812, 320×480, keyboard approval, signing recovery, download and re-import |
| Extension (`python qa/extension_ui.py` and `python qa/extension_mv3.py`) | **PASS** | Chromium UI runtime doubles and an unpacked Chromium MV3 profile with a local form |

*(Engine latency benchmarks exclude browser messaging, DOM traversal, rendering, and human approval wait time.)*

---

## Comparison

| Capability | Static Permissions / `robots.txt` | Prompt-Only Guardrails | Browser Permission Prompts | **AegisWeb** |
|---|---|---|---|---|
| Structured per-action & spend rules | Partial / Advisory | Probabilistic | No | **Deterministic (`aegisweb/v1`)** |
| Human approval per risky mutation | No | Model-dependent | Coarse | **1-click Shadow-DOM gate** |
| Browser-local evaluation (zero cloud) | Yes | No | Yes | **Yes (MV3 + WebCrypto)** |
| Tamper-evident signed audit bundle | No | No | No | **Yes (SHA-256 + ECDSA P-256)** |
| Independent offline verification | No | No | No | **Yes (built-in + RFC 7638 pin)** |

---

## Threat Model & Honest Scope

AegisWeb is a browser-local policy and accountability layer for **cooperating and DOM-driven web agents**. It evaluates mediated actions, requests human approval when required, and records tamper-evident evidence for offline inspection.

- **Covered:** Hidden DOM / zero-width / Unicode-tag / HTML-comment / ARIA heuristic injection screening, cross-origin URL/payload secret exfiltration on mediated actions, strict spend caps, isolated-world WeakMap approval gating, and post-export audit bundle tamper detection (byte edits, truncation, partial/full signature stripping, key-swap under pinning).
- **Explicitly Out of Scope:** Arbitrary website JavaScript invoking `fetch()` / `form.submit()` directly, compromised browser renderer processes, OS-level or CDP automation drivers bypassing DOM event interception (which can also emit `isTrusted: true` input), novel purely semantic prompt injections not matching heuristics, and authenticating an unpinned self-signed bundle's signer identity.
- The extension requires a saved decision before replay. When the ledger reaches 5,000 entries, the popup and options page prompt the user to export and clear it. Storage failures also stop replay. The demo binds each export to the manifest used for that run.
- Chromium was exercised with a temporary profile. Firefox manifest and Promise-based messaging checks ran locally. A live Firefox add-on run remains unverified.
- **Open Agentic Web / NANDA Note:** Publishes inspectable `agent-manifest.json`, `.well-known/aegis-policy.json`, and `schemas/capability-manifest.schema.json`; does not claim native NANDA Index integration or certification.

---

## Quick Start

```bash
# 1. Sync core engine + public JSON schema and run the dependency-free Node tests (Node.js 20+)
npm run sync && npm test

# 2. Run Node and browser tests together with Python Playwright and its Chromium browser installed
npm run test:all

# 3. Launch the interactive playground (http://localhost:8787)
npm run serve
```

Set `AEGIS_QA_DIR` to write the two demo screenshots outside `qa/`. The browser tests use local pages, generated keys and synthetic records.

### Load the Manifest V3 WebExtension
- **Chrome / Edge / Brave:** `chrome://extensions` -> enable **Developer mode** -> **Load unpacked** -> select `extension/`.
- **Firefox (121+):** Copy `extension/manifest.firefox.json` over `extension/manifest.json` -> `about:debugging#/runtime/this-firefox` -> **Load Temporary Add-on** -> select `extension/manifest.json`.

## License

[MIT](LICENSE)
