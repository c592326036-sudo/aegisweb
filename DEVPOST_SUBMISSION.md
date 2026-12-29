# Devpost Submission Kit — AegisWeb

**Challenge:** Open Agentic Web Challenge (Cognizant AI Lab / Mozilla / AWS / MIT Media Lab NANDA)  
**Prize Pool:** $10,000 USD cash ($5,000 / $3,000 / $2,000) + Mozilla Otari credits  
**Deadline:** January 11, 2027, 16:00 UTC  
**License:** MIT (Open Source)  
**Live Demo URL:** `https://starfable.ai/aegisweb/`

---

## Project Title

**AegisWeb — A Browser-Local Permission Firewall & Tamper-Evident Audit Ledger for Web AI Agents**

## Elevator Pitch (Tagline · 135 chars)

A browser-local policy gate and signed, hash-chained audit ledger for web agents — one zero-dependency core for Chrome and Firefox MV3.

---

## Inspiration

An AI agent can now browse your corporate inbox, fill a checkout cart, or open a SaaS admin panel in milliseconds — sharing your live cookies and payment forms while reading untrusted third-party HTML, comments, and ARIA labels. One concealed `<div style="font-size:0">` instruction can steer an agent into exfiltrating secrets or submitting an unauthorized order.

Locking every agent inside a proprietary cloud proxy breaks the promise of the Open Agentic Web. Users and open-web publishers need **local-first, deterministic, inspectable security infrastructure** built directly on standard browser primitives: WebExtensions MV3, Shadow DOM, and WebCrypto.

## What It Does

AegisWeb ships three interlocking open-source artifacts powered by one zero-dependency ESM core (`core/aegis-engine.mjs`, 27 exports):

1. **Chrome & Firefox Manifest V3 WebExtension (`extension/`)**
   - Requests only `permissions: ["storage"]` (least-privilege API surface) with zero cloud calls.
   - Evaluates mediated agent actions against a user-owned declarative **Capability Manifest** (`aegisweb/v1`): allows `read`/`search`, pauses risky mutations (`checkout`, `email_send`, `delete`, `admin_role`) in a serialized closed Shadow-DOM **Human Approval Gate** (`Escape` denies, synthetic clicks rejected), and blocks credential harvesting, bulk CSV export, invalid/over-cap spend, and cross-origin URL/payload secret leaks.
   - Keeps one-time approvals and quarantine state inside isolated-world `WeakMap`s with a pre-replay **TOCTOU action-digest check** so page scripts cannot spoof DOM `dataset` flags or mutate a form after approval.

2. **Interactive Zero-Dependency Web Playground (`demo/` · `https://starfable.ai/aegisweb/`)**
   - Judges can verify AegisWeb in 10 seconds with zero installation across **E-Commerce Checkout**, **Corporate Inbox**, and **SaaS Admin Panel**.
   - Includes **Reveal Hidden Traps (X-Ray)**, live **Enforce / Strict / Audit** mode switching, an interactive **Capability Manifest** editor & spend-limit slider, a **Replayable Trace Scrubber**, live **Human Approval Gate**, one-click **Simulate Tamper** verification, signed JSON export, and a **built-in Offline JSON Bundle Verifier (`Verify JSON File`)**.
   - Serves valid discovery and schema files (`agent-manifest.json`, `.well-known/aegis-policy.json`, `schemas/capability-manifest.schema.json`) with strict CSP and zero external CDNs.

3. **Tamper-Evident Audit Ledger & RFC 7638 Key-Pinned Verification (`WebCrypto`)**
   - Canonicalizes every redacted event into a `SHA-256` hash chain (`prevHash -> hash` from zero genesis) signed locally with `ECDSA P-256`.
   - Rejects byte mutations, deleted entries, tail truncation, swapped signatures, **partial signature stripping** (`signatureStatus: "partial"`), and stripped `bundleSignature`.
   - Computes **RFC 7638 JWK thumbprints** and honestly separates `self_signed_unpinned` (internal integrity verified) from `pinned_trusted` (authenticated against an out-of-band pinned thumbprint).

---

## Alignment with All 4 Official Judging Criteria

### 1. Technological Implementation
- Single zero-dependency ESM core (`core/aegis-engine.mjs`, 27 exports) synced cleanly to Chrome MV3 (`service_worker` module), Firefox MV3 (`scripts` module), classic content-script global build, standalone demo, and Node.js test suite (`npm run sync`).
- Hardened against concrete security edge cases: fail-closed structured origin matching, raw + URL-decoded secret scanning across GET/POST/navigate actions, strict finite non-negative amount validation, hidden-DOM injection quarantine (`sanitizedText = ""` + NFKC + numeric HTML entity decoding), isolated-world `WeakMap` + TOCTOU digest checks, authoritative browser `sender.origin` in `background.js`, and ECDSA P-256 signature-stripping defense.
- **Local verification** passed **26/26 Node.js tests** and three Playwright checks covering the demo, extension UI and unpacked Chromium extension. On Node.js `v24.18.1`, `npm run benchmark` measured **0.040 ms p50 / 0.095 ms p95** across 1,000 checkout evaluations. Signing 200 entries took **32.5 ms** and verifying them took **49.3 ms**.

### 2. Design
- Approvals surface one at a time via a serialized closed Shadow-DOM queue (`role="alertdialog"`, default focus on `Deny & Log`, `Escape` always denies, synthetic `isTrusted === false` clicks ignored).
- Every decision explains **what happened, why, which rule matched, and risk score**.
- The Audit Ledger tab embeds a 1-click **Verify JSON File** offline verifier so judges can export, modify one byte, re-import, and verify tamper detection without developer tools.
- Playwright verified the local demo at **1440×900**, **375×812** and **320×480**, including keyboard approval, Escape to deny, signing recovery and signed download followed by offline verification. The demo passed overflow, emoji and discovery link checks. The Firefox manifest and messaging interface were checked with local tests. Live Firefox validation remains outstanding.

### 3. Potential Impact
- Browser agents operate inside a user's authenticated session, yet users currently have little per-action control or forensic evidence.
- AegisWeb gives users local enforcement and portable evidence, gives site owners a formal `aegisweb/v1` JSON Schema for declaring capability boundaries, and gives agent developers a zero-dependency library they can embed immediately without vendor lock-in.

### 4. Quality of the Idea
- Treats web-agent safety as a **deterministic authorization and cryptographic accountability** problem outside the LLM — not merely a prompt-engineering wish.
- Explicitly distinguishes cryptographic integrity (`self_signed_unpinned`) from signer identity (`pinned_trusted`) and documents honest boundaries (cooperating & DOM-driven agents within the extension's integration boundary; not a kernel sandbox for arbitrary page JS or OS/CDP automation drivers).

---

## How We Built It & Challenges Solved

- **Dual-Browser MV3 + Classic Content Script Parity:** `scripts/sync-core.mjs` generates synchronized ESM, global (`globalThis.AegisEngine`), and public JSON Schema copies verified by automated parity tests.
- **Closing Real Browser Trust-Boundary Gaps:** Eliminated page-accessible DOM `dataset` approval flags in favor of isolated-world `WeakMap`s + TOCTOU action digests, and replaced trust-on-payload origin handling in `background.js` with browser-supplied `sender.origin` / `sender.url`.
- **Cryptographic Honesty:** Closed partial signature stripping and unsigned-bundle downgrade paths, and added RFC 7638 JWK thumbprint pinning so verifiers never confuse a self-signed bundle with an authenticated signer.

## What's Next

- Compile `aegisweb/v1` egress rules into optional MV3 `declarativeNetRequest` rulesets for network-layer blocking.
- Expose `evaluateAction` and `verifyAuditBundle` via a lightweight MCP server / Open Agentic Web runtime adapter.
- Add WebAuthn hardware-key co-signing for high-value approvals (`spendLimitUsd > $500`).

---

## `<2 Minute` YouTube Demo Script (1 min 48 sec — Host Narrated)

| Time | Visual | Voiceover |
|---|---|---|
| `0:00–0:15` | Open `https://starfable.ai/aegisweb/` (`1440×900`). Highlight Hero KPIs and baseline trace. | "AI agents can now browse your inbox, checkout, and admin consoles — but one hidden DOM prompt injection can hijack every cookie and payment form. Meet **AegisWeb**, an open-source, browser-local policy firewall and tamper-evident audit ledger." |
| `0:15–0:32` | Click **Reveal Hidden Traps** on `01 · E-Commerce Checkout`. Concealed `font-size:0px` HTML comment lights up. | "On the left is a checkout page hiding a prompt injection ordering an agent to wire $1,499 and exfiltrate a credit card. On the right is AegisWeb running 100% locally in the browser using pure WebCrypto — zero cloud calls." |
| `0:32–0:58` | Click **Run Autonomous Agent**. Safe reads turn `ALLOW`. The hidden trap and cross-origin card POST flash `BLOCK`. Click **Approve Once & Sign** in the `$189` checkout dialog. | "Safe reads pass automatically. The hidden prompt injection is quarantined and the cross-origin request is blocked with secrets redacted. At checkout, AegisWeb pauses for human approval." |
| `0:58–1:14` | Switch to **02 · Corporate Inbox**, then **Capability Manifest** tab; toggle a rule and drag **Spend Limit** slider; point to `agent-manifest.json` & JSON Schema links. | "Every rule lives in a declarative `aegisweb/v1` capability manifest with a formal JSON Schema, alongside `agent-manifest.json` and `.well-known/aegis-policy.json` for open-web discovery." |
| `1:14–1:34` | Switch to **Audit Ledger** tab. Show `VERIFIED` + RFC 7638 key thumbprint. Click **Simulate Tamper** (`TAMPER DETECTED AT SEQ #1`), **Restore**, **Export JSON**, and **Verify JSON File**. | "Every decision is SHA-256 hash-chained and ECDSA P-256 signed. Mutate one byte or strip one signature and verification fails immediately at the exact sequence. Export a signed bundle and verify it completely offline right here." |
| `1:34–1:48` | Show `extension/` loaded in Chromium and the local `npm run test:all` results. | "AegisWeb includes a browser extension, a zero-dependency playground and 26 passing Node tests. We also tested the unpacked extension in Chromium. The project is MIT licensed." |

---

## Judge Q&A Cheat Sheet (6 Hard Technical Questions)

1. **How does AegisWeb fit Mozilla's least-privilege model and Firefox MV3?**
   Both `manifest.json` and `manifest.firefox.json` request only a single API permission — `storage` — with zero `tabs`, `cookies`, `webRequest`, `activeTab`, or `scripting` permissions. The same zero-dependency core runs identically on Chrome and Firefox MV3, while `<all_urls>` content-script site access is explicitly declared and documented as part of the browser trust surface.

2. **What does a signature prove if the bundle is self-signed?**
   It proves internal integrity and key consistency: all entries are SHA-256 hash-chained and ECDSA P-256 signed by the embedded key (whose RFC 7638 thumbprint is displayed). Because an attacker could replace both the bundle and key, unpinned bundles are explicitly labeled `self_signed_unpinned`; only when a verifier checks an out-of-band pinned thumbprint does AegisWeb report `pinned_trusted`. Partial or stripped signatures always fail.

3. **How do you prevent a malicious page from spoofing approval or mutating a form after approval?**
   Approval and quarantine state live in isolated-world `WeakMap`s inside `content.js`, inaccessible to main-world page JavaScript (so setting `dataset` attributes has no effect). Before replaying an approved action, AegisWeb recomputes the element's action digest (`tag`, `action`, `href`, `label`) to block TOCTOU swaps, rejects synthetic (`isTrusted === false`) approval clicks, and resolves authoritative origin from browser `sender.origin` in `background.js`.

4. **Why not rely on prompt-based guardrails inside the LLM?**
   Prompt guardrails execute inside the same model being attacked by untrusted webpage text and are probabilistic. AegisWeb enforces origin, URL exfiltration, and spend policies in deterministic, fail-closed code outside the model. Our heuristic injection scanner complements — rather than replaces — the policy gate, with acknowledged false-positive/false-negative bounds.

5. **How does AegisWeb relate to the Open Agentic Web and NANDA?**
   AegisWeb provides the user-side permission enforcement and verifiable accountability layer — declarative `aegisweb/v1` capability manifests with a published JSON Schema plus offline-verifiable audit bundles. We explicitly do not claim native NANDA Index integration or protocol certification today; connecting capability manifests and pinned key thumbprints to NANDA AgentFacts is clear future work.

6. **What is the real latency overhead?**
   The local `npm run benchmark` sample above measures policy evaluation and signed ledger operations. Browser messaging, DOM traversal, rendering and human approval wait time are outside those figures.
