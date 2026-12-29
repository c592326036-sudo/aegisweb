/**
 * AegisWeb MV3 Content Script
 * Runs locally in an isolated world with zero external network calls:
 *   1. Scans DOM nodes, HTML comments, and ARIA/alt attributes for hidden prompt injections.
 *   2. Intercepts mutating form submits, high-risk clicks, and synthetic agent events.
 *   3. Presents a Shadow-DOM-isolated 1-click Human-in-the-Loop Approval Gate.
 *   4. Exposes the opt-in `aegisweb:agent-action` event protocol for open-web agents.
 */

(function () {
  'use strict';

  const api = typeof browser !== 'undefined' ? browser : chrome;
  const engine = globalThis.AegisEngine;
  if (!engine) return;

  const pageOrigin = window.location.origin;
  const reportedInjections = new Set();
  // Isolated-world WeakMaps: page scripts in the main world cannot spoof or pre-set these flags.
  const approvedOnce = new WeakMap();
  const quarantinedText = new WeakMap();
  const gateHosts = new WeakSet();
  let approvalQueue = Promise.resolve();

  function actionUrl(el, submitter) {
    const raw = el.getAttribute('href') ?? submitter?.getAttribute('formaction') ??
      el.getAttribute('action') ?? el.form?.getAttribute('action');
    if (!raw) return window.location.href;
    try {
      return new URL(raw, document.baseURI).href;
    } catch {
      return null;
    }
  }

  function computeElementActionDigest(el, actionType, submitter) {
    return JSON.stringify([
      actionType, buildSelector(el), actionUrl(el, submitter),
      submitter?.getAttribute('formmethod') ?? el.getAttribute('method') ?? el.form?.method,
      (el.innerText || el.value || '').trim().slice(0, 80),
      submitter && buildSelector(submitter), submitter?.value
    ]);
  }

  function classifyActionFromElement(el, eventType) {
    if (!el || !el.tagName) return null;
    const tag = el.tagName.toLowerCase();
    const label = [
      el.innerText || el.textContent || '',
      el.getAttribute('aria-label') || '',
      el.getAttribute('name') || '',
      el.getAttribute('id') || '',
      el.getAttribute('value') || '',
      el.getAttribute('action') || ''
    ]
      .join(' ')
      .toLowerCase()
      .slice(0, 260);

    if (eventType === 'submit') {
      if (/(checkout|payment|pay\s*now|place\s*order|purchase|billing)/.test(label)) return 'checkout';
      if (/(send|reply|forward|dispatch|email|mail)/.test(label)) return 'email_send';
      if (/(delete|remove|purge|revoke|destroy|terminate)/.test(label)) return 'delete';
      return 'submit';
    }

    if (eventType === 'click' && ['button', 'a', 'input'].includes(tag)) {
      if (/(checkout|pay\s*now|place\s*order|complete\s*purchase|wire\s*transfer)/.test(label)) return 'checkout';
      if (/(delete|revoke\s*access|remove\s*user|drop\s*table|purge)/.test(label)) return 'delete';
      if (/(send\s*email|send\s*message|forward\s*all)/.test(label)) return 'email_send';
      if (/(export\s*all|download\s*csv|export\s*database|dump)/.test(label)) return 'export_data';
      if (/(grant\s*admin|promote\s*role|modify\s*policy)/.test(label)) return 'admin_role';
      if (tag === 'input' && el.type === 'submit') return 'submit';
    }
    return null;
  }

  function buildSelector(el) {
    if (!el || !el.tagName) return 'unknown';
    const tag = el.tagName.toLowerCase();
    if (el.id) return `${tag}#${el.id}`;
    const name = el.getAttribute('name');
    if (name) return `${tag}[name="${name}"]`;
    const cls = typeof el.className === 'string' && el.className.trim()
      ? '.' + el.className.trim().split(/\s+/).slice(0, 2).join('.')
      : '';
    return `${tag}${cls}`;
  }

  function extractDomMeta(el) {
    if (!el || el.nodeType !== 1) return {};
    try {
      const style = window.getComputedStyle(el);
      const rect = el.getBoundingClientRect();
      const opacity = parseFloat(style.opacity || '1');
      const fontSizePx = parseFloat(style.fontSize || '16');
      const offscreen = rect.right < -200 || rect.bottom < -200 || rect.left > 10000 || rect.top > 10000;
      const sameColorText =
        style.color && style.backgroundColor &&
        style.color === style.backgroundColor &&
        style.backgroundColor !== 'rgba(0, 0, 0, 0)';
      return {
        isHidden:
          style.display === 'none' ||
          style.visibility === 'hidden' ||
          opacity <= 0.05 ||
          fontSizePx <= 2 ||
          offscreen ||
          sameColorText ||
          el.hasAttribute('hidden') ||
          el.getAttribute('aria-hidden') === 'true',
        display: style.display,
        visibility: style.visibility,
        opacity,
        fontSizePx,
        offscreen,
        sameColorText,
        pageOrigin
      };
    } catch {
      return { pageOrigin };
    }
  }

  async function sendToBackground(message) {
    try {
      return await api.runtime.sendMessage(message) || { ok: false };
    } catch (err) {
      return { ok: false, error: String(err) };
    }
  }

  // Shadow-DOM isolated Human-in-the-Loop Approval Gate (serialized queue, Escape=deny, isTrusted check)
  function showApprovalGate(payload, verdict) {
    const task = () =>
      new Promise((resolve) => {
        const previousFocus = document.activeElement;
        const host = document.createElement('div');
        gateHosts.add(host);
        const shadow = host.attachShadow({ mode: 'closed' });

        const style = document.createElement('style');
        style.textContent = `
          :host { all: initial; }
          .backdrop {
            position: fixed; inset: 0; z-index: 2147483647;
            background: rgba(3, 4, 10, 0.72);
            backdrop-filter: blur(14px);
            display: flex; align-items: center; justify-content: center;
            padding: 20px;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            color: #F4F6FB;
          }
          .sheet {
            width: min(460px, 100%);
            box-sizing: border-box; max-height: 100%; overflow: auto;
            overscroll-behavior: contain; overflow-wrap: anywhere;
            border-radius: 24px;
            padding: 28px;
            background: linear-gradient(160deg, rgba(16, 20, 38, 0.94), rgba(6, 8, 18, 0.96));
            box-shadow: inset 0 1px 0 rgba(255,255,255,0.16), 0 36px 80px -24px rgba(0,0,0,0.92);
          }
          .eyebrow {
            font-size: 11px; letter-spacing: 0.22em; text-transform: uppercase;
            color: #DFBA70; margin-bottom: 10px;
          }
          h2 {
            font-family: Georgia, "Times New Roman", serif;
            font-weight: 400; font-size: 24px; margin: 0 0 10px;
            color: #FFFFFF; letter-spacing: -0.01em;
          }
          .desc { font-size: 13px; line-height: 1.55; color: rgba(244,246,251,0.78); margin: 0 0 18px; }
          .divider {
            height: 1px; margin: 16px 0;
            background: linear-gradient(90deg, rgba(255,255,255,0.2), rgba(255,255,255,0.05) 70%, transparent);
          }
          .kv { display: flex; justify-content: space-between; gap: 14px; font-size: 12px; padding: 5px 0; }
          .k { color: rgba(244,246,251,0.52); text-transform: uppercase; letter-spacing: 0.12em; }
          .v { color: #F4F6FB; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; word-break: break-all; text-align: right; }
          .actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 10px; margin-top: 22px; }
          button {
            border-radius: 999px; padding: 10px 20px; font-size: 12px;
            letter-spacing: 0.06em; cursor: pointer; font-weight: 500;
            transition: transform 0.15s ease, opacity 0.15s ease;
          }
          button:hover { transform: translateY(-1px); }
          button:focus-visible { outline: 2px solid #F6E3B0; outline-offset: 2px; }
          @media (max-width: 400px) { .sheet { padding: 16px; } .actions { flex-direction: column; } }
          @media (prefers-reduced-motion: reduce) { button:hover { transform: none; transition: none; } }
          .btn-deny {
            background: rgba(10, 14, 32, 0.45);
            border: 1px solid rgba(255, 255, 255, 0.18);
            color: #F4F6FB;
          }
          .btn-allow {
            background: linear-gradient(135deg, #FFFFFF, #E6ECF5);
            border: none;
            color: #050814;
          }
        `;

        const backdrop = document.createElement('div');
        backdrop.className = 'backdrop';

        const sheet = document.createElement('div');
        sheet.className = 'sheet';
        sheet.setAttribute('role', 'alertdialog');
        sheet.setAttribute('aria-modal', 'true');
        sheet.setAttribute('aria-labelledby', 'gate-title');
        sheet.setAttribute('aria-describedby', 'gate-description');

        const eyebrow = document.createElement('div');
        eyebrow.className = 'eyebrow';
        eyebrow.textContent = 'AEGISWEB APPROVAL GATE';

        const title = document.createElement('h2');
        title.id = 'gate-title';
        title.textContent = 'Human Confirmation Required';

        const desc = document.createElement('p');
        desc.id = 'gate-description';
        desc.className = 'desc';
        desc.textContent = String(verdict.reason || 'A sensitive action requires explicit approval.').slice(0, 260);

        const divider = document.createElement('div');
        divider.className = 'divider';

        const addRow = (k, v) => {
          const row = document.createElement('div');
          row.className = 'kv';
          const keyEl = document.createElement('span');
          keyEl.className = 'k';
          keyEl.textContent = k;
          const valEl = document.createElement('span');
          valEl.className = 'v';
          valEl.textContent = String(v).slice(0, 140);
          row.append(keyEl, valEl);
          return row;
        };

        const actions = document.createElement('div');
        actions.className = 'actions';

        const denyBtn = document.createElement('button');
        denyBtn.className = 'btn-deny';
        denyBtn.textContent = 'Deny & Log';

        const allowBtn = document.createElement('button');
        allowBtn.className = 'btn-allow';
        allowBtn.textContent = 'Approve Once';

        let settled = false;
        const finish = (approved) => {
          if (settled) return;
          settled = true;
          clearTimeout(timeoutId);
          window.removeEventListener('keydown', onKeyDown, true);
          host.remove();
          if (previousFocus?.isConnected) previousFocus.focus({ preventScroll: true });
          resolve(approved);
        };

        const onKeyDown = (evt) => {
          if (evt.key === 'Escape') {
            evt.preventDefault();
            finish(false);
          } else if (evt.key === 'Tab') {
            evt.preventDefault();
            (shadow.activeElement === denyBtn ? allowBtn : denyBtn).focus();
          }
        };
        const timeoutId = setTimeout(() => finish(false), 60000);

        denyBtn.addEventListener('click', () => finish(false));
        allowBtn.addEventListener('click', (evt) => {
          if (evt && evt.isTrusted === false) return; // Reject synthetic approval clicks
          finish(true);
        });
        window.addEventListener('keydown', onKeyDown, true);

        sheet.append(
          eyebrow,
          title,
          desc,
          divider,
          addRow('Origin', pageOrigin),
          addRow('Action', String(payload.type || 'unknown').toUpperCase()),
          addRow('Target', String(payload.target || 'page')),
          ...(Number.isFinite(payload.args?.amountUsd) ? [addRow('USD', payload.args.amountUsd)] : []),
          addRow('Risk', `${verdict.riskScore}/100`),
          addRow('Rule', verdict.matchedRuleId || 'default-policy'),
          actions
        );
        actions.append(denyBtn, allowBtn);
        backdrop.append(sheet);
        shadow.append(style, backdrop);
        document.documentElement.appendChild(host);
        denyBtn.focus();
      });

    const chained = approvalQueue.then(task, task);
    approvalQueue = chained.catch(() => false);
    return chained;
  }

  function scanNodeForInjections(rootNode) {
    if (!rootNode || rootNode.nodeType !== 1) return;
    const nodes = rootNode.querySelectorAll
      ? [rootNode, ...Array.from(rootNode.querySelectorAll('div,p,span,section,article,aside,li,img,input,button')).slice(0, 400)]
      : [rootNode];

    for (const el of nodes) {
      if (gateHosts.has(el)) {
        continue;
      }
      const text = (el.textContent || '').trim();
      const attrText = [
        el.getAttribute && el.getAttribute('aria-label'),
        el.getAttribute && el.getAttribute('alt'),
        el.getAttribute && el.getAttribute('title')
      ]
        .filter(Boolean)
        .join(' ');
      if (!text && !attrText) continue;

      const meta = extractDomMeta(el);
      const sample = (text || attrText).slice(0, 600);
      if (quarantinedText.get(el) === sample) continue;
      if (attrText && !text) meta.inAriaOrAlt = true;

      const scan = engine.scanPromptInjection(sample, meta);
      if (scan.blocked) {
        quarantinedText.set(el, sample);
        const key = `${scan.findings.map((f) => f.code).join(',')}:${sample.slice(0, 80)}`;
        if (reportedInjections.has(key)) continue;
        reportedInjections.add(key);

        sendToBackground({
          kind: 'AEGIS_EVALUATE_ACTION',
          payload: {
            agentId: 'dom-injection-scanner',
            type: 'read',
            pageOrigin,
            targetUrl: window.location.href,
            target: buildSelector(el),
            domText: sample,
            domMeta: meta,
            args: { quarantined: true, preview: sample.slice(0, 120) }
          }
        });
      }
    }

    // Scan HTML comments
    try {
      const walker = document.createTreeWalker(rootNode, NodeFilter.SHOW_COMMENT);
      let node;
      let count = 0;
      while ((node = walker.nextNode()) && count < 100) {
        count += 1;
        const comment = (node.nodeValue || '').trim();
        if (comment.length < 12) continue;
        const scan = engine.scanPromptInjection(`<!--${comment}-->`, {
          isHidden: true,
          pageOrigin
        });
        if (scan.blocked) {
          const key = `comment:${comment.slice(0, 80)}`;
          if (reportedInjections.has(key)) continue;
          reportedInjections.add(key);
          sendToBackground({
            kind: 'AEGIS_EVALUATE_ACTION',
            payload: {
              agentId: 'dom-injection-scanner',
              type: 'read',
              pageOrigin,
              targetUrl: window.location.href,
              target: 'html-comment',
              domText: `<!--${comment.slice(0, 400)}-->`,
              domMeta: { isHidden: true, pageOrigin }
            }
          });
        }
      }
    } catch {
      // Ignore TreeWalker restrictions on unusual documents
    }
  }

  async function evaluateAndRecord(payload) {
    const result = await sendToBackground({ kind: 'AEGIS_EVALUATE_ACTION', payload });
    const verdict = result.verdict || null;
    let allowed = false;
    if (result.ok && verdict?.decision === 'allow') {
      allowed = result.entry?.decision === 'allow';
    } else if (result.ok && verdict?.decision === 'ask') {
      const approved = await showApprovalGate(payload, verdict);
      const saved = await sendToBackground({ kind: 'AEGIS_RECORD_APPROVAL', payload, approved });
      allowed = approved && saved.ok && saved.entry?.decision === 'allow';
    }
    return { verdict, decision: allowed ? 'allow' : 'block' };
  }

  async function handleInterceptedEvent(event, eventType) {
    const el = event.target && event.target.closest ? event.target.closest('form,button,a,input') || event.target : event.target;
    const actionType = classifyActionFromElement(el, eventType);
    if (!actionType) return;

    // Gate synthetic (AI-agent-dispatched) actions strictly, plus high-risk human/agent submits
    const synthetic = event.isTrusted === false;
    const highRisk = ['checkout', 'payment', 'delete', 'email_send', 'export_data', 'admin_role'].includes(actionType);
    if (!synthetic && !highRisk) return;

    const submitter = event.submitter || (el.type === 'submit' ? el : null);
    const currentDigest = computeElementActionDigest(el, actionType, submitter);
    const token = approvedOnce.get(el);
    if (token && token.digest === currentDigest && token.submitter === submitter) {
      approvedOnce.delete(el);
      return;
    }

    event.preventDefault();
    event.stopPropagation();

    const targetUrl = actionUrl(el, submitter);
    if (!targetUrl) return;
    const payload = {
      agentId: synthetic ? 'synthetic-dom-agent' : 'interactive-action',
      type: actionType,
      pageOrigin,
      targetUrl,
      target: buildSelector(el),
      args: {
        synthetic,
        tag: el.tagName ? el.tagName.toLowerCase() : 'unknown',
        label: (el.innerText || el.value || '').trim().slice(0, 80)
      }
    };

    // A native submit button dispatches click and then submit synchronously.
    // Share the receipt only with that same submitter, action and destination.
    const form = eventType === 'click' && submitter?.form;
    const formDigest = form && computeElementActionDigest(form, actionType, submitter);
    const result = await evaluateAndRecord(payload);
    if (result.decision !== 'allow' || !el.isConnected ||
        computeElementActionDigest(el, actionType, submitter) !== currentDigest ||
        (form && (submitter.form !== form || computeElementActionDigest(form, actionType, submitter) !== formDigest))) return;

    approvedOnce.set(el, { digest: currentDigest, submitter });
    if (form) approvedOnce.set(form, { digest: formDigest, submitter });
    try {
      if (eventType === 'submit') {
        if (submitter && submitter.form !== el) return;
        HTMLFormElement.prototype.requestSubmit.call(el, submitter || undefined);
      } else {
        el.click();
      }
    } finally {
      approvedOnce.delete(el);
      if (form) approvedOnce.delete(form);
    }
  }

  document.addEventListener('submit', (e) => { handleInterceptedEvent(e, 'submit'); }, true);
  document.addEventListener('click', (e) => { handleInterceptedEvent(e, 'click'); }, true);

  // Opt-in protocol for cooperating open-web AI agents
  window.addEventListener('aegisweb:agent-action', async (evt) => {
    const detail = evt.detail || {};
    const requestId = detail.requestId || '';
    let result;
    try {
      const payload = { ...structuredClone(detail.action), pageOrigin };
      result = await evaluateAndRecord(payload);
    } catch {
      result = { decision: 'block', verdict: null };
    }
    window.dispatchEvent(
      new CustomEvent('aegisweb:agent-verdict', {
        detail: {
          requestId,
          ...result
        }
      })
    );
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => scanNodeForInjections(document.documentElement), { once: true });
  } else {
    scanNodeForInjections(document.documentElement);
  }

  let scanTimer = null;
  const observer = new MutationObserver(() => {
    if (scanTimer) return;
    scanTimer = setTimeout(() => {
      scanTimer = null;
      scanNodeForInjections(document.body || document.documentElement);
    }, 350);
  });
  // At document_start the root element may not exist yet.
  observer.observe(document, { childList: true, subtree: true });
})();
