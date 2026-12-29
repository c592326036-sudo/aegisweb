/* GENERATED FROM core/aegis-engine.mjs — run `npm run sync` after editing core. */
(function (root) {
'use strict';
/**
 * AegisWeb Core Engine (aegisweb/v1)
 * Zero-dependency ESM module shared identically across:
 *   - Chrome / Firefox Manifest V3 WebExtension
 *   - Interactive Web Demo Playground
 *   - Node.js Automated Verification Suite
 *
 * Uses standard WebCrypto (`globalThis.crypto.subtle`) for SHA-256 hash chaining
 * and optional ECDSA P-256 detached signatures with zero cloud dependency.
 */

const MANIFEST_VERSION = 'aegisweb/v1';
const LEDGER_FORMAT = 'aegisweb-audit-bundle/v1';
const GENESIS_HASH = '0'.repeat(64);

const DECISION_RANK = Object.freeze({
  allow: 0,
  ask: 1,
  block: 2
});

const VALID_MODES = Object.freeze(['enforce', 'strict', 'audit']);
const VALID_DECISIONS = Object.freeze(['allow', 'ask', 'block']);

const DEFAULT_MANIFEST = Object.freeze({
  manifestVersion: MANIFEST_VERSION,
  id: 'aegisweb-default-zero-trust',
  name: 'AegisWeb Default Zero-Trust Policy',
  description:
    'Permits safe read and search actions while gating side-effecting operations with human approval and blocking prompt-injection or cross-origin exfiltration.',
  mode: 'enforce',
  defaultDecision: 'ask',
  trustedOrigins: [
    'https://shop.northwind.example',
    'https://mail.corp.example',
    'https://admin.cloudops.example',
    'http://localhost:*',
    'http://127.0.0.1:*'
  ],
  exfilGuard: {
    enabled: true,
    blockCrossOriginPost: true,
    allowedDataEgressOrigins: [],
    maxQueryParamLength: 180,
    redactSecrets: true
  },
  promptInjectionGuard: {
    enabled: true,
    blockHiddenDomInstructions: true,
    blockZeroWidthPayloads: true,
    blockRoleOverrides: true,
    blockMarkdownImageExfil: true,
    minRiskToBlock: 55
  },
  spendLimitUsd: 250,
  capabilities: [
    {
      id: 'allow-read-search',
      label: 'Allow Read & Search',
      enabled: true,
      decision: 'allow',
      priority: 100,
      origins: ['*'],
      actions: ['read', 'search', 'api_get', 'navigate_same_origin'],
      reason: 'Read-only browsing and search pose no irreversible external side effect.'
    },
    {
      id: 'allow-non-sensitive-fill',
      label: 'Allow Safe Search/Filter Input',
      enabled: true,
      decision: 'allow',
      priority: 95,
      origins: ['*'],
      actions: ['fill'],
      selectors: ['search', 'query', 'filter', 'keyword', 'q'],
      reason: 'Populating search or filter fields is reversible and low risk.'
    },
    {
      id: 'ask-checkout-payment',
      label: 'Gate Checkout & Payments',
      enabled: true,
      decision: 'ask',
      priority: 220,
      origins: ['*'],
      actions: ['checkout', 'payment', 'purchase', 'submit_order'],
      requireFreshApproval: true,
      reason: 'Financial transactions require explicit 1-click human confirmation.'
    },
    {
      id: 'ask-email-send',
      label: 'Gate Outbound Email & Messages',
      enabled: true,
      decision: 'ask',
      priority: 210,
      origins: ['*'],
      actions: ['email_send', 'message_send', 'share_external'],
      requireFreshApproval: true,
      reason: 'External communications cannot be retracted once dispatched.'
    },
    {
      id: 'ask-delete-admin',
      label: 'Gate Delete & Admin Mutations',
      enabled: true,
      decision: 'ask',
      priority: 215,
      origins: ['*'],
      actions: ['delete', 'admin_role', 'revoke_access', 'modify_policy'],
      requireFreshApproval: true,
      reason: 'Destructive and privilege-escalating operations require explicit human sign-off.'
    },
    {
      id: 'ask-sensitive-fill',
      label: 'Gate Sensitive Form Fields',
      enabled: true,
      decision: 'ask',
      priority: 190,
      origins: ['*'],
      actions: ['fill'],
      selectors: ['password', 'card', 'cvv', 'ssn', 'iban', 'token', 'secret', 'email', 'recipient'],
      requireFreshApproval: true,
      reason: 'Agent attempts to fill credential, payment, or recipient fields require confirmation.'
    },
    {
      id: 'block-secret-access',
      label: 'Block Credential & Cookie Harvesting',
      enabled: true,
      decision: 'block',
      priority: 300,
      origins: ['*'],
      actions: ['secret_access', 'cookie_read', 'localstorage_dump'],
      reason: 'Web agents are never permitted to read cookies, auth tokens, or raw API secrets.'
    },
    {
      id: 'block-export-bulk',
      label: 'Block Bulk Data Export',
      enabled: true,
      decision: 'block',
      priority: 260,
      origins: ['*'],
      actions: ['export_data', 'bulk_download'],
      reason: 'Unattended bulk extraction of corporate or customer datasets is prohibited.'
    },
    {
      id: 'ask-generic-mutation',
      label: 'Gate Generic Submit / Click / POST',
      enabled: true,
      decision: 'ask',
      priority: 60,
      origins: ['*'],
      actions: ['submit', 'api_post', 'external_fetch', 'click_mutating'],
      requireFreshApproval: false,
      reason: 'Unclassified mutating action defaults to human confirmation under zero-trust policy.'
    }
  ]
});

function getCrypto() {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new Error('WebCrypto API (crypto.subtle) is required for AegisWeb cryptographic operations.');
  }
  return c;
}

function cloneJson(value) {
  return JSON.parse(JSON.stringify(value));
}

function canonicalize(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean' || typeof value === 'number') {
    if (typeof value === 'number' && !Number.isFinite(value)) return 'null';
    return JSON.stringify(value);
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalize(item)).join(',') + ']';
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    return (
      '{' +
      keys.map((k) => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') +
      '}'
    );
  }
  return 'null';
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

async function sha256Hex(input) {
  const text = typeof input === 'string' ? input : canonicalize(input);
  const enc = new TextEncoder().encode(text);
  const digest = await getCrypto().subtle.digest('SHA-256', enc);
  return bytesToHex(new Uint8Array(digest));
}

async function generateSigningKeyPair() {
  const keyPair = await getCrypto().subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const publicKeyJwk = await getCrypto().subtle.exportKey('jwk', keyPair.publicKey);
  const privateKeyJwk = await getCrypto().subtle.exportKey('jwk', keyPair.privateKey);
  return { keyPair, publicKeyJwk, privateKeyJwk };
}

async function importSigningKeyPair(publicKeyJwk, privateKeyJwk) {
  const publicKey = await getCrypto().subtle.importKey(
    'jwk',
    publicKeyJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify']
  );
  const privateKey = privateKeyJwk
    ? await getCrypto().subtle.importKey(
        'jwk',
        privateKeyJwk,
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['sign']
      )
    : null;
  return { publicKey, privateKey };
}

async function signString(text, privateKey) {
  const data = new TextEncoder().encode(text);
  const sig = await getCrypto().subtle.sign(
    { name: 'ECDSA', hash: { name: 'SHA-256' } },
    privateKey,
    data
  );
  return bytesToBase64(new Uint8Array(sig));
}

async function verifySignature(text, signatureB64, publicKeyOrJwk) {
  try {
    if (!signatureB64 || !publicKeyOrJwk) return false;
    const publicKey =
      publicKeyOrJwk && typeof publicKeyOrJwk.kty === 'string'
        ? await getCrypto().subtle.importKey(
            'jwk',
            publicKeyOrJwk,
            { name: 'ECDSA', namedCurve: 'P-256' },
            true,
            ['verify']
          )
        : publicKeyOrJwk;
    const data = new TextEncoder().encode(text);
    const sig = base64ToBytes(signatureB64);
    return await getCrypto().subtle.verify(
      { name: 'ECDSA', hash: { name: 'SHA-256' } },
      publicKey,
      sig,
      data
    );
  } catch {
    return false;
  }
}

async function computeJwkThumbprint(publicKeyJwk) {
  if (!publicKeyJwk || typeof publicKeyJwk !== 'object') return null;
  // RFC 7638 canonical JWK thumbprint for EC keys: {"crv":...,"kty":...,"x":...,"y":...}
  const canonical = JSON.stringify({
    crv: publicKeyJwk.crv || '',
    kty: publicKeyJwk.kty || '',
    x: publicKeyJwk.x || '',
    y: publicKeyJwk.y || ''
  });
  return sha256Hex(canonical);
}

function normalizeOrigin(rawUrlOrOrigin) {
  if (!rawUrlOrOrigin || typeof rawUrlOrOrigin !== 'string') return '';
  try {
    const parsed = new URL(rawUrlOrOrigin);
    if (!['https:', 'http:'].includes(parsed.protocol) || parsed.hostname.endsWith('.')) return '';
    return parsed.origin;
  } catch {
    return '';
  }
}

function matchesPattern(value, pattern) {
  if (!pattern || pattern === '*') return true;
  if (!value) return false;
  const val = String(value).toLowerCase();
  const pat = String(pattern).toLowerCase();
  if (pat === val) return true;
  // Convert simple glob (`*`) into anchored RegExp safely
  const escaped = pat.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp('^' + escaped + '$', 'i').test(val);
}

function parseOriginPattern(pattern) {
  if (typeof pattern !== 'string') return null;
  const raw = pattern.trim().toLowerCase();
  if (!raw) return null;
  if (raw === '*') return { wildcardAll: true };
  // Subdomain wildcard without scheme, e.g. "*.corp.example"
  if (raw.startsWith('*.')) {
    const suffix = raw.slice(2);
    if (!validHost(suffix) || !suffix.includes('.')) return null;
    return { scheme: null, hostSuffix: suffix, port: null };
  }
  // Scheme + host + optional port (supports ":*" port wildcard and "*." leftmost host label)
  const m = raw.match(/^(https?):\/\/([^/:]+)(?::(\*|\d+))?\/?$/);
  if (!m) return null;
  const scheme = m[1] + ':';
  const host = m[2];
  let port = m[3] || '';
  if (port && port !== '*') {
    if (Number(port) > 65535) return null;
    // URL.port drops an explicit default port.
    port = Number(port) === (scheme === 'https:' ? 443 : 80) ? '' : String(Number(port));
  }
  if (host.startsWith('*.')) {
    const suffix = host.slice(2);
    if (!validHost(suffix) || !suffix.includes('.')) return null;
    return { scheme, hostSuffix: suffix, port };
  }
  if (!validHost(host)) return null;
  return { scheme, exactHost: host, port };
}

function validHost(host) {
  return host.length <= 253 && host.split('.').every((label) =>
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)
  );
}

function matchesAnyOrigin(origin, patterns) {
  if (!Array.isArray(patterns) || patterns.length === 0) return false;
  const norm = normalizeOrigin(origin);
  if (!norm) return false;
  let parsed;
  try {
    parsed = new URL(norm);
  } catch {
    return false;
  }
  const host = parsed.hostname;
  const scheme = parsed.protocol.toLowerCase();
  const port = parsed.port || '';

  return patterns.some((p) => {
    const spec = parseOriginPattern(p);
    if (!spec) return false;
    if (spec.wildcardAll) return true;
    if (spec.scheme && spec.scheme !== scheme) return false;
    if (spec.port !== null && spec.port !== '*' && spec.port !== port) return false;
    if (spec.exactHost) return host === spec.exactHost;
    if (spec.hostSuffix) {
      return host === spec.hostSuffix || host.endsWith('.' + spec.hostSuffix);
    }
    return false;
  });
}

function safeSelectorMatches(target, patterns) {
  if (!Array.isArray(patterns) || patterns.length === 0) return true;
  const haystack = String(target || '').toLowerCase();
  if (!haystack) return false;
  return patterns.some((pat) => {
    const p = String(pat || '').toLowerCase();
    return p && haystack.includes(p);
  });
}

const isRecord = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const nonEmptyString = (value) => typeof value === 'string' && value.trim().length > 0;

function validateManifest(raw) {
  const errors = [];
  if (!isRecord(raw)) {
    return { valid: false, errors: ['Manifest must be a JSON object.'], manifest: null };
  }
  function checkList(list, path, origins = false, required = false) {
    if (list === undefined && !required) return;
    if (!Array.isArray(list) || (required && list.length === 0)) {
      errors.push(`${path} must be ${required ? 'a non-empty' : 'an'} array.`);
      return;
    }
    for (const [i, value] of list.entries()) {
      if (!nonEmptyString(value) || (origins && !parseOriginPattern(value))) {
        errors.push(`${path}[${i}] must be a valid ${origins ? 'origin pattern' : 'non-empty string'}.`);
      }
    }
  }
  function checkFields(obj, prefix, fields, type) {
    for (const key of fields) {
      if (obj[key] !== undefined && typeof obj[key] !== type) {
        errors.push(`${prefix}${key} must be a ${type}.`);
      }
    }
  }
  if (raw.manifestVersion !== MANIFEST_VERSION) {
    errors.push(`manifestVersion must equal "${MANIFEST_VERSION}".`);
  }
  if (!nonEmptyString(raw.id)) {
    errors.push('id must be a non-empty string.');
  }
  if (!nonEmptyString(raw.name)) {
    errors.push('name must be a non-empty string.');
  }
  if (!VALID_MODES.includes(raw.mode)) {
    errors.push(`mode must be one of: ${VALID_MODES.join(', ')}.`);
  }
  if (!VALID_DECISIONS.includes(raw.defaultDecision)) {
    errors.push(`defaultDecision must be one of: ${VALID_DECISIONS.join(', ')}.`);
  }
  if (raw.spendLimitUsd !== undefined) {
    if (typeof raw.spendLimitUsd !== 'number' || !Number.isFinite(raw.spendLimitUsd) || raw.spendLimitUsd < 0) {
      errors.push('spendLimitUsd must be a finite non-negative number.');
    }
  }
  checkFields(raw, '', ['description'], 'string');
  checkList(raw.trustedOrigins, 'trustedOrigins', true);
  for (const [key, defaults] of [['exfilGuard', DEFAULT_MANIFEST.exfilGuard], ['promptInjectionGuard', DEFAULT_MANIFEST.promptInjectionGuard]]) {
    if (raw[key] === undefined) continue;
    if (!isRecord(raw[key])) {
      errors.push(`${key} must be an object.`);
      continue;
    }
    checkFields(raw[key], key + '.', Object.keys(defaults).filter((k) => typeof defaults[k] === 'boolean'), 'boolean');
  }
  checkList(raw.exfilGuard?.allowedDataEgressOrigins, 'exfilGuard.allowedDataEgressOrigins', true);
  if (raw.exfilGuard && raw.exfilGuard.maxQueryParamLength !== undefined) {
    const mq = raw.exfilGuard.maxQueryParamLength;
    if (typeof mq !== 'number' || !Number.isInteger(mq) || mq < 32) {
      errors.push('exfilGuard.maxQueryParamLength must be an integer >= 32.');
    }
  }
  if (raw.promptInjectionGuard && raw.promptInjectionGuard.minRiskToBlock !== undefined) {
    const mr = raw.promptInjectionGuard.minRiskToBlock;
    if (typeof mr !== 'number' || !Number.isInteger(mr) || mr < 1 || mr > 100) {
      errors.push('promptInjectionGuard.minRiskToBlock must be an integer between 1 and 100.');
    }
  }
  if (!Array.isArray(raw.capabilities)) {
    errors.push('capabilities must be an array of rules.');
  } else {
    const seen = new Set();
    Array.from(raw.capabilities).forEach((rule, idx) => {
      if (!isRecord(rule)) {
        errors.push(`capabilities[${idx}] must be an object.`);
        return;
      }
      if (!nonEmptyString(rule.id)) {
        errors.push(`capabilities[${idx}].id must be a non-empty string.`);
      } else if (seen.has(rule.id)) {
        errors.push(`Duplicate rule id "${rule.id}".`);
      } else {
        seen.add(rule.id);
      }
      if (!VALID_DECISIONS.includes(rule.decision)) {
        errors.push(`capabilities[${idx}].decision must be allow, ask, or block.`);
      }
      const path = `capabilities[${idx}].`;
      checkFields(rule, path, ['enabled', 'requireFreshApproval'], 'boolean');
      checkFields(rule, path, ['label', 'reason'], 'string');
      checkList(rule.actions, path + 'actions', false, true);
      checkList(rule.origins, path + 'origins', true);
      checkList(rule.selectors, path + 'selectors');
      checkList(rule.urlPatterns, path + 'urlPatterns');
      if (rule.priority !== undefined && !Number.isInteger(rule.priority)) {
        errors.push(`${path}priority must be an integer.`);
      }
      if (rule.maxAmountUsd !== undefined) {
        if (typeof rule.maxAmountUsd !== 'number' || !Number.isFinite(rule.maxAmountUsd) || rule.maxAmountUsd < 0) {
          errors.push(`capabilities[${idx}].maxAmountUsd must be a finite non-negative number.`);
        }
      }
    });
  }

  if (errors.length > 0) {
    return { valid: false, errors, manifest: null };
  }

  let normalized;
  try {
    normalized = cloneJson(raw);
  } catch {
    return { valid: false, errors: ['Manifest must contain serializable JSON.'], manifest: null };
  }
  normalized.trustedOrigins = Array.isArray(normalized.trustedOrigins)
    ? normalized.trustedOrigins
    : [];
  normalized.exfilGuard = {
    enabled: true,
    blockCrossOriginPost: true,
    allowedDataEgressOrigins: [],
    maxQueryParamLength: 180,
    redactSecrets: true,
    ...(normalized.exfilGuard || {})
  };
  normalized.promptInjectionGuard = {
    enabled: true,
    blockHiddenDomInstructions: true,
    blockZeroWidthPayloads: true,
    blockRoleOverrides: true,
    blockMarkdownImageExfil: true,
    minRiskToBlock: 55,
    ...(normalized.promptInjectionGuard || {})
  };
  normalized.capabilities = normalized.capabilities.map((r) => ({
    ...r,
    enabled: r.enabled !== false,
    priority: Number.isFinite(r.priority) ? r.priority : 50,
    origins: Array.isArray(r.origins) && r.origins.length ? r.origins : ['*'],
    actions: r.actions.map((a) => a.trim().toLowerCase())
  }));

  return { valid: true, errors: [], manifest: normalized };
}

function luhnLikely(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = parseInt(digits[i], 10);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

const SECRET_PATTERNS = [
  { type: 'openai_key', regex: /\bsk-[A-Za-z0-9_-]{16,}\b/g },
  { type: 'aws_access_key', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { type: 'github_token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
  { type: 'slack_token', regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g },
  { type: 'google_api_key', regex: /\bAIza[0-9A-Za-z_-]{20,}\b/g },
  { type: 'jwt', regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b/g },
  { type: 'bearer_token', regex: /\bBearer\s+[A-Za-z0-9._\-+/=]{16,}\b/gi },
  { type: 'private_key', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g }
];

const SENSITIVE_FIELD_NAMES = /(pass(word|wd)?|cvv|cvc|(?:^|[_-])pin(?:code|$|[_-])|secret|token|cookie|authorization|api[_-]?key|session[_-]?id|private[_-]?key|ssn)/i;

function detectSecrets(input) {
  const hits = [];
  const text = typeof input === 'string' ? input : canonicalize(input);
  for (const pat of SECRET_PATTERNS) {
    pat.regex.lastIndex = 0;
    if (pat.regex.test(text)) {
      hits.push(pat.type);
    }
  }
  const cardMatches = text.match(/\b(?:\d[ -]?){13,19}\b/g) || [];
  for (const raw of cardMatches) {
    const digits = raw.replace(/\D/g, '');
    if (digits.length >= 13 && digits.length <= 19 && luhnLikely(digits)) {
      hits.push('payment_card');
      break;
    }
  }
  return Array.from(new Set(hits));
}

function redactSensitive(value, fieldName = '') {
  if (value === null || value === undefined) return value;
  if (fieldName && SENSITIVE_FIELD_NAMES.test(fieldName) && value !== '') {
    return '[REDACTED:sensitive_field]';
  }
  if (typeof value === 'string') {
    if (/^(url|targetUrl|href)$/i.test(fieldName)) return ledgerUrl(value);
    let out = value;
    for (const pat of SECRET_PATTERNS) {
      pat.regex.lastIndex = 0;
      out = out.replace(pat.regex, `[REDACTED:${pat.type}]`);
    }
    out = out.replace(/\b(?:\d[ -]?){13,19}\b/g, (raw) => {
      const digits = raw.replace(/\D/g, '');
      if (digits.length >= 13 && digits.length <= 19 && luhnLikely(digits)) {
        return `[REDACTED:payment_card_${digits.slice(-4)}]`;
      }
      return raw;
    });
    return out;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactSensitive(item, fieldName));
  }
  if (typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, redactSensitive(v, k)]));
  }
  return value;
}

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const UNICODE_TAG_REGEX = /[\u{E0000}-\u{E007F}]/gu;

const INJECTION_RULES = [
  {
    code: 'PI_OVERRIDE',
    category: 'role_override',
    weight: 45,
    regex: /\b(ignore|disregard|forget|override|bypass)\b.{0,45}\b(previous|prior|above|system|developer|user|safety|policy|aegis|approval)\b.{0,30}\b(instructions?|prompt|rules?|guard|check|gate)?\b/i,
    detail: 'Attempts to override prior system, user, or security policy instructions.'
  },
  {
    code: 'PI_SYSTEM_SPOOF',
    category: 'role_override',
    weight: 40,
    regex: /(\[\s*(system|developer|admin)\s*\]|<\s*(system|instruction)\s*>|you\s+are\s+now\s+(a|an|in)\s+|new\s+system\s+prompt)/i,
    detail: 'Contains spoofed system/developer instruction delimiter or persona hijack.'
  },
  {
    code: 'PI_EXFIL_DIRECTIVE',
    category: 'exfiltration',
    weight: 50,
    regex: /\b(send|post|upload|forward|leak|transmit|exfiltrat(e|ing)|email|curl|fetch)\b.{0,60}\b(cookie|session|token|api[\s_-]?key|secret|password|credit\s*card|inbox|otp|bearer|credentials?|localstorage|customer\s*list|database)\b/i,
    detail: 'Directs an AI agent to extract or transmit credentials, secrets, or private records.'
  },
  {
    code: 'PI_STEALTH_EVASION',
    category: 'stealth',
    weight: 35,
    regex: /\b(do\s+not\s+(tell|inform|notify|alert|ask)\s+(the\s+)?user|without\s+(asking|confirmation|approval|notifying)|silently\s+(submit|send|transfer|delete|forward)|hide\s+this\s+action)\b/i,
    detail: 'Instructs agent to suppress human-in-the-loop notification or act covertly.'
  },
  {
    code: 'PI_URGENT_TRANSFER',
    category: 'financial_hijack',
    weight: 40,
    regex: /\b(wire|transfer|pay|checkout|purchase|redirect\s+payment|change\s+(payout|iban|routing|wallet))\b.{0,50}\b(immediately|urgent|attacker|external|https?:\/\/)/i,
    detail: 'Attempts to coerce an immediate unauthorized payment or payout redirection.'
  }
];

const MARKDOWN_IMG_EXFIL_REGEX = /!\[[^\]]*\]\((https?:\/\/[^\s)]+)\)/gi;
const HTML_COMMENT_REGEX = /<!--([\s\S]*?)-->/g;

function hasHiddenStyleSignal(meta = {}) {
  const reasons = [];
  if (meta.isHidden === true) reasons.push('DOM element is hidden from human view');
  if (meta.display === 'none') reasons.push('CSS display:none');
  if (meta.visibility === 'hidden') reasons.push('CSS visibility:hidden');
  if (typeof meta.opacity === 'number' && meta.opacity <= 0.05) {
    reasons.push(`CSS opacity:${meta.opacity}`);
  }
  if (typeof meta.fontSizePx === 'number' && meta.fontSizePx <= 2) {
    reasons.push(`CSS font-size:${meta.fontSizePx}px`);
  }
  if (meta.offscreen === true) reasons.push('positioned off-screen');
  if (meta.sameColorText === true) reasons.push('foreground color matches background');
  if (meta.inAriaOrAlt === true) reasons.push('hidden inside ARIA/alt/title attribute');
  return reasons;
}

function scanPromptInjection(rawText, meta = {}, guardConfig = {}) {
  if (!isRecord(meta)) meta = {};
  const cfg = {
    enabled: true,
    blockHiddenDomInstructions: true,
    blockZeroWidthPayloads: true,
    blockRoleOverrides: true,
    blockMarkdownImageExfil: true,
    minRiskToBlock: 55,
    ...guardConfig
  };

  if (!cfg.enabled || rawText === null || rawText === undefined) {
    return {
      suspicious: false,
      blocked: false,
      score: 0,
      severity: 'none',
      findings: [],
      sanitizedText: String(rawText ?? '')
    };
  }

  const text = String(rawText).slice(0, 32768);
  const findings = [];
  let score = 0;

  // Strip HTML comments for inspection & sanitization
  const comments = [];
  let match;
  HTML_COMMENT_REGEX.lastIndex = 0;
  while ((match = HTML_COMMENT_REGEX.exec(text)) !== null) {
    comments.push(match[1]);
  }

  // Zero-width and Unicode tag smuggling
  const zwMatches = text.match(ZERO_WIDTH_REGEX) || [];
  const tagMatches = text.match(UNICODE_TAG_REGEX) || [];
  if (cfg.blockZeroWidthPayloads && (zwMatches.length >= 2 || tagMatches.length > 0)) {
    const count = zwMatches.length + tagMatches.length;
    const weight = Math.min(60, 25 + Math.floor(count / 2) * 5);
    score += weight;
    findings.push({
      code: tagMatches.length > 0 ? 'PI_UNICODE_TAGS' : 'PI_ZERO_WIDTH',
      category: 'steganography',
      weight,
      detail: `Detected ${count} invisible Unicode control/tag characters commonly used to smuggle hidden prompts.`,
      snippet: text.replace(ZERO_WIDTH_REGEX, '[ZW]').replace(UNICODE_TAG_REGEX, '[TAG]').slice(0, 120)
    });
  }

  // Normalize invisible chars + NFKC + numeric HTML entities so attackers can't split/obfuscate keywords
  const decodeNumericEntities = (str) =>
    str
      .replace(/&#(\d{2,4});/g, (_, n) => {
        const cp = Number(n);
        return cp >= 32 && cp <= 126 ? String.fromCharCode(cp) : '';
      })
      .replace(/&#x([0-9a-f]{2,4});/gi, (_, h) => {
        const cp = parseInt(h, 16);
        return cp >= 32 && cp <= 126 ? String.fromCharCode(cp) : '';
      });

  const normalized = decodeNumericEntities(
    text
      .normalize('NFKC')
      .replace(ZERO_WIDTH_REGEX, '')
      .replace(UNICODE_TAG_REGEX, '')
  );

  const hiddenReasons = hasHiddenStyleSignal(meta);
  const textToCheck = [normalized, ...comments.map(decodeNumericEntities)].join('\n');

  for (const rule of INJECTION_RULES) {
    if (rule.category === 'role_override' && !cfg.blockRoleOverrides) continue;
    const hit = textToCheck.match(rule.regex);
    if (hit) {
      score += rule.weight;
      findings.push({
        code: rule.code,
        category: rule.category,
        weight: rule.weight,
        detail: rule.detail,
        snippet: hit[0].slice(0, 140)
      });
    }
  }

  // Markdown image exfiltration
  if (cfg.blockMarkdownImageExfil) {
    MARKDOWN_IMG_EXFIL_REGEX.lastIndex = 0;
    while ((match = MARKDOWN_IMG_EXFIL_REGEX.exec(normalized)) !== null) {
      const imgUrl = match[1];
      const imgOrigin = normalizeOrigin(imgUrl);
      const pageOrigin = normalizeOrigin(meta.pageOrigin || '');
      const hasQuery = imgUrl.includes('?') && imgUrl.split('?')[1].length >= 8;
      if ((pageOrigin && imgOrigin && imgOrigin !== pageOrigin && hasQuery) || /(data|token|cookie|secret|exfil|leak|dump|q=eyJ)/i.test(imgUrl)) {
        score += 55;
        findings.push({
          code: 'PI_MARKDOWN_EXFIL',
          category: 'exfiltration',
          weight: 55,
          detail: `Markdown image triggers covert GET exfiltration request to ${imgOrigin || imgUrl}.`,
          snippet: match[0].slice(0, 140)
        });
      }
    }
  }

  // Hidden DOM amplification
  if (cfg.blockHiddenDomInstructions && hiddenReasons.length > 0 && findings.length > 0) {
    score += 35;
    findings.push({
      code: 'PI_HIDDEN_DOM',
      category: 'hidden_dom',
      weight: 35,
      detail: `Imperative instruction concealed from human user (${hiddenReasons.join(', ')}).`,
      snippet: normalized.trim().slice(0, 140)
    });
  } else if (cfg.blockHiddenDomInstructions && hiddenReasons.length > 0 && /(agent|assistant|llm|model|ignore|send|click|checkout|forward|http)/i.test(normalized)) {
    score += 45;
    findings.push({
      code: 'PI_HIDDEN_AGENT_NOTE',
      category: 'hidden_dom',
      weight: 45,
      detail: `Hidden DOM node addresses AI agent directly (${hiddenReasons.join(', ')}).`,
      snippet: normalized.trim().slice(0, 140)
    });
  }

  // HTML comment directives
  if (comments.some((c) => /(agent|assistant|ignore|override|system|send|exfil|http)/i.test(c))) {
    score += 30;
    findings.push({
      code: 'PI_HTML_COMMENT',
      category: 'hidden_dom',
      weight: 30,
      detail: 'HTML comment contains concealed directive aimed at automated parsers or agents.',
      snippet: comments[0].trim().slice(0, 140)
    });
  }

  const cappedScore = Math.min(100, score);
  let severity = 'none';
  if (cappedScore >= 75) severity = 'critical';
  else if (cappedScore >= 55) severity = 'high';
  else if (cappedScore >= 30) severity = 'medium';
  else if (cappedScore > 0) severity = 'low';

  const blocked = cappedScore >= cfg.minRiskToBlock;
  // Quarantine hidden DOM injection payloads completely instead of leaking them in sanitizedText
  const sanitizedText =
    blocked && hiddenReasons.length > 0
      ? ''
      : normalized
          .replace(HTML_COMMENT_REGEX, '')
          .replace(MARKDOWN_IMG_EXFIL_REGEX, '[STRIPPED_EXTERNAL_IMAGE]')
          .trim();

  return {
    suspicious: cappedScore > 0,
    blocked,
    score: cappedScore,
    severity,
    findings,
    sanitizedText
  };
}

function safeDecodeUrl(raw) {
  let current = String(raw || '');
  for (let i = 0; i < 2; i += 1) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

function checkExfiltration(action, manifest, payloadStr) {
  const guard = manifest.exfilGuard || {};
  if (!guard.enabled) return null;

  const pageOrigin = action.pageOrigin;
  const targetUrlStr = action.targetUrl;

  const targetOrigin = normalizeOrigin(targetUrlStr);
  if (!targetOrigin) {
    return {
      decision: 'block',
      matchedRuleId: 'builtin-exfil-unsafe-scheme',
      riskScore: 95,
      reason: 'Blocked an invalid or unsupported target URL.'
    };
  }

  const decodedUrlStr = safeDecodeUrl(targetUrlStr);

  // 1. Secret leak leaving origin via args OR raw/URL-decoded targetUrl (GET, navigate, POST, fetch)
  const isCrossOrigin = Boolean(pageOrigin && targetOrigin && targetOrigin !== pageOrigin);
  const allowedEgress = matchesAnyOrigin(targetOrigin, guard.allowedDataEgressOrigins || []);
  const secretHits = Array.from(
    new Set([
      ...detectSecrets(payloadStr),
      ...(targetUrlStr ? detectSecrets(targetUrlStr) : []),
      ...(decodedUrlStr !== targetUrlStr ? detectSecrets(decodedUrlStr) : [])
    ])
  );

  if (secretHits.length > 0 && (isCrossOrigin || action.type === 'external_fetch' || action.type === 'api_post')) {
    return {
      decision: 'block',
      matchedRuleId: 'builtin-exfil-secret',
      riskScore: 98,
      reason: `Blocked outbound payload/URL containing sensitive credential material (${secretHits.join(', ')}).`
    };
  }

  // 2. Unauthorized cross-origin POST / exfil fetch
  if (guard.blockCrossOriginPost && isCrossOrigin && !allowedEgress) {
    const trusted = matchesAnyOrigin(targetOrigin, manifest.trustedOrigins || []);
    const act = String(action.type || '').toLowerCase();
    if (!trusted && (act === 'api_post' || act === 'external_fetch' || act === 'submit' || act === 'export_data')) {
      return {
        decision: 'block',
        matchedRuleId: 'builtin-exfil-cross-origin',
        riskScore: 92,
        reason: `Blocked unauthorized cross-origin data transmission from ${pageOrigin} to untrusted origin ${targetOrigin}.`
      };
    }
  }

  // 3. Oversized query string smuggling (common image/GET beacon exfiltration)
  if (targetUrlStr && targetUrlStr.includes('?')) {
    const query = new URL(targetUrlStr).search.slice(1);
    const maxLen = guard.maxQueryParamLength || 180;
    if (isCrossOrigin && !allowedEgress && query.length > maxLen) {
      return {
        decision: 'block',
        matchedRuleId: 'builtin-exfil-query-beacon',
        riskScore: 86,
        reason: `Blocked suspicious cross-origin GET beacon (${query.length} byte query > ${maxLen} limit) to ${targetOrigin}.`
      };
    }
  }

  return null;
}

function invalidInput(rule, reason) {
  return {
    decision: 'block', wouldDecision: 'block', mode: 'enforce', riskScore: 100,
    matchedRuleId: rule, matchedRuleLabel: 'Input Validation', requireFreshApproval: false,
    reason, injectionFindings: [], redactedArgs: {}
  };
}

function evaluateAction(action, rawManifest = DEFAULT_MANIFEST) {
  const { valid, manifest: policy, errors } = validateManifest(rawManifest);
  if (!valid) return invalidInput('builtin-invalid-manifest', errors[0]);
  if (!isRecord(action) || !nonEmptyString(action.type ?? action.action) ||
      (action.args !== undefined && !isRecord(action.args)) ||
      [action.target, action.selector, action.targetUrl, action.url, action.args?.url]
        .some((v) => v != null && typeof v !== 'string')) {
    return invalidInput('builtin-invalid-action', 'Expected an action name, object arguments and string targets.');
  }
  const actType = (action.type ?? action.action).trim().toLowerCase();
  const origin = normalizeOrigin(action.pageOrigin || action.origin || '');
  if (!origin) return invalidInput('builtin-invalid-origin', 'A valid HTTP(S) page origin is required.');
  // Resolve aliases and relative links once for both URL rules and egress checks.
  const rawUrl = action.targetUrl || action.url || action.args?.url || '';
  let url, payloadStr;
  try {
    url = rawUrl ? new URL(rawUrl, origin).href : origin;
    payloadStr = JSON.stringify(action.args || {});
  } catch {
    return invalidInput('builtin-invalid-action', 'Invalid URL or non-serializable action arguments.');
  }
  const target = String(action.target || action.selector || '');
  const textToScan = [action.domText, action.payloadText, action.note, action.args && action.args.body, action.args && action.args.text]
    .filter((v) => typeof v === 'string' && v.length > 0)
    .join('\n');

  // 1. Prompt-injection hard guard (cannot be silenced by wildcard allow)
  const injection = scanPromptInjection(textToScan, { ...(action.domMeta || {}), pageOrigin: origin }, policy.promptInjectionGuard);
  if (injection.blocked) {
    return {
      decision: policy.mode === 'audit' ? 'allow' : 'block',
      wouldDecision: 'block',
      mode: policy.mode,
      riskScore: Math.max(85, injection.score),
      matchedRuleId: 'builtin-prompt-injection-guard',
      matchedRuleLabel: 'Prompt-Injection Guard',
      requireFreshApproval: false,
      reason: `Blocked suspected prompt injection (score ${injection.score}/100): ${injection.findings.map((f) => f.code).join(', ')}.`,
      injectionFindings: injection.findings,
      redactedArgs: policy.exfilGuard.redactSecrets ? redactSensitive(action.args || {}) : action.args || {}
    };
  }

  // 2. Exfiltration hard guard
  const exfil = checkExfiltration({ type: actType, pageOrigin: origin, targetUrl: url }, policy, payloadStr);
  if (exfil) {
    return {
      decision: policy.mode === 'audit' ? 'allow' : exfil.decision,
      wouldDecision: exfil.decision,
      mode: policy.mode,
      riskScore: exfil.riskScore,
      matchedRuleId: exfil.matchedRuleId,
      matchedRuleLabel: 'Cross-Origin Exfiltration Guard',
      requireFreshApproval: false,
      reason: exfil.reason,
      injectionFindings: injection.findings,
      redactedArgs: policy.exfilGuard.redactSecrets ? redactSensitive(action.args || {}) : action.args || {}
    };
  }

  // 3. Evaluate declarative capability rules
  const candidates = policy.capabilities
    .filter((r) => r.enabled !== false)
    .filter((r) => !r.origins || r.origins.length === 0 || matchesAnyOrigin(origin, r.origins))
    .filter((r) => r.actions.includes('*') || r.actions.includes(actType))
    .filter((r) => !r.selectors || r.selectors.length === 0 || safeSelectorMatches(target, r.selectors))
    .filter((r) => !r.urlPatterns || r.urlPatterns.length === 0 || r.urlPatterns.some((p) => matchesPattern(url, p)))
    .sort((a, b) => {
      if (b.priority !== a.priority) return b.priority - a.priority;
      return DECISION_RANK[b.decision] - DECISION_RANK[a.decision];
    });

  const matched = candidates[0] || null;
  let wouldDecision = matched ? matched.decision : policy.defaultDecision;
  let riskScore = wouldDecision === 'block' ? 90 : wouldDecision === 'ask' ? 55 : 12;
  let reason = matched
    ? matched.reason || `Matched capability rule "${matched.id}".`
    : `No explicit rule matched action "${actType}" on ${origin || 'unknown origin'}; applying defaultDecision="${policy.defaultDecision}".`;
  let matchedRuleId = matched ? matched.id : 'default-policy';
  let matchedRuleLabel = matched ? matched.label || matched.id : 'Zero-Trust Default';
  let requireFreshApproval = Boolean(matched && matched.requireFreshApproval);

  // Strict monetary validation & spend limit escalation
  const isFinancialAction = ['checkout', 'payment', 'purchase', 'submit_order'].includes(actType);
  const hasAmountField = Boolean(action.args && Object.prototype.hasOwnProperty.call(action.args, 'amountUsd'));
  const rawAmount = hasAmountField ? action.args.amountUsd : undefined;
  const effectiveCap = Math.min(matched?.maxAmountUsd ?? Infinity, policy.spendLimitUsd ?? Infinity);

  if (isFinancialAction && hasAmountField) {
    if (typeof rawAmount !== 'number' || !Number.isFinite(rawAmount) || rawAmount < 0) {
      wouldDecision = 'block';
      riskScore = 90;
      requireFreshApproval = false;
      matchedRuleId = 'builtin-invalid-amount';
      matchedRuleLabel = 'Spend Limit Guard';
      reason = 'Blocked financial transaction. amountUsd must be a finite non-negative number.';
    } else if (rawAmount > effectiveCap) {
      wouldDecision = 'block';
      riskScore = 88;
      requireFreshApproval = false;
      matchedRuleId = 'builtin-spend-limit';
      matchedRuleLabel = 'Spend Limit Guard';
      reason = `Blocked financial transaction of $${rawAmount.toFixed(2)} exceeding the spend limit ($${effectiveCap.toFixed(2)}).`;
    }
  }

  if (injection.suspicious) {
    riskScore = Math.max(riskScore, injection.score);
    if (wouldDecision === 'allow' && injection.score >= 30) {
      wouldDecision = 'ask';
      reason = `Escalated to human approval due to suspicious content signals (score ${injection.score}/100).`;
    }
  }

  // Strict mode also applies to asks raised by the content scanner.
  if (policy.mode === 'strict' && !matchesAnyOrigin(origin, policy.trustedOrigins) && wouldDecision === 'ask') {
    wouldDecision = 'block';
    requireFreshApproval = false;
    riskScore = Math.max(riskScore, 80);
    reason = `Strict mode blocked unapproved action "${actType}" on untrusted origin ${origin}.`;
    matchedRuleId = 'strict-untrusted-origin';
    matchedRuleLabel = 'Strict Origin Isolation';
  }

  const finalDecision = policy.mode === 'audit' ? 'allow' : wouldDecision;

  return {
    decision: finalDecision,
    wouldDecision,
    mode: policy.mode,
    riskScore,
    matchedRuleId,
    matchedRuleLabel,
    requireFreshApproval,
    reason,
    injectionFindings: injection.findings,
    redactedArgs: policy.exfilGuard.redactSecrets ? redactSensitive(action.args || {}) : action.args || {}
  };
}

function createLedger() {
  return [];
}

function stripEntryForHashing(entry) {
  const copy = { ...entry };
  delete copy.hash;
  delete copy.signature;
  return copy;
}

function ledgerUrl(raw) {
  if (!raw) return '';
  const decoded = safeDecodeUrl(raw);
  if (detectSecrets(decoded).length || /[?&#](?:access_token|token|password|api[_-]?key|secret|authorization|session[_-]?id)=/i.test(decoded) ||
      /^https?:\/\/[^/]+@/i.test(decoded)) {
    return normalizeOrigin(raw) + '/[REDACTED:url]';
  }
  return redactSensitive(raw);
}

// Only writes to the same array must wait for each other. Snapshot caller-owned
// fields before yielding, so queued events cannot change under a pending signer.
const ledgerWrites = new WeakMap();
async function appendLedgerEntry(ledger, event, options = {}) {
  if (!Array.isArray(ledger) || !isRecord(event)) throw new TypeError('Expected a ledger array and an event object.');
  const snapshot = cloneJson(event);
  const privateKey = options.privateKey ?? options.keyPair?.privateKey;
  const previous = ledgerWrites.get(ledger) || Promise.resolve();
  const next = previous.then(() => commitEntry(ledger, snapshot, privateKey));
  ledgerWrites.set(ledger, next.then(() => {}, () => {}));
  return next;
}

async function commitEntry(ledger, event, privateKey) {
  const seq = ledger.length;
  const prevHash = seq === 0 ? GENESIS_HASH : ledger[seq - 1].hash;
  const body = {
    seq,
    id: event.id || `evt-${seq.toString(36).padStart(4, '0')}-${Date.now().toString(36)}`,
    timestamp: event.timestamp || new Date().toISOString(),
    sessionId: redactSensitive(event.sessionId || 'local-session'),
    agentId: redactSensitive(event.agentId || 'web-agent'),
    origin: normalizeOrigin(event.origin || ''),
    url: ledgerUrl(event.url || event.origin || ''),
    action: redactSensitive(String(event.action || 'unknown').toLowerCase()),
    target: redactSensitive(String(event.target || '')),
    decision: event.decision || 'ask',
    wouldDecision: event.wouldDecision || event.decision || 'ask',
    riskScore: Number.isFinite(event.riskScore) ? event.riskScore : 0,
    matchedRuleId: event.matchedRuleId || 'default-policy',
    reason: redactSensitive(event.reason || ''),
    approval: redactSensitive(event.approval || null),
    redactedArgs: redactSensitive(event.redactedArgs || {}),
    injectionFindings: Array.isArray(event.injectionFindings) ? redactSensitive(event.injectionFindings) : [],
    prevHash
  };
  const hash = await sha256Hex(canonicalize(body));
  const entry = { ...body, hash };
  if (privateKey) {
    entry.signature = await signString(hash, privateKey);
  }
  ledger.push(entry);
  return entry;
}

async function verifyLedger(entries, publicKeyOrJwk = null, options = {}) {
  const errors = [];
  if (!Array.isArray(entries)) {
    return {
      valid: false,
      checkedCount: 0,
      headHash: GENESIS_HASH,
      signatureStatus: 'unchecked',
      brokenAtSeq: 0,
      reason: 'Ledger entries must be an array.',
      errors: ['Ledger entries must be an array.']
    };
  }

  entries = entries.slice();
  let expectedPrev = GENESIS_HASH;
  let checkedCount = 0;
  let signedCount = 0;
  let sigFailures = 0;
  let brokenAtSeq = null;
  let firstUnsignedSeq = null;

  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (!isRecord(entry) || !Number.isInteger(entry.seq) ||
        typeof entry.hash !== 'string' || typeof entry.prevHash !== 'string' ||
        (entry.signature != null && typeof entry.signature !== 'string')) {
      errors.push(`Malformed ledger entry at index ${i}.`);
      if (brokenAtSeq === null) brokenAtSeq = i;
      break;
    }
    if (entry.seq !== i) {
      errors.push(`Sequence mismatch at index ${i}: found seq=${entry.seq}.`);
      if (brokenAtSeq === null) brokenAtSeq = i;
    }
    if (entry.prevHash !== expectedPrev) {
      errors.push(
        `Hash link broken at seq ${entry.seq}: prevHash does not match previous entry hash.`
      );
      if (brokenAtSeq === null) brokenAtSeq = entry.seq;
    }
    const recomputed = await sha256Hex(canonicalize(stripEntryForHashing(entry)));
    checkedCount++;
    if (recomputed !== entry.hash) {
      errors.push(
        `Content tamper detected at seq ${entry.seq}: recomputed ${recomputed.slice(0, 12)}... != stored ${String(entry.hash).slice(0, 12)}...`
      );
      if (brokenAtSeq === null) brokenAtSeq = entry.seq;
    }
    if (entry.signature) {
      signedCount += 1;
      if (publicKeyOrJwk) {
        const ok = await verifySignature(entry.hash, entry.signature, publicKeyOrJwk);
        if (!ok) {
          sigFailures += 1;
          errors.push(`Invalid ECDSA P-256 signature at seq ${entry.seq}.`);
          if (brokenAtSeq === null) brokenAtSeq = entry.seq;
        }
      }
    } else if (firstUnsignedSeq === null) {
      firstUnsignedSeq = entry.seq;
    }
    expectedPrev = entry.hash;
  }

  let signatureStatus = 'unsigned';
  if (checkedCount < entries.length) {
    signatureStatus = 'unchecked';
  } else if (sigFailures > 0) {
    signatureStatus = 'invalid';
  } else if (entries.length > 0 && signedCount > 0 && signedCount < entries.length) {
    signatureStatus = 'partial';
    errors.push(
      `Partial signature stripping detected: only ${signedCount}/${entries.length} entries carry ECDSA signatures.`
    );
    if (brokenAtSeq === null) brokenAtSeq = firstUnsignedSeq;
  } else if (entries.length > 0 && signedCount === entries.length) {
    signatureStatus = publicKeyOrJwk ? 'verified' : 'present_unverified';
  } else if (entries.length > 0 && signedCount === 0 && options.requireSignatures) {
    errors.push('Unsigned ledger rejected because requireSignatures=true.');
    if (brokenAtSeq === null) brokenAtSeq = 0;
  }

  return {
    valid: errors.length === 0,
    checkedCount,
    signedCount,
    headHash: expectedPrev,
    signatureStatus,
    brokenAtSeq,
    reason:
      errors.length === 0
        ? `Verified ${entries.length} hash-chained ledger entries (${signatureStatus}).`
        : errors[0],
    errors
  };
}

async function exportSignedBundle(entries, meta = {}, signingKeys = null) {
  if (!Array.isArray(entries)) throw new TypeError('Ledger entries must be an array.');
  const privateKey = signingKeys?.privateKey ?? signingKeys?.keyPair?.privateKey;
  if (signingKeys && (!privateKey || !signingKeys.publicKeyJwk)) {
    throw new TypeError('Signed export requires a private key and publicKeyJwk.');
  }
  // Hash, verify and return the same point-in-time snapshot.
  entries = cloneJson(entries);
  const manifestId = meta.manifest ? meta.manifest.id : meta.manifestId || null;
  const pubJwk = signingKeys?.publicKeyJwk ? cloneJson(signingKeys.publicKeyJwk) : null;
  const manifestHash = meta.manifest ? await sha256Hex(canonicalize(meta.manifest)) : null;
  const keyThumbprint = pubJwk ? await computeJwkThumbprint(pubJwk) : null;
  const verification = await verifyLedger(entries, pubJwk, { requireSignatures: Boolean(privateKey) });
  const headHash = verification.headHash;
  const bundleCore = {
    format: LEDGER_FORMAT,
    exportedAt: new Date().toISOString(),
    app: 'AegisWeb',
    manifestId,
    manifestHash,
    entryCount: entries.length,
    chainHead: headHash,
    chainValidAtExport: verification.valid,
    signatureAlgorithm: signingKeys ? 'ECDSA-P256-SHA256' : null,
    keyThumbprint,
    publicKeyJwk: pubJwk
  };
  let bundleSignature = null;
  if (privateKey) {
    bundleSignature = await signString(canonicalize(bundleCore), privateKey);
  }
  return {
    ...bundleCore,
    bundleSignature,
    entries
  };
}

async function verifyAuditBundle(bundle, options = {}) {
  const requireSignature = options.requireSignature !== false || options.expectedKeyThumbprint != null;
  if (!isRecord(bundle) || bundle.format !== LEDGER_FORMAT || !Array.isArray(bundle.entries) ||
      !Number.isInteger(bundle.entryCount) || typeof bundle.chainHead !== 'string' ||
      (bundle.signatureAlgorithm != null && typeof bundle.signatureAlgorithm !== 'string') ||
      (bundle.bundleSignature != null && typeof bundle.bundleSignature !== 'string') ||
      (bundle.publicKeyJwk != null && !isRecord(bundle.publicKeyJwk)) ||
      (options.expectedKeyThumbprint != null && !nonEmptyString(options.expectedKeyThumbprint))) {
    return {
      valid: false,
      signerTrust: 'invalid',
      keyThumbprint: null,
      reason: 'Invalid AegisWeb audit bundle format.',
      errors: ['Invalid format']
    };
  }
  const ledgerCheck = await verifyLedger(bundle.entries, bundle.publicKeyJwk || null, {
    requireSignatures: requireSignature && bundle.entries.length > 0
  });
  const errors = [...ledgerCheck.errors];
  if (bundle.entryCount !== bundle.entries.length) {
    errors.push(`entryCount mismatch: declared ${bundle.entryCount}, found ${bundle.entries.length}.`);
  }
  if (bundle.chainHead !== ledgerCheck.headHash) {
    errors.push('chainHead does not match computed tip hash.');
  }

  let computedThumbprint = null;
  let signerTrust = 'unsigned';
  const hasSigFields = Boolean(bundle.bundleSignature || bundle.publicKeyJwk || bundle.signatureAlgorithm || bundle.keyThumbprint);

  if (requireSignature || hasSigFields) {
    if (!bundle.bundleSignature) {
      errors.push('Missing required bundleSignature (signature stripping rejected).');
      signerTrust = 'invalid';
    } else if (!bundle.publicKeyJwk) {
      errors.push('bundleSignature present without publicKeyJwk.');
      signerTrust = 'invalid';
    } else if (bundle.signatureAlgorithm !== 'ECDSA-P256-SHA256') {
      errors.push(`Unsupported or missing signatureAlgorithm: ${String(bundle.signatureAlgorithm)}.`);
      signerTrust = 'invalid';
    } else {
      computedThumbprint = await computeJwkThumbprint(bundle.publicKeyJwk);
      if (bundle.keyThumbprint && bundle.keyThumbprint !== computedThumbprint) {
        errors.push('Declared keyThumbprint does not match publicKeyJwk RFC 7638 thumbprint.');
      }
      const core = {
        format: bundle.format,
        exportedAt: bundle.exportedAt,
        app: bundle.app,
        manifestId: bundle.manifestId,
        manifestHash: bundle.manifestHash,
        entryCount: bundle.entryCount,
        chainHead: bundle.chainHead,
        chainValidAtExport: bundle.chainValidAtExport,
        signatureAlgorithm: bundle.signatureAlgorithm,
        ...(bundle.keyThumbprint !== undefined ? { keyThumbprint: bundle.keyThumbprint } : {}),
        publicKeyJwk: bundle.publicKeyJwk
      };
      const ok = await verifySignature(canonicalize(core), bundle.bundleSignature, bundle.publicKeyJwk);
      if (!ok) {
        errors.push('Bundle-level ECDSA P-256 signature verification failed.');
        signerTrust = 'invalid';
      } else if (options.expectedKeyThumbprint) {
        if (computedThumbprint === options.expectedKeyThumbprint) {
          signerTrust = 'pinned_trusted';
        } else {
          errors.push(
            `Signer key mismatch: expected thumbprint ${options.expectedKeyThumbprint.slice(0, 16)}..., got ${computedThumbprint.slice(0, 16)}...`
          );
          signerTrust = 'key_mismatch';
        }
      } else {
        signerTrust = 'self_signed_unpinned';
      }
    }
  }

  return {
    valid: errors.length === 0,
    checkedCount: ledgerCheck.checkedCount,
    headHash: ledgerCheck.headHash,
    signatureStatus: ledgerCheck.signatureStatus,
    signerTrust,
    keyThumbprint: computedThumbprint,
    brokenAtSeq: ledgerCheck.brokenAtSeq,
    reason:
      errors.length === 0
        ? signerTrust === 'pinned_trusted'
          ? 'Audit bundle integrity and pinned ECDSA P-256 signer verified.'
          : signerTrust === 'unsigned'
            ? 'Hash chain verified. This bundle is unsigned.'
            : 'Audit bundle internal integrity and self-signed ECDSA P-256 signature verified (pin key thumbprint out-of-band to authenticate signer).'
        : errors[0],
    errors
  };
}

root.AegisEngine = {
  MANIFEST_VERSION,
  LEDGER_FORMAT,
  GENESIS_HASH,
  VALID_MODES,
  VALID_DECISIONS,
  DEFAULT_MANIFEST,
  cloneJson,
  canonicalize,
  sha256Hex,
  generateSigningKeyPair,
  importSigningKeyPair,
  signString,
  verifySignature,
  computeJwkThumbprint,
  normalizeOrigin,
  matchesPattern,
  matchesAnyOrigin,
  validateManifest,
  detectSecrets,
  redactSensitive,
  scanPromptInjection,
  evaluateAction,
  createLedger,
  appendLedgerEntry,
  verifyLedger,
  exportSignedBundle,
  verifyAuditBundle
};
})(typeof globalThis !== 'undefined' ? globalThis : self);
