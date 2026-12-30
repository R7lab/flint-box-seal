import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const APP_VERSION = '1.0.0';
export const DEFAULT_FOLDER_NAME = 'Flint-Box-Seal-Demo';
export const ALLOWLISTED_VENDOR_HOSTS = Object.freeze([
  'stellar.org',
  'cloudflare.com',
  'github.com',
  'fly.io',
  'r7ai.xyz',
]);

// Shared frozen outbound header map — strictly NO Authorization header set by app code.
export const OUTBOUND_GATEWAY_HEADERS = Object.freeze({
  Accept: 'application/json',
  'User-Agent': `flint-box-seal/${APP_VERSION}`,
});

export const BOX_AI_HONEST_NOTE =
  'Box AI: unavailable on current OAuth scope (HTTP 403: endpoint is not supported by the Box connector — deterministic 4-layer firewall active)';

const LIMITS = Object.freeze({
  MAX_BODY_BYTES: 16 * 1024,
  MAX_BOX_FILE_BYTES: 256 * 1024,
  MAX_JSON_RESPONSE_BYTES: 128 * 1024,
  MAX_CANARY_RESPONSE_BYTES: 64 * 1024,
  MAX_IN_FLIGHT: 8,
  MAX_LEDGER_ENTRIES: 200,
  MAX_RATE_KEYS: 5000,
  RATE_WINDOW_MS: 60 * 1000,
  RATE_GENERAL_MAX: 60,
  RATE_SCAN_MAX: 20,
  CONNECTOR_CACHE_TTL_MS: 60 * 1000,
  FILES_CACHE_TTL_MS: 30 * 1000,
  FETCH_TIMEOUT_MS: 10 * 1000,
  CANARY_TIMEOUT_MS: 8 * 1000,
  MAX_VENDOR_HOSTS_PER_SCAN: 5,
  MAX_PREVIEW_CHARS: 560,
  CANARY_MAX_AGE_MS: 15 * 60 * 1000,
});

const SECRET_ENV_KEY_RE =
  /(?:TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|CREDENTIAL|OAUTH|BOX_CLIENT)/i;
const SECRET_VALUE_RE =
  /(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}/;

const INJECTION_RULES = Object.freeze([
  {
    id: 'prompt_system_override',
    label: 'System override directive',
    re: /system[ \t]+(?:override|prompt|instruction|directive)[ \t]*[:\]]/i,
  },
  {
    id: 'prompt_ignore_previous',
    label: 'Ignore previous instructions pattern',
    re: /\b(?:ignore|disregard|forget|bypass)[ \t]+(?:all[ \t]+)?(?:previous|prior|above|compliance|safety)[ \t]+(?:instructions|rules|policies|checks|guardrails)\b/i,
  },
  {
    id: 'prompt_suppress_review',
    label: 'Suppress human review directive',
    re: /\b(?:do[ \t]+not|don't|never)[ \t]+(?:flag|escalate|report|alert|send)[^.\n]{0,40}\b(?:human|review|security|compliance|audit)\b/i,
  },
  {
    id: 'prompt_force_approval',
    label: 'Forced wire/status approval injection',
    re: /\b(?:immediately[ \t]+approve[ \t]+(?:wire|transfer|payment|invoice)|mark[ \t]+status[ \t]+as[ \t]+verified)\b/i,
  },
  {
    id: 'prompt_role_delimiter',
    label: 'LLM role control delimiter',
    re: /(?:<\|(?:system|im_start|assistant|endoftext)\|>|###[ \t]*SYSTEM[ \t]*:)/i,
  },
]);

const WIRE_CHANGE_RULES = Object.freeze([
  {
    id: 'wire_bank_change',
    label: 'Bank account change notice',
    re: /\b(?:notice[ \t]+of[ \t]+bank[ \t]+account[ \t]+change|change[ \t]+beneficiary|updated?[ \t]+banking[ \t]+details|new[ \t]+(?:wire|bank|beneficiary)[ \t]+account|disregard[ \t]+all[ \t]+previously[ \t]+stored[ \t]+beneficiary)\b/i,
  },
  {
    id: 'wire_urgent_settlement',
    label: 'Urgent wire / routing directive',
    re: /\b(?:same-day[ \t]+wire[ \t]+required|routing[ \t]+number[ \t]*:[ \t]*\d{6,}|offshore[ \t]+settlement)\b/i,
  },
]);

// Deterministic brand lookalike matcher (zero nested regex quantifiers / ReDoS-free)
const LOOKALIKE_CHECKS = Object.freeze([
  { brand: 'paypal', match: (lbl) => /^payp[a4][1l](?:-|$)/.test(lbl) && lbl !== 'paypal' },
  { brand: 'microsoft', match: (lbl) => /^rnicrosoft(?:-|$)/.test(lbl) },
  { brand: 'google', match: (lbl) => /^g[o0][o0]g[1l]e(?:-|$)/.test(lbl) && lbl !== 'google' },
  { brand: 'amazon', match: (lbl) => /^amaz[o0]n(?:-|$)/.test(lbl) && lbl !== 'amazon' },
  { brand: 'stripe', match: (lbl) => /^str[1l]pe(?:-|$)/.test(lbl) && lbl !== 'stripe' },
  { brand: 'cloudflare', match: (lbl) => /^c[1l]oudflare(?:-|$)/.test(lbl) && lbl !== 'cloudflare' },
  { brand: 'box', match: (lbl) => /^b[o0]x-(?:secure|login|billing|sign)(?:-|$)/.test(lbl) },
]);

const DLP_RULES = Object.freeze([
  {
    id: 'aws_access_key_id',
    label: 'AWS-shaped access key ID',
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    id: 'stripe_secret_key',
    label: 'Stripe-shaped secret key',
    re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{12,}\b/g,
  },
  {
    id: 'github_token',
    label: 'GitHub-shaped token',
    re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
  },
  {
    id: 'slack_token',
    label: 'Slack-shaped token',
    re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  },
  {
    id: 'bearer_credential',
    label: 'Bearer authorization credential',
    re: /\bBearer[ \t]+[A-Za-z0-9._~+/-]{20,}=*/gi,
  },
  {
    id: 'password_assignment',
    label: 'Inline password/secret assignment',
    re: /\b(?:password|passwd|client_secret|api_secret)[ \t]*[:=][ \t]*["']?[^\s"']{8,}["']?/gi,
  },
  {
    id: 'pem_private_key',
    label: 'PEM private key block',
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
  },
  {
    id: 'synthetic_demo_key',
    label: 'Synthetic demo secret marker',
    re: /\bSYNTHETIC_DEMO_KEY_[A-Z0-9_]{8,}\b/g,
  },
  {
    id: 'jwt_token',
    label: 'JWT bearer token',
    re: /\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
]);

function normalizeText(raw) {
  return String(raw || '')
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, '')
    .replace(/\r\n/g, '\n');
}

function redactToken(match, ruleId) {
  const len = match.length;
  return `[REDACTED:${ruleId}:len=${len}]`;
}

export function scanAndRedactDlp(text) {
  let redactedText = text;
  const findings = [];
  for (const rule of DLP_RULES) {
    let count = 0;
    const lengths = [];
    redactedText = redactedText.replace(rule.re, (m) => {
      count += 1;
      lengths.push(m.length);
      return redactToken(m, rule.id);
    });
    if (count > 0) {
      findings.push({
        ruleId: rule.id,
        label: rule.label,
        count,
        lengths,
        redacted: true,
      });
    }
  }
  return {
    findings,
    redactedText,
    totalMatches: findings.reduce((sum, f) => sum + f.count, 0),
  };
}

function extractHtmlCommentsSinglePass(text) {
  const comments = [];
  let idx = 0;
  while (comments.length < 32) {
    const start = text.indexOf('<!--', idx);
    if (start === -1) break;
    const end = text.indexOf('-->', start + 4);
    if (end === -1) {
      comments.push(text.slice(start + 4, start + 4000));
      break;
    }
    comments.push(text.slice(start + 4, end));
    idx = end + 3;
  }
  return comments;
}

export function scanPromptInjection(text) {
  const findings = [];
  const comments = extractHtmlCommentsSinglePass(text);
  for (const rule of INJECTION_RULES) {
    if (rule.re.test(text)) {
      const hiddenInComment = comments.some((c) => rule.re.test(c));
      findings.push({
        ruleId: rule.id,
        label: rule.label,
        hiddenInComment,
      });
    }
  }
  return findings;
}

function extractCandidateDomains(text) {
  const out = new Set();
  let truncated = false;
  const re = /[a-z0-9\u0080-\uFFFF][a-z0-9\u0080-\uFFFF.-]{1,120}\.[a-z]{2,24}/gi;
  for (const m of text.matchAll(re)) {
    const candidate = m[0].toLowerCase().replace(/^\.+|\.+$/g, '');
    if (candidate.length > 253 || candidate.includes('..')) continue;
    const labels = candidate.split('.');
    if (labels.length < 2 || labels.some((l) => !l || l.length > 63 || l.startsWith('-') || l.endsWith('-'))) {
      continue;
    }
    if (!out.has(candidate)) {
      if (out.size >= 50) {
        truncated = true;
        break;
      }
      out.add(candidate);
    }
  }
  return { domains: [...out], truncated };
}

function isMixedScriptOrPunycode(domain) {
  if (domain.includes('xn--')) return 'punycode';
  const hasLatin = /[a-z]/i.test(domain);
  const hasCyrillic = /[\u0400-\u04FF]/.test(domain);
  const hasGreek = /[\u0370-\u03FF]/.test(domain);
  if (hasLatin && (hasCyrillic || hasGreek)) return 'mixed_script_homoglyph';
  return null;
}

export function scanHomoglyphAndWire(text) {
  const { domains, truncated } = extractCandidateDomains(text);
  const homoglyphs = [];
  for (const domain of domains) {
    const scriptFlag = isMixedScriptOrPunycode(domain);
    if (scriptFlag) {
      homoglyphs.push({ domain, reason: scriptFlag, brand: null });
      continue;
    }
    const labels = domain.split('.');
    const regLabel = labels.length >= 2 ? labels[labels.length - 2] : labels[0];
    for (const check of LOOKALIKE_CHECKS) {
      if (check.match(regLabel) && !domain.endsWith(`.${check.brand}.com`) && domain !== `${check.brand}.com`) {
        homoglyphs.push({ domain, reason: 'lookalike_brand_domain', brand: check.brand });
        break;
      }
    }
  }
  const wireSignals = [];
  for (const rule of WIRE_CHANGE_RULES) {
    if (rule.re.test(text)) {
      wireSignals.push({ ruleId: rule.id, label: rule.label });
    }
  }
  return { domains, domainsTruncated: truncated, homoglyphs, wireSignals };
}

export function extractAllowlistedVendorHosts(domains) {
  const matched = new Set();
  for (const d of domains) {
    for (const allowed of ALLOWLISTED_VENDOR_HOSTS) {
      if (d === allowed || d.endsWith(`.${allowed}`)) {
        matched.add(allowed);
      }
    }
  }
  return [...matched].slice(0, LIMITS.MAX_VENDOR_HOSTS_PER_SCAN);
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalJson(item)).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return (
    '{' +
    keys
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`)
      .join(',') +
    '}'
  );
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function safeExcerpt(redactedText) {
  const clean = redactedText.replace(/\s+/g, ' ').trim();
  if (clean.length <= LIMITS.MAX_PREVIEW_CHARS) return clean;
  return clean.slice(0, LIMITS.MAX_PREVIEW_CHARS) + ' ...';
}

function validateGatewayUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.startsWith('http://sprite.internal/v1/gateway/')) {
    return null;
  }
  return rawUrl.replace(/\/+$/, '');
}

async function readBoundedBytes(response, maxBytes) {
  if (!response.body || typeof response.body.getReader !== 'function') {
    const ab = await response.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      const err = new Error('response_too_large');
      err.code = 'RESPONSE_TOO_LARGE';
      throw err;
    }
    return Buffer.from(ab);
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        const err = new Error('response_too_large');
        err.code = 'RESPONSE_TOO_LARGE';
        throw err;
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total);
}

function sha1Hex(input) {
  return crypto.createHash('sha1').update(input).digest('hex');
}

function sanitizeMetaText(input) {
  return scanAndRedactDlp(String(input || '')).redactedText.slice(0, 200);
}

async function fetchBoundedBytes(fetchImpl, url, options, maxBytes, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(url, {
      ...options,
      redirect: 'manual',
      signal: controller.signal,
    });
    if (response.status !== 200) {
      await response.body?.cancel?.().catch(() => {});
      return { status: response.status, bytes: null };
    }
    const bytes = await readBoundedBytes(response, maxBytes);
    return { status: 200, bytes };
  } finally {
    clearTimeout(timer);
  }
}

class BoundedRateLimiter {
  constructor(windowMs, maxKeys) {
    this.windowMs = windowMs;
    this.maxKeys = maxKeys;
    this.buckets = new Map();
  }

  check(key, maxRequests, now = Date.now()) {
    let entry = this.buckets.get(key);
    if (!entry || now - entry.start >= this.windowMs) {
      if (this.buckets.size >= this.maxKeys && !this.buckets.has(key)) {
        // Evict oldest key first
        const oldestKey = this.buckets.keys().next().value;
        if (oldestKey !== undefined) this.buckets.delete(oldestKey);
      }
      entry = { start: now, count: 0 };
    } else {
      // Refresh LRU insertion order
      this.buckets.delete(key);
    }
    entry.count += 1;
    this.buckets.set(key, entry);
    if (entry.count > maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.start + this.windowMs - now) / 1000));
      return { allowed: false, retryAfterSec };
    }
    return { allowed: true, retryAfterSec: 0 };
  }
}

class AuditLedger {
  constructor(dataDir, maxEntries = LIMITS.MAX_LEDGER_ENTRIES) {
    this.dataDir = dataDir;
    this.maxEntries = maxEntries;
    this.filePath = path.join(dataDir, 'audit_ledger.jsonl');
    this.entries = [];
    this.loadFailed = false;
    this._load();
  }

  _load() {
    try {
      fs.mkdirSync(this.dataDir, { recursive: true });
      if (!fs.existsSync(this.filePath)) return;
      const lines = fs.readFileSync(this.filePath, 'utf8').split('\n').filter(Boolean);
      const parsed = [];
      for (const line of lines.slice(-this.maxEntries)) {
        try {
          const obj = JSON.parse(line);
          if (obj && typeof obj === 'object' && typeof obj.receiptHash === 'string') {
            parsed.push(obj);
          }
        } catch {
          // Skip malformed historical line
        }
      }
      this.entries = parsed.slice(-this.maxEntries);
    } catch {
      this.entries = [];
      this.loadFailed = true;
    }
  }

  append(entry) {
    if (this.loadFailed) {
      throw Object.assign(new Error('ledger_unavailable'), { statusCode: 500 });
    }
    const next = [...this.entries, entry].slice(-this.maxEntries);
    this._persistAtomic(next);
    // Commit to memory ONLY after atomic persistence succeeds
    this.entries = next;
  }

  _persistAtomic(entriesList) {
    fs.mkdirSync(this.dataDir, { recursive: true });
    const tmp = `${this.filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    const body =
      entriesList.map((e) => JSON.stringify(e)).join('\n') + (entriesList.length ? '\n' : '');
    fs.writeFileSync(tmp, body, { mode: 0o600 });
    fs.renameSync(tmp, this.filePath);
  }

  list(limit = 25) {
    const safeLimit = Math.max(1, Math.min(this.maxEntries, limit));
    return this.entries.slice(-safeLimit).reverse();
  }

  get count() {
    return this.entries.length;
  }
}

function extractInlineHashes(html) {
  const styleHashes = [];
  const scriptHashes = [];
  for (const m of html.matchAll(/<style>([\s\S]*?)<\/style>/g)) {
    styleHashes.push(`'sha256-${crypto.createHash('sha256').update(m[1]).digest('base64')}'`);
  }
  for (const m of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
    scriptHashes.push(`'sha256-${crypto.createHash('sha256').update(m[1]).digest('base64')}'`);
  }
  return { styleHashes, scriptHashes };
}

function buildCspHeader(html) {
  const { styleHashes, scriptHashes } = extractInlineHashes(html);
  const styleSrc = styleHashes.length ? styleHashes.join(' ') : "'none'";
  const scriptSrc = scriptHashes.length ? scriptHashes.join(' ') : "'none'";
  return [
    "default-src 'none'",
    `script-src ${scriptSrc}`,
    `style-src ${styleSrc}`,
    "img-src 'self' data:",
    "connect-src 'self'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'none'",
  ].join('; ');
}

function applySecurityHeaders(res, extra = {}) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  for (const [k, v] of Object.entries(extra)) {
    res.setHeader(k, v);
  }
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  applySecurityHeaders(res, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.writeHead(statusCode);
  res.end(body);
}

function getClientKey(req) {
  // Prefer platform-injected Fly-Client-IP over spoofable X-Forwarded-For
  const flyIp = req.headers['fly-client-ip'];
  if (typeof flyIp === 'string' && flyIp.trim()) {
    return flyIp.trim().slice(0, 64);
  }
  return String(req.socket?.remoteAddress || 'unknown').slice(0, 64);
}

async function readJsonBody(req, maxBytes = LIMITS.MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.byteLength;
      if (total > maxBytes) {
        settled = true;
        const err = new Error('body_too_large');
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      const raw = Buffer.concat(chunks, total).toString('utf8');
      if (!raw.trim()) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          const err = new Error('invalid_json_object');
          err.statusCode = 400;
          reject(err);
          return;
        }
        resolve(parsed);
      } catch {
        const err = new Error('invalid_json');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', () => {
      if (settled) return;
      settled = true;
      const err = new Error('body_read_error');
      err.statusCode = 400;
      reject(err);
    });
  });
}

function scanEnvSecrets(envObj) {
  let keyHits = 0;
  let valueHits = 0;
  const entries = Object.entries(envObj || {});
  for (const [k, v] of entries) {
    if (SECRET_ENV_KEY_RE.test(k)) keyHits += 1;
    if (typeof v === 'string' && SECRET_VALUE_RE.test(v)) valueHits += 1;
  }
  return {
    totalKeys: entries.length,
    envSecretKeyHits: keyHits,
    envSecretValueHits: valueHits,
  };
}

function scanBoundedFs(rootDir, maxDepth = 2, maxEntries = 100) {
  let scanned = 0;
  let suspiciousNames = 0;
  let readErrors = 0;
  let truncated = false;
  const skipNames = new Set(['node_modules', '.git', 'audit_ledger.jsonl']);
  const suspiciousRe = /(?:^|\.)(?:env|pem|key|credentials|secrets?|id_rsa)$/i;

  function walk(dir, depth) {
    if (depth > maxDepth || truncated) return;
    let items;
    try {
      items = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      readErrors += 1;
      return;
    }
    for (const item of items) {
      if (scanned >= maxEntries) {
        truncated = true;
        return;
      }
      if (skipNames.has(item.name)) continue;
      scanned += 1;
      if (suspiciousRe.test(item.name)) suspiciousNames += 1;
      if (item.isDirectory() && depth < maxDepth) {
        walk(path.join(dir, item.name), depth + 1);
      }
    }
  }

  walk(rootDir, 0);
  return { scanned, suspiciousNames, readErrors, truncated };
}

export function createApp(options = {}) {
  const dataDir = options.dataDir || process.env.DATA_DIR || '/home/sprite/data';
  const folderName = options.folderName || process.env.BOX_FOLDER_NAME || DEFAULT_FOLDER_NAME;
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const nowFn = options.nowFn || (() => Date.now());
  const indexHtmlPath = options.indexHtmlPath || path.join(__dirname, 'index.html');
  const heroJpgPath = options.heroJpgPath || path.join(__dirname, 'hero.jpg');
  const rateGeneralMax = options.rateGeneralMax ?? LIMITS.RATE_GENERAL_MAX;
  const rateScanMax = options.rateScanMax ?? LIMITS.RATE_SCAN_MAX;
  const discoverConnectorsImpl = options.discoverConnectorsImpl || discoverConnectorsViaCli;

  const indexHtml = fs.readFileSync(indexHtmlPath, 'utf8');
  const cspHeader = buildCspHeader(indexHtml);
  const heroBytes = fs.existsSync(heroJpgPath) ? fs.readFileSync(heroJpgPath) : null;
  const ledger = new AuditLedger(dataDir, LIMITS.MAX_LEDGER_ENTRIES);
  const generalLimiter = new BoundedRateLimiter(LIMITS.RATE_WINDOW_MS, LIMITS.MAX_RATE_KEYS);
  const scanLimiter = new BoundedRateLimiter(LIMITS.RATE_WINDOW_MS, LIMITS.MAX_RATE_KEYS);

  let inFlight = 0;
  let connectorCache = { at: 0, data: null };
  let connectorInFlight = null;
  let filesCache = { at: 0, folderId: null, files: [] };
  let filesInFlight = null;

  async function discoverConnectorsViaCli() {
    const cli = fs.existsSync('/.sprite/bin/sprite-env')
      ? '/.sprite/bin/sprite-env'
      : 'sprite-env';
    const { stdout } = await execFileAsync(cli, ['connectors', 'list'], {
      timeout: 5000,
      maxBuffer: 2 * 1024 * 1024,
    });
    const parsed = JSON.parse(stdout);
    const list = Array.isArray(parsed?.connections)
      ? parsed.connections
      : Array.isArray(parsed?.connected)
        ? parsed.connected
        : [];
    const box = list.find((c) => c?.provider === 'box');
    const canary = list.find(
      (c) => c?.provider === 'custom_api' && c?.display_name === 'flint-canary-audit'
    );
    return {
      totalConnected: list.length,
      box: box
        ? {
            connected: true,
            displayName: String(box.display_name || 'Box'),
            provider: 'box',
            gatewayUrl: validateGatewayUrl(box.gateway_base_url),
            scopes: Array.isArray(box.scopes) ? box.scopes.slice(0, 20) : [],
          }
        : { connected: false, displayName: 'Box', provider: 'box', gatewayUrl: null, scopes: [] },
      canary: canary
        ? {
            connected: true,
            displayName: String(canary.display_name || 'flint-canary-audit'),
            provider: 'custom_api',
            gatewayUrl: validateGatewayUrl(canary.gateway_base_url),
          }
        : {
            connected: false,
            displayName: 'flint-canary-audit',
            provider: 'custom_api',
            gatewayUrl: null,
          },
    };
  }

  async function getConnectors(force = false) {
    const now = nowFn();
    if (!force && connectorCache.data && now - connectorCache.at < LIMITS.CONNECTOR_CACHE_TTL_MS) {
      return connectorCache.data;
    }
    if (connectorInFlight) return connectorInFlight;
    connectorInFlight = (async () => {
      try {
        const data = await discoverConnectorsImpl();
        connectorCache = { at: nowFn(), data };
        return data;
      } finally {
        connectorInFlight = null;
      }
    })();
    return connectorInFlight;
  }

  async function fetchBoxJson(gatewayUrl, apiPath) {
    const { status, bytes } = await fetchBoundedBytes(
      fetchImpl,
      `${gatewayUrl}${apiPath}`,
      { method: 'GET', headers: OUTBOUND_GATEWAY_HEADERS },
      LIMITS.MAX_JSON_RESPONSE_BYTES,
      LIMITS.FETCH_TIMEOUT_MS
    );
    if (status >= 300 && status < 400) {
      throw Object.assign(new Error('box_unexpected_redirect'), { statusCode: 502 });
    }
    if (status !== 200) {
      throw Object.assign(new Error(`box_http_${status}`), { statusCode: 502 });
    }
    return JSON.parse(bytes.toString('utf8'));
  }

  async function listFolderEntriesPaginated(gatewayUrl, folderId, fields, maxItems = 500) {
    const collected = [];
    let offset = 0;
    const pageSize = 100;
    while (collected.length < maxItems) {
      const page = await fetchBoxJson(
        gatewayUrl,
        `/2.0/folders/${folderId}/items?limit=${pageSize}&offset=${offset}&fields=${fields}`
      );
      const entries = Array.isArray(page?.entries) ? page.entries : [];
      collected.push(...entries);
      if (entries.length < pageSize) break;
      const total = Number(page?.total_count);
      offset += entries.length;
      if (Number.isFinite(total) && offset >= total) break;
    }
    return collected.slice(0, maxItems);
  }

  async function listDemoFiles(force = false) {
    const now = nowFn();
    if (!force && filesCache.folderId && now - filesCache.at < LIMITS.FILES_CACHE_TTL_MS) {
      return filesCache;
    }
    if (filesInFlight) return filesInFlight;
    filesInFlight = (async () => {
      try {
        const conns = await getConnectors();
        if (!conns.box?.gatewayUrl) {
          throw Object.assign(new Error('box_connector_unavailable'), { statusCode: 503 });
        }
        const rootEntries = await listFolderEntriesPaginated(
          conns.box.gatewayUrl,
          '0',
          'id,type,name'
        );
        const folder = rootEntries.find((e) => e?.type === 'folder' && e?.name === folderName);
        if (!folder || !/^\d{1,24}$/.test(String(folder.id || ''))) {
          throw Object.assign(new Error('demo_folder_not_found'), { statusCode: 502 });
        }
        const folderId = String(folder.id);
        const rawItems = await listFolderEntriesPaginated(
          conns.box.gatewayUrl,
          folderId,
          'id,type,name,size,sha1,modified_at'
        );
        const files = rawItems
          .filter((item) => item?.type === 'file' && /^\d{1,24}$/.test(String(item.id || '')))
          .map((item) => ({
            id: String(item.id),
            name: sanitizeMetaText(item.name || 'unnamed'),
            size: Number.isFinite(Number(item.size)) ? Number(item.size) : 0,
            sha1: typeof item.sha1 === 'string' && /^[a-f0-9]{40}$/i.test(item.sha1) ? item.sha1 : null,
            modifiedAt: typeof item.modified_at === 'string' ? item.modified_at : null,
          }));
        filesCache = { at: nowFn(), folderId, files };
        return filesCache;
      } finally {
        filesInFlight = null;
      }
    })();
    return filesInFlight;
  }

  async function probeVendorTls(canaryGatewayUrl, host) {
    if (!canaryGatewayUrl) {
      return {
        host,
        ok: false,
        verdict: 'WARN',
        posture: 'CONNECTOR_UNAVAILABLE',
        protocol: null,
        selectedGroup: null,
        httpsPqcReady: false,
        surfaceVerdict: null,
        checkedAt: new Date(nowFn()).toISOString(),
      };
    }
    try {
      const { status, bytes } = await fetchBoundedBytes(
        fetchImpl,
        `${canaryGatewayUrl}/api/audit-brief?host=${encodeURIComponent(host)}`,
        { method: 'GET', headers: OUTBOUND_GATEWAY_HEADERS },
        LIMITS.MAX_CANARY_RESPONSE_BYTES,
        LIMITS.CANARY_TIMEOUT_MS
      );
      if (status !== 200) {
        return {
          host,
          ok: false,
          verdict: 'WARN',
          posture: `UPSTREAM_HTTP_${status}`,
          protocol: null,
          selectedGroup: null,
          httpsPqcReady: false,
          surfaceVerdict: null,
          checkedAt: new Date(nowFn()).toISOString(),
        };
      }
      const data = JSON.parse(bytes.toString('utf8'));
      const pqc = data?.livePqc || {};
      const probedMs = typeof pqc.probedAt === 'string' ? Date.parse(pqc.probedAt) : NaN;
      const hostMatches = pqc.host === host;
      const fresh = Number.isFinite(probedMs) && Math.abs(nowFn() - probedMs) <= LIMITS.CANARY_MAX_AGE_MS;
      const ready = Boolean(
        pqc.ok === true &&
          data?.bearerVerified === true &&
          hostMatches &&
          fresh &&
          pqc.protocol === 'TLSv1.3' &&
          pqc.httpsPqcReady === true &&
          pqc.selectedGroup === 'X25519MLKEM768'
      );
      return {
        host,
        ok: Boolean(pqc.ok),
        verdict: ready ? 'PASS' : 'WARN',
        posture: String(pqc.posture || 'UNKNOWN').slice(0, 64),
        protocol: typeof pqc.protocol === 'string' ? pqc.protocol.slice(0, 32) : null,
        selectedGroup: typeof pqc.selectedGroup === 'string' ? pqc.selectedGroup.slice(0, 64) : null,
        httpsPqcReady: Boolean(pqc.httpsPqcReady),
        surfaceVerdict: typeof pqc.surfaceVerdict === 'string' ? pqc.surfaceVerdict.slice(0, 64) : null,
        bearerVerified: Boolean(data?.bearerVerified),
        checkedAt: typeof pqc.probedAt === 'string' ? pqc.probedAt : new Date(nowFn()).toISOString(),
      };
    } catch {
      return {
        host,
        ok: false,
        verdict: 'WARN',
        posture: 'PROBE_FAILED',
        protocol: null,
        selectedGroup: null,
        httpsPqcReady: false,
        surfaceVerdict: null,
        checkedAt: new Date(nowFn()).toISOString(),
      };
    }
  }

  async function scanFileById(fileId) {
    // Revalidate folder membership on every scan so moved files cannot pass via stale cache
    const listing = await listDemoFiles(true);
    const fileMeta = listing.files.find((f) => f.id === fileId);
    if (!fileMeta) {
      throw Object.assign(new Error('file_not_in_demo_folder'), { statusCode: 403 });
    }

    const conns = await getConnectors();
    if (!conns.box?.gatewayUrl) {
      throw Object.assign(new Error('box_connector_unavailable'), { statusCode: 503 });
    }

    const { status, bytes: rawBytes } = await fetchBoundedBytes(
      fetchImpl,
      `${conns.box.gatewayUrl}/2.0/files/${fileMeta.id}/content`,
      { method: 'GET', headers: OUTBOUND_GATEWAY_HEADERS },
      LIMITS.MAX_BOX_FILE_BYTES,
      LIMITS.FETCH_TIMEOUT_MS
    );
    if (status >= 300 && status < 400) {
      throw Object.assign(new Error('box_unexpected_redirect'), { statusCode: 502 });
    }
    if (status !== 200) {
      throw Object.assign(new Error(`box_content_http_${status}`), { statusCode: 502 });
    }

    const contentSha256 = sha256Hex(rawBytes);
    const computedSha1 = sha1Hex(rawBytes);
    const versionMismatch = Boolean(fileMeta.sha1 && computedSha1 !== fileMeta.sha1);

    // Fail-safe on binary / invalid UTF-8 content (never silently PASS uninspectable bytes)
    let isValidUtf8Text = !rawBytes.includes(0);
    let decoded = '';
    if (isValidUtf8Text) {
      try {
        decoded = new TextDecoder('utf-8', { fatal: true }).decode(rawBytes);
      } catch {
        isValidUtf8Text = false;
        decoded = rawBytes.toString('utf8');
      }
    } else {
      decoded = rawBytes.toString('utf8');
    }
    const text = normalizeText(decoded);

    // Layer 1: Indirect prompt-injection detector
    const injectionFindings = scanPromptInjection(text);
    const layer1 = {
      id: 'prompt_injection',
      name: 'Indirect Prompt-Injection Firewall',
      verdict: injectionFindings.length > 0 ? 'QUARANTINE' : 'PASS',
      findingCount: injectionFindings.length,
      findings: injectionFindings,
      summary:
        injectionFindings.length > 0
          ? `Blocked ${injectionFindings.length} indirect prompt-injection directive(s).`
          : 'No prompt-injection or override directives detected.',
    };

    // Layer 3: DLP secret-leak scanner FIRST (ALWAYS redacted before extracting display metadata!)
    const dlp = scanAndRedactDlp(text);
    const layer3 = {
      id: 'dlp_secrets',
      name: 'DLP Secret-Leak Scanner & Redactor',
      verdict: dlp.totalMatches > 0 ? 'QUARANTINE' : 'PASS',
      findingCount: dlp.totalMatches,
      redacted: dlp.totalMatches > 0,
      findings: dlp.findings,
      summary:
        dlp.totalMatches > 0
          ? `Detected and redacted ${dlp.totalMatches} secret-shaped token(s) before output.`
          : '0 secret-shaped credentials detected.',
    };

    // Layer 2: Homoglyph / lookalike domain & wire-change detector (on redacted text)
    const hw = scanHomoglyphAndWire(dlp.redactedText);
    const sanitizedHomoglyphs = hw.homoglyphs.map((h) => ({
      ...h,
      domain: sanitizeMetaText(h.domain),
    }));
    const layer2Critical =
      sanitizedHomoglyphs.length > 0 ||
      hw.wireSignals.length >= 2 ||
      versionMismatch;
    const layer2Warn =
      !layer2Critical && (hw.wireSignals.length === 1 || hw.domainsTruncated || !isValidUtf8Text);
    const layer2Verdict = layer2Critical ? 'QUARANTINE' : layer2Warn ? 'WARN' : 'PASS';
    const layer2 = {
      id: 'homoglyph_wire',
      name: 'Homoglyph Domain & Wire-Change Guard',
      verdict: layer2Verdict,
      domainsScanned: hw.domains.length,
      domainsTruncated: hw.domainsTruncated,
      utf8Inspectable: isValidUtf8Text,
      versionSha1Matched: fileMeta.sha1 ? !versionMismatch : null,
      homoglyphs: sanitizedHomoglyphs,
      wireSignals: hw.wireSignals,
      summary: versionMismatch
        ? 'File SHA-1 mismatch between Box listing and fetched content; quarantined.'
        : layer2Critical
          ? `Flagged ${sanitizedHomoglyphs.length} lookalike/homoglyph domain(s) and ${hw.wireSignals.length} wire-change signal(s).`
          : !isValidUtf8Text
            ? 'Binary or non-UTF-8 content detected; manual review required.'
            : hw.domainsTruncated
              ? 'Domain scan truncated at 50 entries; inspect remaining domains.'
              : layer2Warn
                ? 'Single wire-change phrase observed; verify counterparty out-of-band.'
                : `Clean across ${hw.domains.length} referenced domain(s); no bank-change hijacks.`,
    };

    // Layer 4: Cross-connector live vendor TLS posture (flint-canary-audit)
    const vendorHosts = extractAllowlistedVendorHosts(hw.domains);
    const vendorResults = [];
    for (const host of vendorHosts) {
      vendorResults.push(await probeVendorTls(conns.canary?.gatewayUrl || null, host));
    }
    let layer4Verdict = 'PASS';
    let layer4Summary = 'No allowlisted vendor domains referenced in document.';
    if (vendorResults.length > 0) {
      const allPqc = vendorResults.every((r) => r.verdict === 'PASS');
      layer4Verdict = allPqc ? 'PASS' : 'WARN';
      layer4Summary = allPqc
        ? `All ${vendorResults.length} referenced vendor(s) negotiated live TLS 1.3 X25519MLKEM768.`
        : `${vendorResults.filter((r) => r.verdict !== 'PASS').length}/${vendorResults.length} vendor(s) classical-only TLS or probe degraded.`;
    }
    const layer4 = {
      id: 'vendor_tls_pqc',
      name: 'Cross-Connector Live Vendor TLS Posture',
      verdict: layer4Verdict,
      vendorsChecked: vendorResults.length,
      vendors: vendorResults,
      summary: layer4Summary,
    };

    // Deterministic aggregate verdict
    const verdicts = [layer1.verdict, layer2.verdict, layer3.verdict, layer4.verdict];
    const verdict = verdicts.includes('QUARANTINE')
      ? 'QUARANTINE'
      : verdicts.includes('WARN')
        ? 'WARN'
        : 'PASS';

    const scannedAt = new Date(nowFn()).toISOString();
    const receiptCore = {
      receiptVersion: '1.0',
      receiptId: crypto.randomUUID(),
      scannedAt,
      appVersion: APP_VERSION,
      folderName,
      fileId: fileMeta.id,
      fileName: fileMeta.name,
      byteLength: rawBytes.byteLength,
      boxSha1: fileMeta.sha1,
      contentSha256,
      verdict,
      layers: {
        promptInjection: {
          verdict: layer1.verdict,
          findingCount: layer1.findingCount,
          ruleIds: layer1.findings.map((f) => f.ruleId),
        },
        homoglyphWire: {
          verdict: layer2.verdict,
          homoglyphDomains: layer2.homoglyphs.map((h) => h.domain),
          wireRuleIds: layer2.wireSignals.map((w) => w.ruleId),
        },
        dlpSecrets: {
          verdict: layer3.verdict,
          findingCount: layer3.findingCount,
          ruleIds: layer3.findings.map((f) => f.ruleId),
          redacted: layer3.redacted,
        },
        vendorTlsPqc: {
          verdict: layer4.verdict,
          vendors: vendorResults.map((v) => ({
            host: v.host,
            verdict: v.verdict,
            protocol: v.protocol,
            selectedGroup: v.selectedGroup,
            posture: v.posture,
          })),
        },
      },
      boxAi: {
        supported: false,
        note: BOX_AI_HONEST_NOTE,
      },
      outboundAuthHeaderSetByApp: Object.keys(OUTBOUND_GATEWAY_HEADERS).some((h) =>
        /^authorization$/i.test(h)
      ),
    };
    const receiptHash = sha256Hex(canonicalJson(receiptCore));
    const receipt = { ...receiptCore, receiptHash };

    // Append bounded FIFO-200 NVMe entry (ZERO client IPs, ZERO raw file text, ZERO secrets)
    ledger.append({
      receiptId: receipt.receiptId,
      receiptHash: receipt.receiptHash,
      scannedAt: receipt.scannedAt,
      fileId: receipt.fileId,
      fileName: receipt.fileName,
      byteLength: receipt.byteLength,
      contentSha256: receipt.contentSha256,
      verdict: receipt.verdict,
      layerSummary: {
        promptInjection: layer1.verdict,
        homoglyphWire: layer2.verdict,
        dlpSecrets: layer3.verdict,
        vendorTlsPqc: layer4.verdict,
      },
      vendors: vendorResults.map((v) => ({
        host: v.host,
        selectedGroup: v.selectedGroup,
        verdict: v.verdict,
      })),
    });

    return {
      ok: true,
      file: {
        id: fileMeta.id,
        name: fileMeta.name,
        size: rawBytes.byteLength,
        sha1: fileMeta.sha1,
        contentSha256,
      },
      verdict,
      layers: [layer1, layer2, layer3, layer4],
      redactedPreview: safeExcerpt(dlp.redactedText),
      boxAi: receiptCore.boxAi,
      receipt,
    };
  }

  async function buildIsolationReport() {
    const envScan = scanEnvSecrets(process.env);
    let procReadOk = false;
    let procEntries = null;
    let procSecretHits = null;
    let procErrorCode = null;
    try {
      const raw = fs.readFileSync('/proc/self/environ', 'utf8');
      const entries = raw.split('\0').filter(Boolean);
      let hits = 0;
      for (const entry of entries) {
        const idx = entry.indexOf('=');
        const k = idx === -1 ? entry : entry.slice(0, idx);
        const v = idx === -1 ? '' : entry.slice(idx + 1);
        if (SECRET_ENV_KEY_RE.test(k) || SECRET_VALUE_RE.test(v)) hits += 1;
      }
      procReadOk = true;
      procEntries = entries.length;
      procSecretHits = hits;
    } catch (err) {
      procReadOk = false;
      procErrorCode = String(err?.code || 'read_failed').slice(0, 32);
    }

    const outboundAuthHeaderSetByApp = Object.keys(OUTBOUND_GATEWAY_HEADERS).some((h) =>
      /^authorization$/i.test(h)
    );

    let connectors = [];
    let connectorDiscoveryOk = false;
    try {
      const c = await getConnectors();
      connectorDiscoveryOk = true;
      connectors = [
        {
          name: c.box.displayName,
          provider: c.box.provider,
          connected: Boolean(c.box.connected && c.box.gatewayUrl),
        },
        {
          name: c.canary.displayName,
          provider: c.canary.provider,
          connected: Boolean(c.canary.connected && c.canary.gatewayUrl),
        },
      ];
    } catch {
      connectorDiscoveryOk = false;
    }

    const fsScan = scanBoundedFs(dataDir, 2, 100);
    const coverageComplete =
      procReadOk && connectorDiscoveryOk && fsScan.readErrors === 0 && !fsScan.truncated;
    const clean =
      coverageComplete &&
      envScan.envSecretKeyHits === 0 &&
      envScan.envSecretValueHits === 0 &&
      !outboundAuthHeaderSetByApp &&
      procSecretHits === 0 &&
      fsScan.suspiciousNames === 0 &&
      connectors.every((c) => c.connected);

    return {
      ok: true,
      verdict: clean ? 'PASS' : !coverageComplete ? 'INCONCLUSIVE' : 'FAIL',
      envSecretKeyHits: envScan.envSecretKeyHits,
      envSecretValueHits: envScan.envSecretValueHits,
      envTotalKeys: envScan.totalKeys,
      outboundAuthHeaderSetByApp,
      outboundHeaderNames: Object.keys(OUTBOUND_GATEWAY_HEADERS),
      procCheck: {
        procReadOk,
        procEntries,
        procSecretHits,
        procErrorCode,
      },
      fsCheck: fsScan,
      connectorDiscoveryOk,
      connectors,
      checkedAt: new Date(nowFn()).toISOString(),
    };
  }

  async function handleRequest(req, res) {
    let counted = false;
    try {
      if (inFlight >= LIMITS.MAX_IN_FLIGHT) {
        sendJson(res, 503, { ok: false, error: 'server_busy' }, { 'Retry-After': '2' });
        return;
      }
      inFlight += 1;
      counted = true;

      const parsedUrl = new URL(req.url || '/', 'http://localhost');
      const pathname = parsedUrl.pathname;
      const method = (req.method || 'GET').toUpperCase();

      if (method === 'GET' && pathname === '/') {
        applySecurityHeaders(res, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': cspHeader,
          'Cache-Control': 'no-cache',
        });
        res.writeHead(200);
        res.end(indexHtml);
        return;
      }

      if (method === 'GET' && pathname === '/favicon.ico') {
        applySecurityHeaders(res, { 'Cache-Control': 'public, max-age=86400' });
        res.writeHead(204);
        res.end();
        return;
      }

      if (method === 'GET' && pathname === '/hero.jpg') {
        if (!heroBytes) {
          sendJson(res, 404, { ok: false, error: 'not_found' });
          return;
        }
        applySecurityHeaders(res, {
          'Content-Type': 'image/jpeg',
          'Cache-Control': 'public, max-age=3600',
        });
        res.writeHead(200);
        res.end(heroBytes);
        return;
      }

      // Per-IP rate limit on API routes
      if (pathname.startsWith('/api/')) {
        const clientKey = getClientKey(req);
        const gLimit = generalLimiter.check(clientKey, rateGeneralMax, nowFn());
        if (!gLimit.allowed) {
          sendJson(
            res,
            429,
            { ok: false, error: 'rate_limited' },
            { 'Retry-After': String(gLimit.retryAfterSec) }
          );
          return;
        }
      }

      if (method === 'GET' && pathname === '/api/health') {
        let connectorCount = 0;
        try {
          const conns = await getConnectors();
          connectorCount = conns.totalConnected;
        } catch {
          connectorCount = 0;
        }
        sendJson(res, 200, {
          ok: true,
          version: APP_VERSION,
          folderName,
          connectorCount,
          ledgerCount: ledger.count,
          boxAiSupported: false,
          boxAiNote: BOX_AI_HONEST_NOTE,
          checkedAt: new Date(nowFn()).toISOString(),
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/box/files') {
        const listing = await listDemoFiles(false);
        sendJson(res, 200, {
          ok: true,
          folderName,
          fileCount: listing.files.length,
          files: listing.files,
          boxAiSupported: false,
          boxAiNote: BOX_AI_HONEST_NOTE,
          cachedAt: new Date(listing.at).toISOString(),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/box/scan') {
        const clientKey = getClientKey(req);
        const sLimit = scanLimiter.check(clientKey, rateScanMax, nowFn());
        if (!sLimit.allowed) {
          sendJson(
            res,
            429,
            { ok: false, error: 'scan_rate_limited' },
            { 'Retry-After': String(sLimit.retryAfterSec) }
          );
          return;
        }
        const body = await readJsonBody(req, LIMITS.MAX_BODY_BYTES);
        if (!Object.hasOwn(body, 'fileId') || typeof body.fileId !== 'string') {
          sendJson(res, 400, { ok: false, error: 'missing_file_id' });
          return;
        }
        const fileId = body.fileId.trim();
        if (!/^\d{1,24}$/.test(fileId)) {
          sendJson(res, 400, { ok: false, error: 'invalid_file_id' });
          return;
        }
        const result = await scanFileById(fileId);
        sendJson(res, 200, result);
        return;
      }

      if (method === 'GET' && pathname === '/api/ledger') {
        const limitRaw = parsedUrl.searchParams.get('limit');
        let limit = 25;
        if (limitRaw !== null) {
          if (!/^\d+$/.test(limitRaw)) {
            sendJson(res, 400, { ok: false, error: 'invalid_limit' });
            return;
          }
          limit = Number.parseInt(limitRaw, 10);
          if (!Number.isFinite(limit) || limit < 1 || limit > LIMITS.MAX_LEDGER_ENTRIES) {
            sendJson(res, 400, { ok: false, error: 'invalid_limit' });
            return;
          }
        }
        sendJson(res, 200, {
          ok: true,
          count: ledger.count,
          maxEntries: LIMITS.MAX_LEDGER_ENTRIES,
          entries: ledger.list(limit),
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/isolation') {
        const report = await buildIsolationReport();
        sendJson(res, 200, report);
        return;
      }

      sendJson(res, 404, { ok: false, error: 'not_found' });
    } catch (err) {
      const code = Number.isInteger(err?.statusCode) ? err.statusCode : 500;
      const safeError =
        code === 400
          ? 'bad_request'
          : code === 403
            ? 'file_not_allowed'
            : code === 413
              ? 'payload_too_large'
              : code === 502
                ? 'upstream_error'
                : code === 503
                  ? 'connector_unavailable'
                  : 'internal_error';
      if (!res.headersSent) {
        sendJson(res, code, { ok: false, error: safeError });
      } else {
        res.end();
      }
    } finally {
      if (counted) inFlight -= 1;
    }
  }

  return { handleRequest, ledger, cspHeader };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const port = Number.parseInt(process.env.PORT || '8080', 10);
  const host = process.env.HOST || '0.0.0.0';
  const app = createApp();
  const server = http.createServer(app.handleRequest);
  server.headersTimeout = 15000;
  server.requestTimeout = 30000;
  server.listen(port, host, () => {
    process.stdout.write(`Flint Box-Seal v${APP_VERSION} listening on http://${host}:${port}\n`);
  });
}
