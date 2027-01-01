/**
 * Universal web security linter & browser protection heuristics.
 *
 * Pure JS (no `chrome.*`, no DOM) so every rule is unit-testable in Node and
 * runs 100% locally on the user's CPU inside the active tab snapshot.
 */

import { isPlaceholderSecret, redact, SEVERITY_CRITICAL, SEVERITY_WARNING, PASSPORT_COOKIE } from './scan.js';

export const UNIVERSAL_SECRET_PATTERNS = [
  { kind: 'stripe_secret_key', provider: 'Stripe', pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}/g, severity: SEVERITY_CRITICAL },
  { kind: 'aws_access_key', provider: 'AWS', pattern: /\bAKIA[0-9A-Z]{16}\b/g, severity: SEVERITY_CRITICAL },
  { kind: 'github_token', provider: 'GitHub', pattern: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})/g, severity: SEVERITY_CRITICAL },
  { kind: 'openai_api_key', provider: 'OpenAI', pattern: /\bsk-proj-[A-Za-z0-9_-]{20,}/g, severity: SEVERITY_CRITICAL },
  { kind: 'anthropic_api_key', provider: 'Anthropic', pattern: /\bsk-ant-api[A-Za-z0-9_-]{20,}/g, severity: SEVERITY_CRITICAL },
  { kind: 'slack_token', provider: 'Slack', pattern: /\bxox[baprs]-[0-9]{10,}-[A-Za-z0-9-]{16,}/g, severity: SEVERITY_CRITICAL },
  { kind: 'private_key_pem', provider: 'Private Key', pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, severity: SEVERITY_CRITICAL },
];

export const THREAT_PATTERNS = [
  {
    kind: 'obfuscated_eval',
    title: 'Obfuscated runtime code execution',
    detail: 'Detected eval/Function decoding base64 payloads at runtime — a common pattern in web skimmers and injected malware.',
    pattern: /\b(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(/g,
    severity: SEVERITY_WARNING,
  },
  {
    kind: 'document_write_unescape',
    title: 'Obfuscated DOM injection',
    detail: 'Detected document.write() with encoded strings, commonly used to inject hidden scripts or phishing overlays.',
    pattern: /\bdocument\.write\s*\(\s*(?:unescape|atob|decodeURIComponent)\s*\(/g,
    severity: SEVERITY_WARNING,
  },
];

const SENSITIVE_COOKIE_RE = /(?:^|[_-])(session|sessid|token|jwt|auth|access_token|id_token)(?:$|[_-])/i;

// Double-submit CSRF cookies and client-side analytics/attribution cookies
// (e.g. Laravel XSRF-TOKEN, WooCommerce Sourcebuster sbjs_session, Hotjar _hjSession)
// are intentionally created/read by frontend JavaScript and are NOT auth sessions.
const NON_AUTH_COOKIE_RE = /^(?:xsrf|csrf)[_-]?token$|^(?:_csrf|csrftoken|__host-csrf|__secure-csrf|sbjs_session|_hjSession|_hjSessionUser|ajs_|mp_|ph_|_ga|_gid|_clsk|wp-settings)/i;

function lineOf(body, index) {
  let line = 1;
  for (let i = 0; i < index; i += 1) {
    if (body.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

/**
 * Scan sources for universal third-party secret leaks (Stripe, AWS, GitHub, etc.).
 * Values are always redacted before returning.
 */
export function scanUniversalSecrets(sources) {
  const seen = new Set();
  const findings = [];

  for (const source of Array.isArray(sources) ? sources : []) {
    const body = String(source?.body ?? '');
    if (body === '') continue;

    for (const rule of UNIVERSAL_SECRET_PATTERNS) {
      const expr = new RegExp(rule.pattern.source, rule.pattern.flags);
      let match;
      while ((match = expr.exec(body)) !== null) {
        if (isPlaceholderSecret(match[0])) {
          if (match[0].length === 0) expr.lastIndex += 1;
          continue;
        }
        const redacted = redact(match[0]);
        const dedupeKey = `${rule.kind}:${redacted}:${source.url ?? source.label}`;
        if (!seen.has(dedupeKey)) {
          seen.add(dedupeKey);
          findings.push({
            severity: rule.severity,
            kind: rule.kind,
            provider: rule.provider,
            redacted,
            label: source.label,
            url: source.url,
            line: lineOf(body, match.index),
          });
        }
        if (match[0].length === 0) expr.lastIndex += 1;
      }
    }
  }

  return findings;
}

/**
 * Scan page sources and metadata for browser-level threats and posture issues:
 * - Non-HTTPS transport
 * - Obfuscated skimmer / injection patterns
 * - Auth/session cookies exposed to JavaScript (missing HttpOnly)
 */
export function scanBrowserThreats({ sources = [], cookies = [], url = '' } = {}) {
  const threats = [];

  if (typeof url === 'string' && url.startsWith('http://') && !/^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/.test(url)) {
    threats.push({
      severity: SEVERITY_WARNING,
      kind: 'insecure_transport',
      title: 'Unencrypted HTTP connection',
      detail: 'This page is served over plain HTTP. Passwords, cookies, and page content can be read or modified in transit.',
      where: url,
    });
  }

  const seenPatterns = new Set();
  for (const source of Array.isArray(sources) ? sources : []) {
    // Only scan executable JS sources for eval/document.write skimmers —
    // never prose or documentation inside HTML markup.
    if (source?.label === 'page markup') continue;

    const body = String(source?.body ?? '');
    if (body === '') continue;

    for (const rule of THREAT_PATTERNS) {
      const expr = new RegExp(rule.pattern.source, rule.pattern.flags);
      const match = expr.exec(body);
      if (match) {
        // Ignore quoted documentation/example strings (e.g. "eval(atob(...))")
        const prevChar = match.index > 0 ? body[match.index - 1] : '';
        if (prevChar === '"' || prevChar === '\'' || prevChar === '`') continue;

        const key = `${rule.kind}:${source.label}`;
        if (!seenPatterns.has(key)) {
          seenPatterns.add(key);
          threats.push({
            severity: rule.severity,
            kind: rule.kind,
            title: rule.title,
            detail: rule.detail,
            where: `${source.label} · line ${lineOf(body, match.index)}`,
          });
        }
      }
    }
  }

  const exposedAuthCookies = (Array.isArray(cookies) ? cookies : [])
    .map((c) => String(c?.name ?? ''))
    .filter((name) => name && name !== PASSPORT_COOKIE && !NON_AUTH_COOKIE_RE.test(name) && SENSITIVE_COOKIE_RE.test(name));

  if (exposedAuthCookies.length > 0) {
    threats.push({
      severity: SEVERITY_WARNING,
      kind: 'readable_auth_cookie',
      title: 'Auth cookie readable by JavaScript',
      detail: `Exposed in document.cookie without HttpOnly: ${exposedAuthCookies.slice(0, 5).join(', ')}. Any XSS or third-party script can read it.`,
      where: 'document.cookie',
    });
  }

  return threats;
}

/**
 * Compute a deterministic local security grade (A–F) for the active page.
 */
export function gradePage({ findings = [], threats = [], incomplete = false } = {}) {
  const criticalCount = findings.filter((f) => f.severity === SEVERITY_CRITICAL).length
    + threats.filter((t) => t.severity === SEVERITY_CRITICAL).length;
  const warningCount = findings.filter((f) => f.severity === SEVERITY_WARNING).length
    + threats.filter((t) => t.severity === SEVERITY_WARNING).length;

  if (criticalCount > 0) {
    return { grade: 'F', label: 'Critical exposure', score: Math.max(0, 25 - (criticalCount - 1) * 10) };
  }

  if (incomplete && warningCount === 0) {
    return { grade: '—', label: 'Not fully scanned', score: null };
  }

  if (warningCount >= 3) {
    return { grade: 'D', label: 'Multiple security warnings', score: 55 };
  }

  if (warningCount === 2) {
    return { grade: 'C', label: 'Security warnings found', score: 70 };
  }

  if (warningCount === 1) {
    return { grade: 'B', label: 'Minor warning', score: 85 };
  }

  return { grade: 'A', label: 'Linted clean', score: 100 };
}
