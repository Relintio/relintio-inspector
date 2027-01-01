/**
 * Relintio Guard — Lightweight passive tab watcher (`document_idle`).
 *
 * Runs 100% locally with zero network requests and zero DOM mutations.
 * Checks the active page for obvious critical credential leaks, obfuscated
 * web-skimmer sinks, exposed non-HttpOnly auth cookies, or unencrypted HTTP
 * transport, then notifies `background.js` to badge the toolbar icon.
 */
(() => {
  if (window.top !== window) return;

  const MAX_SCAN_CHARS = 300_000;

  const SECRET_PATTERNS = [
    /\bUP_(?:LIVE|TEST)_[A-Za-z0-9_-]{8,}/g,
    /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}/g,
    /\bAKIA[0-9A-Z]{16}\b/g,
    /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})/g,
    /\bsk-proj-[A-Za-z0-9_-]{20,}/g,
    /\bsk-ant-api[A-Za-z0-9_-]{20,}/g,
    /\bxox[baprs]-[0-9]{10,}-[A-Za-z0-9-]{16,}/g,
    /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
  ];

  const SKIMMER_PATTERNS = [
    /\b(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(/g,
    /\bdocument\.write\s*\(\s*(?:unescape|atob|decodeURIComponent)\s*\(/g,
  ];

  const PLACEHOLDER_RE = /(?:xxxx|placeholder|your[_-]?key|demo[_-]?example|demo[_-]?key|redacted)/i;
  const SENSITIVE_COOKIE_RE = /(?:^|[_-])(session|sessid|token|jwt|auth|access_token|id_token)(?:$|[_-])/i;
  const NON_AUTH_COOKIE_RE = /^(?:xsrf|csrf)[_-]?token$|^(?:_csrf|csrftoken|__host-csrf|__secure-csrf|sbjs_session|_hjSession|_hjSessionUser|ajs_|mp_|ph_|_ga|_gid|_clsk|wp-settings)/i;

  function scanLightweight() {
    const criticalKeys = new Set();
    let warningCount = 0;

    // 1. Plain HTTP transport (excluding localhost / 127.0.0.1)
    if (
      location.protocol === 'http:'
      && !/^(?:localhost|127\.0\.0\.1)$/i.test(location.hostname)
    ) {
      warningCount += 1;
    }

    // 2. Exposed auth/session cookies (excluding CSRF/XSRF double-submit cookies)
    try {
      const cookies = (document.cookie || '')
        .split(';')
        .map((part) => part.split('=')[0].trim())
        .filter(Boolean);

      if (cookies.includes('relintio_passport')) {
        warningCount += 1;
      }

      const exposedAuth = cookies.filter(
        (name) => name !== 'relintio_passport' && !NON_AUTH_COOKIE_RE.test(name) && SENSITIVE_COOKIE_RE.test(name),
      );
      if (exposedAuth.length > 0) {
        warningCount += 1;
      }
    } catch {
      // Restricted document.cookie access (e.g. sandboxed frame)
    }

    // 3. Inline scripts (secrets + skimmer sinks)
    const scripts = document.querySelectorAll('script:not([src])');
    let scannedSkimmer = false;
    for (const script of scripts) {
      const body = (script.textContent || '').slice(0, MAX_SCAN_CHARS);
      if (!body) continue;

      for (const re of SECRET_PATTERNS) {
        const expr = new RegExp(re.source, re.flags);
        let m;
        while ((m = expr.exec(body)) !== null) {
          if (!PLACEHOLDER_RE.test(m[0])) {
            criticalKeys.add(m[0].slice(0, 16));
          }
          if (m[0].length === 0) expr.lastIndex += 1;
        }
      }

      if (!scannedSkimmer) {
        for (const re of SKIMMER_PATTERNS) {
          const expr = new RegExp(re.source, re.flags);
          const m = expr.exec(body);
          if (m) {
            const prev = m.index > 0 ? body[m.index - 1] : '';
            if (prev !== '"' && prev !== '\'' && prev !== '`') {
              warningCount += 1;
              scannedSkimmer = true;
              break;
            }
          }
        }
      }
    }

    // 4. Non-code HTML markup (attributes, hidden inputs — excluding <script>, <pre>, <code>, <textarea>)
    try {
      const rawHtml = (document.documentElement?.outerHTML || '').slice(0, MAX_SCAN_CHARS);
      const cleanMarkup = rawHtml
        .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
        .replace(/<(?:pre|code|textarea)\b[^>]*>[\s\S]*?<\/(?:pre|code|textarea)>/gi, '');

      for (const re of SECRET_PATTERNS) {
        const expr = new RegExp(re.source, re.flags);
        let m;
        while ((m = expr.exec(cleanMarkup)) !== null) {
          if (!PLACEHOLDER_RE.test(m[0])) {
            criticalKeys.add(m[0].slice(0, 16));
          }
          if (m[0].length === 0) expr.lastIndex += 1;
        }
      }
    } catch {
      // Ignore DOM serialization edge cases
    }

    try {
      chrome.runtime.sendMessage({
        type: 'relintio:tab_signal',
        criticalCount: criticalKeys.size,
        warningCount,
      });
    } catch {
      // Extension context may be invalidated during reload
    }
  }

  scanLightweight();
})();
