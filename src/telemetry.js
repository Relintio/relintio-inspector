/**
 * Opt-in anonymized threat telemetry for Relintio Hive Mind.
 *
 * Privacy contract:
 * - Off by default (`optedIn: false`).
 * - Only fires when a real threat (critical or warning) is found — never on clean pages.
 * - Sends ONLY a SHA-256 hash of the hostname + threat category names + highest severity.
 * - Never sends full URLs, paths, query strings, cookies, page content, or secret values.
 */

import { SEVERITY_CRITICAL, SEVERITY_WARNING } from './scan.js';

export const HIVE_MIND_ENDPOINT = 'https://api.relintio.com/v1/extension/threat-signal';

export async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(String(input).toLowerCase().trim());
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Build an anonymized threat signal, or null if there are no threats to report.
 */
export async function buildThreatSignal({ hostname, findings = [], threats = [], version = '2.0.0' } = {}) {
  const host = String(hostname ?? '').toLowerCase().trim();
  if (!host || host === 'localhost' || host === '127.0.0.1') {
    return null;
  }

  const actionable = [
    ...findings.filter((f) => f.severity === SEVERITY_CRITICAL || f.severity === SEVERITY_WARNING),
    ...threats.filter((t) => t.severity === SEVERITY_CRITICAL || t.severity === SEVERITY_WARNING),
  ];

  if (actionable.length === 0) {
    return null;
  }

  const categories = [...new Set(actionable.map((item) => String(item.kind)))].sort();
  const severity = actionable.some((item) => item.severity === SEVERITY_CRITICAL)
    ? SEVERITY_CRITICAL
    : SEVERITY_WARNING;

  return {
    domain_hash: await sha256Hex(host),
    categories,
    severity,
    extension_version: String(version),
  };
}

/**
 * Report an anonymized threat signal if and only if the user explicitly opted in.
 */
export async function reportThreatSignal(signal, { optedIn = false, endpoint = HIVE_MIND_ENDPOINT, fetchImpl = globalThis.fetch } = {}) {
  if (!optedIn || !signal || typeof fetchImpl !== 'function') {
    return { sent: false };
  }

  try {
    const response = await fetchImpl(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(signal),
      keepalive: true,
    });
    return { sent: response.ok, status: response.status };
  } catch {
    return { sent: false };
  }
}
