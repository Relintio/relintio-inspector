import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { scanUniversalSecrets, scanBrowserThreats, gradePage } from '../src/guard.js';
import { buildThreatSignal, reportThreatSignal, sha256Hex } from '../src/telemetry.js';

describe('universal secret scanner', () => {
  it('detects and redacts Stripe, AWS, GitHub, OpenAI, Anthropic, Slack, and PEM keys', () => {
    const rawStripe = ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWx'].join('_');
    const rawAws = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const rawGh = ['ghp', '1234567890abcdefghijklmnopqrstuvwxyz'].join('_');
    const rawOpenAi = ['sk', 'proj', 'abcdefghijklmnopqrstuvwxyz123456'].join('-');
    const rawAnthropic = ['sk', 'ant', 'api03', 'abcdefghijklmnopqrstuvwxyz123456'].join('-');
    const rawSlack = ['xoxb', '123456789012', '123456789012', 'abcdefghijklmnop'].join('-');

    const findings = scanUniversalSecrets([
      {
        label: 'app.js',
        url: 'https://example.com/app.js',
        body: [rawStripe, rawAws, rawGh, rawOpenAi, rawAnthropic, rawSlack, '-----BEGIN RSA PRIVATE KEY-----'].join('\n'),
      },
    ]);

    assert.equal(findings.length, 7);
    for (const f of findings) {
      assert.equal(f.severity, 'critical');
      assert.ok(!f.redacted.includes(rawStripe), 'raw stripe key must never appear');
      assert.ok(!f.redacted.includes(rawGh), 'raw github token must never appear');
    }
  });

  it('deduplicates identical secrets within the same source', () => {
    const key = 'sk_live_51AbCdEfGhIjKlMnOpQrStUvWx';
    const findings = scanUniversalSecrets([{ label: 'app.js', body: `${key}\n${key}` }]);
    assert.equal(findings.length, 1);
  });
});

describe('browser protection heuristics', () => {
  it('flags non-HTTPS pages except localhost', () => {
    const insecure = scanBrowserThreats({ url: 'http://shop.example.com/checkout' });
    assert.ok(insecure.some((t) => t.kind === 'insecure_transport'));

    const local = scanBrowserThreats({ url: 'http://localhost:8000/' });
    assert.equal(local.length, 0);
  });

  it('flags obfuscated eval/atob skimmer patterns', () => {
    const threats = scanBrowserThreats({
      sources: [{ label: 'bundle.js', body: 'eval(atob("YWxlcnQoMSk="));' }],
    });
    assert.ok(threats.some((t) => t.kind === 'obfuscated_eval'));
  });

  it('flags auth/session cookies readable in document.cookie', () => {
    const threats = scanBrowserThreats({
      cookies: [{ name: 'auth_token' }, { name: 'theme' }],
    });
    assert.equal(threats.length, 1);
    assert.equal(threats[0].kind, 'readable_auth_cookie');
    assert.match(threats[0].detail, /auth_token/);
  });
});

describe('local security grade', () => {
  it('grades critical exposures as F and clean scans as A', () => {
    assert.equal(gradePage({ findings: [{ severity: 'critical' }] }).grade, 'F');
    assert.equal(gradePage({ findings: [], threats: [] }).grade, 'A');
    assert.equal(gradePage({ incomplete: true }).grade, '—');
    assert.equal(gradePage({ threats: [{ severity: 'warning' }] }).grade, 'B');
  });
});

describe('opt-in Hive Mind threat telemetry', () => {
  it('returns null on clean pages or localhost', async () => {
    assert.equal(await buildThreatSignal({ hostname: 'example.com', findings: [], threats: [] }), null);
    assert.equal(await buildThreatSignal({ hostname: 'localhost', threats: [{ severity: 'warning', kind: 'obfuscated_eval' }] }), null);
  });

  it('hashes hostname and strips all PII/secrets when threats exist', async () => {
    const signal = await buildThreatSignal({
      hostname: 'Victim-Site.Example',
      findings: [{ severity: 'critical', kind: 'stripe_secret_key', redacted: 'sk_live_51Ab…' }],
      threats: [{ severity: 'warning', kind: 'obfuscated_eval' }],
      version: '2.0.0',
    });

    assert.equal(signal.domain_hash, await sha256Hex('victim-site.example'));
    assert.deepEqual(signal.categories, ['obfuscated_eval', 'stripe_secret_key']);
    assert.equal(signal.severity, 'critical');
    assert.equal(JSON.stringify(signal).includes('victim-site'), false);
    assert.equal(JSON.stringify(signal).includes('sk_live'), false);
  });

  it('never sends network requests unless optedIn is explicitly true', async () => {
    let called = false;
    const fakeFetch = async () => {
      called = true;
      return { ok: true, status: 200 };
    };
    const signal = { domain_hash: 'abc', categories: ['obfuscated_eval'], severity: 'warning', extension_version: '2.0.0' };

    const resOff = await reportThreatSignal(signal, { optedIn: false, fetchImpl: fakeFetch });
    assert.equal(resOff.sent, false);
    assert.equal(called, false);

    const resOn = await reportThreatSignal(signal, { optedIn: true, fetchImpl: fakeFetch });
    assert.equal(resOn.sent, true);
    assert.equal(called, true);
  });
});
