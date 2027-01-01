import { collectFromPage } from './collect.js';
import { detectAgent, scanAll, scanCookies, summarise, truncatedSources } from './scan.js';
import { scanUniversalSecrets, scanBrowserThreats, gradePage } from './guard.js';
import { buildThreatSignal, reportThreatSignal } from './telemetry.js';

const output = document.getElementById('output');
const host = document.getElementById('host');
const optInBox = document.getElementById('hiveMindOptIn');
const privacyLabel = document.getElementById('privacyLabel');
const hivePrompt = document.getElementById('hivePrompt');
const hiveAcceptBtn = document.getElementById('hiveAcceptBtn');
const hiveDeclineBtn = document.getElementById('hiveDeclineBtn');

/**
 * Everything rendered here goes through `text()` or is built with
 * `createElement`. No `innerHTML` with page-derived content, ever: the popup
 * displays script URLs and header values that a hostile page controls, and an
 * extension popup runs with the extension's own origin and privileges.
 */
function text(value) {
  return document.createTextNode(String(value));
}

function element(tag, className, child) {
  const node = document.createElement(tag);

  if (className) {
    node.className = className;
  }

  if (child !== undefined) {
    node.appendChild(typeof child === 'string' ? text(child) : child);
  }

  return node;
}

function renderSummary(summary) {
  const wrapper = element('div', 'summary');
  const badge = element('div', `badge status-${summary.status}`);

  badge.appendChild(element('span', 'dot'));
  badge.appendChild(text({
    critical: 'Action needed',
    warning: 'Needs fixing',
    // Its own word, and deliberately not a shade of "fine". A reader who takes
    // this for "clean" has been told the opposite of what happened.
    incomplete: 'Not fully scanned',
    ok: 'Protected',
    unknown: 'Nothing visible',
  }[summary.status] ?? summary.status));

  wrapper.appendChild(badge);
  wrapper.appendChild(element('h1', null, summary.headline));
  wrapper.appendChild(element('p', null, summary.detail));

  return wrapper;
}

function renderFindings(findings) {
  const critical = findings.filter((f) => f.severity === 'critical');

  if (critical.length === 0) {
    return null;
  }

  const section = element('section');
  section.appendChild(element('h2', null, 'Exposed credentials'));

  for (const finding of critical) {
    const row = element('div', 'row critical');
    const body = element('div', 'body');

    body.appendChild(element('code', null, finding.redacted));
    body.appendChild(element('span', 'where', `${finding.label} · line ${finding.line}`));
    row.appendChild(body);
    section.appendChild(row);
  }

  return section;
}

/**
 * Findings that are worth fixing without anything having been published.
 *
 * Separate from the credential section above so the two are never read as one
 * pile. A cookie missing a flag and a licence key in a bundle need different
 * amounts of the reader's afternoon.
 */
function renderWarnings(findings) {
  const warnings = findings.filter((f) => f.severity === 'warning');

  if (warnings.length === 0) {
    return null;
  }

  const section = element('section');
  section.appendChild(element('h2', null, 'Cookie flags'));

  for (const finding of warnings) {
    const row = element('div', 'row warning');
    const body = element('div', 'body');

    body.appendChild(element('code', null, finding.label));
    body.appendChild(element('span', 'note', finding.detail));
    row.appendChild(body);
    section.appendChild(row);
  }

  return section;
}

/**
 * The sources that were read only in part.
 *
 * The gap notes below already carry a line per truncated source, so this
 * exists to put the labels somewhere a reader looks before they trust the
 * verdict, rather than at the bottom of a list of network errors.
 */
function renderTruncated(sources) {
  const cutShort = truncatedSources(sources);

  if (cutShort.length === 0) {
    return null;
  }

  const section = element('section');
  section.appendChild(element('h2', null, 'Read only in part'));

  for (const source of cutShort) {
    const row = element('div', 'row warning');
    const body = element('div', 'body');

    body.appendChild(element('code', null, source.label));
    body.appendChild(element('span', 'where', source.url ?? 'inline in the page'));
    row.appendChild(body);
    section.appendChild(row);
  }

  return section;
}

function renderDetection(detection) {
  if (detection.signals.length === 0) {
    return null;
  }

  const section = element('section');
  section.appendChild(element('h2', null, 'How we can tell'));

  const labels = {
    package: 'Package in the bundle',
    traffic: 'Calls to the platform',
    headers: 'Response headers',
    passport: 'Challenge passport',
  };

  for (const signal of detection.signals) {
    const line = element('div', 'signal');
    line.appendChild(element('strong', null, `${labels[signal.signal] ?? signal.signal}: `));
    line.appendChild(text(signal.detail));
    section.appendChild(line);
  }

  return section;
}

function renderGaps(errors) {
  if (errors.length === 0) {
    return null;
  }

  const section = element('section');

  // Named rather than swallowed. A scan that skipped a bundle and then said
  // "clean" is the failure this whole extension exists to prevent, applied to
  // itself.
  section.appendChild(element('h2', null, 'What this scan could not see'));

  for (const error of errors) {
    section.appendChild(element('div', 'note', error));
  }

  return section;
}

function renderGrade(grade) {
  const bar = element('div', 'grade-bar');
  const pill = element('div', `grade-pill grade-${grade.grade === '—' ? 'B' : grade.grade}`, grade.grade);
  const meta = element('div', 'grade-meta');
  meta.appendChild(element('strong', null, `Linted at the Door · ${grade.label}`));
  meta.appendChild(element('span', null, grade.score !== null ? `Local security score: ${grade.score}/100` : 'Partial scan — some bundles could not be read'));
  bar.appendChild(pill);
  bar.appendChild(meta);
  return bar;
}

function renderThreats(threats) {
  if (threats.length === 0) {
    return null;
  }

  const section = element('section');
  section.appendChild(element('h2', null, 'Browser guard'));

  for (const threat of threats) {
    const row = element('div', `row ${threat.severity}`);
    const body = element('div', 'body');
    body.appendChild(element('code', null, threat.title));
    body.appendChild(element('span', 'note', threat.detail));
    if (threat.where) {
      body.appendChild(element('span', 'where', threat.where));
    }
    row.appendChild(body);
    section.appendChild(row);
  }

  return section;
}

function syncPrivacyLabel(enabled) {
  if (privacyLabel) {
    privacyLabel.textContent = enabled ? 'Opt-in threat hashes active.' : 'Local-only scan.';
  }
}

async function initOptInToggle() {
  if (!chrome.storage?.local || !optInBox) return false;
  const stored = await chrome.storage.local.get({ hiveMindOptIn: false, hiveMindPrompted: false });
  const enabled = Boolean(stored.hiveMindOptIn);
  optInBox.checked = enabled;
  syncPrivacyLabel(enabled);

  if (hivePrompt && !stored.hiveMindPrompted) {
    hivePrompt.hidden = false;

    const choose = async (accept) => {
      optInBox.checked = accept;
      syncPrivacyLabel(accept);
      hivePrompt.hidden = true;
      await chrome.storage.local.set({ hiveMindOptIn: accept, hiveMindPrompted: true });
    };

    hiveAcceptBtn?.addEventListener('click', () => choose(true));
    hiveDeclineBtn?.addEventListener('click', () => choose(false));
  }

  optInBox.addEventListener('change', async () => {
    const next = optInBox.checked;
    syncPrivacyLabel(next);
    if (hivePrompt) hivePrompt.hidden = true;
    await chrome.storage.local.set({ hiveMindOptIn: next, hiveMindPrompted: true });
  });

  return enabled;
}

async function run() {
  const optedIn = await initOptInToggle();
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

  if (!tab?.id || !/^https?:/.test(tab.url ?? '')) {
    output.replaceChildren(element('div', 'empty', 'There is nothing to inspect here. Open a web page and try again.'));

    return;
  }

  try {
    host.appendChild(text(new URL(tab.url).host));
  } catch {
    // A URL we cannot parse is a URL we do not print.
  }

  let collected;

  try {
    const [result] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: collectFromPage,
    });

    collected = result?.result;
  } catch (error) {
    output.replaceChildren(element('div', 'empty',
      'Chrome would not let this run on the page. Extension pages, the Web Store and a few others are off limits to every extension.'));

    return;
  }

  if (!collected) {
    output.replaceChildren(element('div', 'empty', 'The page returned nothing to inspect.'));

    return;
  }

  const findings = [
    ...scanAll(collected.sources),
    ...scanUniversalSecrets(collected.sources),
    ...scanCookies(collected.cookies),
  ];
  const threats = scanBrowserThreats({
    sources: collected.sources,
    cookies: collected.cookies,
    url: collected.url,
  });
  const detection = detectAgent({
    sources: collected.sources,
    requests: collected.requests,
    cookies: collected.cookies,
  });
  const summary = summarise(findings, detection, collected.sources);
  const grade = gradePage({
    findings,
    threats,
    incomplete: summary.status === 'incomplete' || (collected.errors ?? []).length > 0,
  });

  const nodes = [
    renderGrade(grade),
    renderSummary(summary),
    renderFindings(findings),
    renderThreats(threats),
    renderWarnings(findings),
    renderTruncated(collected.sources ?? []),
    renderDetection(detection),
    renderGaps(collected.errors ?? []),
  ].filter(Boolean);

  output.replaceChildren(...nodes);

  // Sync the toolbar icon badge with the deep bundle scan results.
  try {
    const criticalCount = findings.filter((f) => f.severity === 'critical').length
      + threats.filter((t) => t.severity === 'critical').length;
    const warningCount = findings.filter((f) => f.severity === 'warning').length
      + threats.filter((t) => t.severity === 'warning').length;
    chrome.runtime.sendMessage({
      type: 'relintio:tab_signal',
      tabId: tab.id,
      criticalCount,
      warningCount,
    });
  } catch {
    // Ignore if service worker is inactive
  }

  if (optedIn) {
    try {
      const hostname = new URL(tab.url).hostname;
      const signal = await buildThreatSignal({ hostname, findings, threats, version: chrome.runtime.getManifest().version });
      await reportThreatSignal(signal, { optedIn: true });
    } catch {
      // Never block or error the popup on telemetry.
    }
  }
}

run();
