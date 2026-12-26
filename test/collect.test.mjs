/**
 * The collector is where "clean" becomes a lie.
 *
 * `collectFromPage` caps each source it reads. A cap is fine; a cap that is
 * silent is not. A bundle cut at the cap has a tail nobody looked at, and that
 * tail is exactly where a key appended by a build step lands. So this checks
 * the one property the scanner cannot check for itself: that a source which
 * was cut short says so, both on the source and in the list of gaps the panel
 * prints.
 *
 * `collectFromPage` is serialised into the page by `chrome.scripting`, so it
 * closes over nothing and needs only the handful of globals stubbed below.
 *
 * Run: node --test test/
 */
import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

const { collectFromPage } = await import('../src/collect.js');

const CAP = 2_000_000;

/**
 * Enough of a page for the collector to walk.
 *
 * @param {{ markup?: string, scripts?: Array<{ src?: string, textContent?: string }>, cookie?: string }} page
 */
function stubPage(page = {}) {
  const scripts = page.scripts ?? [];

  globalThis.location = { href: 'https://shop.example.com/' };

  globalThis.document = {
    documentElement: { outerHTML: page.markup ?? '<html><body></body></html>' },
    cookie: page.cookie ?? '',
    querySelectorAll: () => scripts,
  };

  globalThis.performance = { getEntriesByType: () => [] };

  globalThis.fetch = async (url) => ({
    ok: true,
    status: 200,
    text: async () => page.bodies?.[url] ?? '',
  });
}

afterEach(() => {
  delete globalThis.location;
  delete globalThis.document;
  delete globalThis.performance;
  delete globalThis.fetch;
});

describe('cutting a source short', () => {
  it('marks the source and names the gap when the markup is over the cap', async () => {
    const markup = '<html><body>'.padEnd(CAP + 500, 'x') + '</body></html>';

    stubPage({ markup });

    const { sources, errors } = await collectFromPage();
    const markupSource = sources.find((source) => source.label === 'page markup');

    assert.equal(markupSource.truncated, true);
    assert.equal(markupSource.body.length, CAP);
    assert.equal(errors.filter((error) => error.includes('page markup')).length, 1);
  });

  it('marks an inline script that ran over', async () => {
    stubPage({ scripts: [{ textContent: 'a'.repeat(CAP + 1) }] });

    const { sources, errors } = await collectFromPage();
    const inline = sources.find((source) => source.label === 'inline script #1');

    assert.equal(inline.truncated, true);
    assert.equal(inline.body.length, CAP);
    assert.match(errors.join('\n'), /inline script #1/);
  });

  it('marks a fetched bundle that ran over', async () => {
    const url = 'https://shop.example.com/bundle.js';

    stubPage({ scripts: [{ src: url }], bodies: { [url]: 'b'.repeat(CAP + 10) } });

    const { sources } = await collectFromPage();
    const bundle = sources.find((source) => source.label === 'bundle.js');

    assert.equal(bundle.truncated, true);
    assert.equal(bundle.url, url);
  });

  it('says nothing about a page that fitted', async () => {
    stubPage({ scripts: [{ textContent: 'const a = 1;' }] });

    const { sources, errors } = await collectFromPage();

    assert.equal(sources.every((source) => source.truncated === false), true);
    assert.deepEqual(errors, []);
  });

  it('reports the passport cookie it can see, for the scanner to classify', async () => {
    // `document.cookie` cannot see an `HttpOnly` cookie, so anything the
    // collector returns here is by definition readable by page scripts.
    stubPage({ cookie: 'relintio_passport=abc; cart=1' });

    const { cookies } = await collectFromPage();

    assert.deepEqual(cookies.map((cookie) => cookie.name), ['relintio_passport', 'cart']);
  });
});
