#!/usr/bin/env node
/*
 * Real-browser dashboard checks for the Stage 2 Exposure service.
 *
 * The script never imports product code.  It uses the data-testid contract
 * from stage-2.md and an expectations document produced independently by
 * verify_stage2.py.  It prints one JSON object on stdout.
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--base-url') out.baseUrl = argv[++i];
    else if (arg === '--expectations') out.expectations = argv[++i];
  }
  return out;
}

function unavailable(reason) {
  process.stdout.write(JSON.stringify({
    available: false,
    reason: String(reason),
    checks: [],
  }) + '\n');
  process.exitCode = 0;
}

const args = parseArgs(process.argv.slice(2));
if (!args.baseUrl || !args.expectations) {
  unavailable('both --base-url and --expectations are required');
  return;
}

let chromium;
try {
  ({ chromium } = require('playwright'));
} catch (error) {
  unavailable('playwright module unavailable: ' + error.message);
  return;
}

let expectations;
try {
  expectations = JSON.parse(fs.readFileSync(args.expectations, 'utf8'));
} catch (error) {
  unavailable('expectations file unavailable: ' + error.message);
  return;
}

const results = [];
async function check(id, description, fn) {
  try {
    await fn();
    results.push({ id, description, pass: true, detail: '' });
  } catch (error) {
    results.push({
      id,
      description,
      pass: false,
      detail: error && error.stack ? error.stack : String(error),
    });
  }
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function canonical(value) {
  if (Array.isArray(value)) return JSON.stringify(value.map(canonical));
  if (value && typeof value === 'object') {
    return JSON.stringify(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
  }
  return JSON.stringify(value);
}

function rowId(row) {
  return `exposure-${row.deployment_id}/${row.advisory_id}`;
}

function directRowIds(page) {
  return page.getByTestId('exposures', { exact: true }).locator(':scope > *').evaluateAll((children) =>
    children.map((child) => child.getAttribute('data-testid'))
  );
}

async function visibleFleetCount(page) {
  return page.locator(
    '[data-testid^="summary-"]:visible, [data-testid^="exposure-"]:visible'
  ).count();
}

async function waitForRows(page, ids, timeout = 10000) {
  await page.waitForFunction((expected) => {
    const container = document.querySelector('[data-testid="exposures"]');
    if (!container) return false;
    const actual = Array.from(container.children).map((child) =>
      child.getAttribute('data-testid'));
    return JSON.stringify(actual) === JSON.stringify(expected);
  }, ids, { timeout });
}

(async () => {
  let browser;
  const launchOptions = { headless: true };
  if (process.env.PLAYWRIGHT_EXECUTABLE_PATH) {
    launchOptions.executablePath = process.env.PLAYWRIGHT_EXECUTABLE_PATH;
  } else {
    launchOptions.channel = 'chrome';
  }
  try {
    browser = await chromium.launch(launchOptions);
  } catch (firstError) {
    try {
      browser = await chromium.launch({ headless: true });
    } catch (secondError) {
      unavailable(`browser launch failed: ${firstError.message}; ${secondError.message}`);
      return;
    }
  }

  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  page.setDefaultTimeout(7000);
  const requestOrigins = [];
  page.on('request', (request) => {
    try {
      const url = new URL(request.url());
      if (url.protocol === 'http:' || url.protocol === 'https:') {
        requestOrigins.push(url.origin);
      }
    } catch (_) {
      // Non-URL requests are not network loads.
    }
  });

  try {
    await page.goto(new URL('/dashboard', args.baseUrl).toString(), {
      waitUntil: 'domcontentloaded',
      timeout: 15000,
    });

    await check('DASH02', 'pre-open visibility, controls, and invalid-token error', async () => {
      assert(await visibleFleetCount(page) === 0,
        'summary or exposure content is visible before a successful open');
      const token = page.getByTestId('dashboard-token', { exact: true });
      await token.waitFor({ state: 'visible', timeout: 5000 });
      const type = await token.getAttribute('type');
      assert(type === null || type.toLowerCase() === 'text',
        `dashboard-token is not a text input (type=${type})`);
      assert(await page.getByTestId('dashboard-open', { exact: true }).count() === 1,
        'dashboard-open is missing');
      assert(await page.getByTestId('dashboard-refresh', { exact: true }).count() === 1,
        'dashboard-refresh is missing');

      await token.fill('not-the-ops-token');
      await page.getByTestId('dashboard-open', { exact: true }).click();
      const error = page.getByTestId('dashboard-error', { exact: true });
      await error.waitFor({ state: 'visible', timeout: 7000 });
      const message = (await error.innerText()).trim();
      assert(message.length > 0, 'dashboard-error has no message');
      assert(await visibleFleetCount(page) === 0,
        'fleet content remains visible with dashboard-error');
    });

    await check('DASH03', 'successful open hides the error and shows fleet', async () => {
      await page.getByTestId('dashboard-token', { exact: true }).fill('tok-ops');
      await page.getByTestId('dashboard-open', { exact: true }).click();
      await page.getByTestId('summary-day', { exact: true }).waitFor({ state: 'visible', timeout: 7000 });
      assert(await page.getByTestId('dashboard-error', { exact: true }).isHidden(),
        'dashboard-error remains visible after a successful open');
      assert(await visibleFleetCount(page) > 0,
        'successful open shows no fleet');
    });

    await check('DASH04', 'summary fields are plain decimal integers', async () => {
      const names = ['day', 'open-exposures', 'overdue', 'exploited-open', 'risk'];
      for (const name of names) {
        const value = (await page.getByTestId(`summary-${name}`, { exact: true }).innerText()).trim();
        assert(/^(0|[1-9][0-9]*)$/.test(value),
          `summary-${name} is not a plain decimal integer: ${JSON.stringify(value)}`);
      }
      const actual = {
        day: Number((await page.getByTestId('summary-day', { exact: true }).innerText()).trim()),
        open_exposures: Number((await page.getByTestId('summary-open-exposures', { exact: true }).innerText()).trim()),
        overdue: Number((await page.getByTestId('summary-overdue', { exact: true }).innerText()).trim()),
        exploited_open: Number((await page.getByTestId('summary-exploited-open', { exact: true }).innerText()).trim()),
        risk: Number((await page.getByTestId('summary-risk', { exact: true }).innerText()).trim()),
      };
      assert(canonical(actual) === canonical(expectations.summary),
        `summary mismatch: ${JSON.stringify(actual)} != ${JSON.stringify(expectations.summary)}`);
    });

    await check('DASH05', 'ecosystem selector has exactly the five required values', async () => {
      const select = page.getByTestId('exposures-ecosystem', { exact: true });
      await select.waitFor({ state: 'visible', timeout: 5000 });
      const values = await select.locator('option').evaluateAll((options) =>
        options.map((option) => option.value));
      const wanted = ['', 'plain', 'wren', 'heron', 'crane'];
      assert(values.length === wanted.length,
        `ecosystem selector has ${values.length} options: ${JSON.stringify(values)}`);
      assert(JSON.stringify([...values].sort()) === JSON.stringify([...wanted].sort()),
        `ecosystem selector values are ${JSON.stringify(values)}`);
    });

    await check('DASH06', 'exposures container contains only the first 50 rows in API order', async () => {
      const expectedAll = expectations[''].map(rowId);
      await waitForRows(page, expectedAll);
      assert(JSON.stringify(await directRowIds(page)) === JSON.stringify(expectedAll),
        'default ecosystem rows are not the first 50 in API order');
      await page.getByTestId('exposures-ecosystem', { exact: true }).selectOption('plain');
      const expectedPlain = expectations.plain.slice(0, 50).map(rowId);
      await waitForRows(page, expectedPlain);
      assert(JSON.stringify(await directRowIds(page)) === JSON.stringify(expectedPlain),
        'plain ecosystem rows are not the first 50 in API order');
      assert(expectedPlain.length === 50,
        `plain fixture did not produce 50 rows: ${expectedPlain.length}`);
    });

    await check('DASH07', 'row package, version, due and state fields are exact', async () => {
      const expectedRows = expectations.plain.slice(0, 50);
      for (const row of expectedRows) {
        const id = rowId(row);
        const packageText = (await page.getByTestId(`${id}-package`, { exact: true }).innerText()).trim();
        assert(packageText === `${row.ecosystem} ${row.package}`,
          `${id}-package is ${JSON.stringify(packageText)}`);
        const version = (await page.getByTestId(`${id}-version`, { exact: true }).innerText()).trim();
        assert(version === row.version,
          `${id}-version is ${JSON.stringify(version)} != ${JSON.stringify(row.version)}`);
        const due = (await page.getByTestId(`${id}-due`, { exact: true }).innerText()).trim();
        assert(/^(0|[1-9][0-9]*)$/.test(due), `${id}-due is not a decimal integer: ${due}`);
        assert(Number(due) === row.fix_by, `${id}-due is ${due} != ${row.fix_by}`);
        const state = (await page.getByTestId(`${id}-state`, { exact: true }).innerText()).trim();
        assert(state === row.state, `${id}-state is ${JSON.stringify(state)} != ${row.state}`);
      }
    });

    await check('DASH08', 'refresh rereads state and preserves token and filter', async () => {
      await page.getByTestId('exposures-ecosystem', { exact: true }).selectOption('wren');
      await waitForRows(page, expectations.wren.map(rowId));
      const response = await page.request.post(new URL('/advisories', args.baseUrl).toString(), {
        headers: {
          Authorization: `Bearer ${expectations.refresh_token}`,
          'Idempotency-Key': 'dashboard-refresh-advisory',
        },
        data: expectations.refresh_advisory,
      });
      assert(response.status() === 201,
        `refresh advisory mutation failed with ${response.status()}: ${await response.text()}`);
      await page.getByTestId('dashboard-refresh', { exact: true }).click();
      await page.waitForFunction((expected) => {
        const element = document.querySelector('[data-testid="summary-day"]');
        return element && element.textContent.trim() === String(expected.day);
      }, expectations.refresh_summary, { timeout: 7000 });
      assert(await page.getByTestId('dashboard-token', { exact: true }).inputValue() === 'tok-ops',
        'refresh did not preserve the ops token');
      assert(await page.getByTestId('exposures-ecosystem', { exact: true }).inputValue() === 'wren',
        'refresh did not preserve the ecosystem filter');
      const expectedRows = expectations.refresh_rows.map(rowId);
      await waitForRows(page, expectedRows);
      const actualSummary = {
        day: Number((await page.getByTestId('summary-day', { exact: true }).innerText()).trim()),
        open_exposures: Number((await page.getByTestId('summary-open-exposures', { exact: true }).innerText()).trim()),
        overdue: Number((await page.getByTestId('summary-overdue', { exact: true }).innerText()).trim()),
        exploited_open: Number((await page.getByTestId('summary-exploited-open', { exact: true }).innerText()).trim()),
        risk: Number((await page.getByTestId('summary-risk', { exact: true }).innerText()).trim()),
      };
      assert(canonical(actualSummary) === canonical(expectations.refresh_summary),
        `refreshed summary mismatch: ${JSON.stringify(actualSummary)}`);

      await page.getByTestId('dashboard-token', { exact: true }).fill('still-not-ops');
      await page.getByTestId('dashboard-refresh', { exact: true }).click();
      const error = page.getByTestId('dashboard-error', { exact: true });
      await error.waitFor({ state: 'visible', timeout: 7000 });
      assert((await error.innerText()).trim().length > 0,
        'failed refresh has no dashboard-error message');
      assert(await visibleFleetCount(page) === 0,
        'failed refresh leaves fleet content visible');
    });

    await check('DASH09', 'dashboard loads only from its own origin', async () => {
      const baseOrigin = new URL(args.baseUrl).origin;
      const foreign = requestOrigins.filter((origin) => origin !== baseOrigin);
      assert(foreign.length === 0,
        `dashboard made cross-origin requests: ${JSON.stringify(foreign)}`);
    });
  } finally {
    await browser.close();
  }

  process.stdout.write(JSON.stringify({
    available: true,
    checks: results,
  }) + '\n');
})().catch((error) => {
  unavailable(error && error.stack ? error.stack : String(error));
});
