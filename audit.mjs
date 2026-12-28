import { chromium, devices } from 'playwright';
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';

const TARGET = process.env.TARGET_URL || 'https://13-140-220-177.sslip.io/';
const OUT = path.resolve('audit-output');
const MAX_PAGES = Number(process.env.MAX_PAGES || 35);
const MAX_BODY = 8 * 1024 * 1024;
const origin = new URL(TARGET).origin;
const seenRoutes = new Set();
const network = [];
const savedBodies = new Set();
const errors = [];

await fs.mkdir(OUT, { recursive: true });
await fs.mkdir(path.join(OUT, 'pages'), { recursive: true });
await fs.mkdir(path.join(OUT, 'responses'), { recursive: true });
await fs.mkdir(path.join(OUT, 'assets'), { recursive: true });

function safeUrl(raw) {
  try {
    const u = new URL(raw);
    for (const k of [...u.searchParams.keys()]) {
      if (/token|secret|password|auth|session|key|signature|hash|code/i.test(k)) u.searchParams.set(k, '[REDACTED]');
    }
    return u.toString();
  } catch { return raw; }
}
function idFor(s) { return crypto.createHash('sha256').update(s).digest('hex').slice(0, 16); }
function scrub(value) {
  if (Array.isArray(value)) return value.map(scrub);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (/password|passwd|secret|access.?token|refresh.?token|authorization|cookie|session.?id|email|phone|mobile|telegram.?id|wallet.?address|private.?key/i.test(k)) out[k] = '[REDACTED]';
      else out[k] = scrub(v);
    }
    return out;
  }
  return value;
}
function isAssetType(ct='') { return /javascript|text\/css|image\/|font\/|application\/font|woff|svg\+xml/i.test(ct); }

async function attachCapture(page, label) {
  page.on('request', req => {
    const u = req.url();
    network.push({ phase: 'request', viewport: label, method: req.method(), resourceType: req.resourceType(), url: safeUrl(u) });
  });
  page.on('requestfailed', req => errors.push({ viewport: label, type: 'requestfailed', url: safeUrl(req.url()), error: req.failure()?.errorText || 'unknown' }));
  page.on('response', response => {
    (async () => {
      const req = response.request();
      const u = response.url();
      const ct = (await response.headerValue('content-type')) || '';
      const entry = { viewport: label, method: req.method(), status: response.status(), resourceType: req.resourceType(), contentType: ct, url: safeUrl(u) };
      network.push({ phase: 'response', ...entry });
      if (req.method() !== 'GET' || response.status() < 200 || response.status() >= 300) return;
      const sameSite = (() => { try { return new URL(u).origin === origin; } catch { return false; } })();
      // Save same-origin JSON/text responses and public static assets. Never save request headers/cookies.
      if (!(sameSite && /json|text\/plain|text\/html|xml/i.test(ct)) && !isAssetType(ct)) return;
      const key = idFor(u + '|' + label);
      if (savedBodies.has(key)) return;
      savedBodies.add(key);
      const body = await response.body().catch(() => null);
      if (!body || body.length > MAX_BODY) return;
      let ext = 'bin';
      if (/json/i.test(ct)) ext = 'json';
      else if (/javascript/i.test(ct)) ext = 'js';
      else if (/css/i.test(ct)) ext = 'css';
      else if (/html/i.test(ct)) ext = 'html';
      else if (/svg/i.test(ct)) ext = 'svg';
      else if (/png/i.test(ct)) ext = 'png';
      else if (/jpe?g/i.test(ct)) ext = 'jpg';
      else if (/webp/i.test(ct)) ext = 'webp';
      else if (/woff2?/i.test(ct)) ext = 'font';
      const folder = isAssetType(ct) ? 'assets' : 'responses';
      const file = path.join(OUT, folder, `${key}.${ext}`);
      if (ext === 'json') {
        try { await fs.writeFile(file, JSON.stringify(scrub(JSON.parse(body.toString('utf8'))), null, 2)); }
        catch { await fs.writeFile(file, body); }
      } else await fs.writeFile(file, body);
      entry.savedAs = `${folder}/${path.basename(file)}`;
    })().catch(e => errors.push({ viewport: label, type: 'capture', error: String(e) }));
  });
}

async function inspectPage(page, label, index) {
  await page.goto(TARGET, { waitUntil: 'domcontentloaded', timeout: 60000 }).catch(e => errors.push({ viewport: label, type: 'navigation', error: String(e) }));
  await page.waitForTimeout(5000);
  // Scroll through the page to trigger lazy-loaded public content.
  await page.evaluate(async () => {
    const step = Math.max(350, Math.floor(innerHeight * 0.75));
    for (let y = 0; y < document.body.scrollHeight; y += step) {
      scrollTo(0, y); await new Promise(r => setTimeout(r, 350));
    }
    scrollTo(0, 0);
  }).catch(() => {});
  await page.waitForTimeout(2500);
  const data = await page.evaluate(() => {
    const clean = s => (s || '').replace(/\s+/g, ' ').trim().slice(0, 500);
    return {
      title: document.title,
      url: location.href,
      lang: document.documentElement.lang,
      dir: document.documentElement.dir,
      viewport: { width: innerWidth, height: innerHeight },
      text: clean(document.body?.innerText),
      links: [...document.querySelectorAll('a[href]')].map(a => ({ text: clean(a.innerText || a.getAttribute('aria-label')), href: a.href })).filter(x => x.href),
      buttons: [...document.querySelectorAll('button,[role="button"]')].map(b => ({ text: clean(b.innerText || b.getAttribute('aria-label')), disabled: !!b.disabled })),
      inputs: [...document.querySelectorAll('input,select,textarea')].map(x => ({ type: x.type || x.tagName.toLowerCase(), placeholder: x.placeholder || '', label: clean(x.getAttribute('aria-label') || x.labels?.[0]?.innerText), name: x.name || '' })),
      images: [...document.images].map(i => ({ src: i.currentSrc || i.src, alt: i.alt || '', loaded: i.complete && i.naturalWidth > 0 })),
      assets: [...document.querySelectorAll('script[src],link[rel="stylesheet"],link[rel="preload"]')].map(x => x.src || x.href).filter(Boolean)
    };
  });
  const base = `${label}-${String(index).padStart(2, '0')}`;
  await fs.writeFile(path.join(OUT, 'pages', `${base}.json`), JSON.stringify(data, null, 2));
  await fs.writeFile(path.join(OUT, 'pages', `${base}.html`), await page.content());
  await page.screenshot({ path: path.join(OUT, 'pages', `${base}.png`), fullPage: true, animations: 'disabled' }).catch(() => {});
  return data;
}

const browser = await chromium.launch({ headless: true });
const results = [];
for (const profile of [
  { name: 'mobile', viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true },
  { name: 'desktop', viewport: { width: 1440, height: 1000 }, isMobile: false, hasTouch: false }
]) {
  const context = await browser.newContext({ ...profile, locale: 'ar-EG', colorScheme: 'dark' });
  const page = await context.newPage();
  await attachCapture(page, profile.name);
  const first = await inspectPage(page, profile.name, 0);
  results.push({ viewport: profile.name, ...first });
  const candidates = [...new Set((first.links || []).map(x => x.href).filter(h => {
    try { const u = new URL(h); return u.origin === origin && !/logout|signout|delete|remove|checkout|pay|payment|transfer|withdraw|admin/i.test(u.pathname); } catch { return false; }
  }))];
  for (const href of candidates) {
    if (seenRoutes.has(href) || seenRoutes.size >= MAX_PAGES - 1) continue;
    seenRoutes.add(href);
    await page.goto(href, { waitUntil: 'domcontentloaded', timeout: 45000 }).catch(e => errors.push({ viewport: profile.name, type: 'route', url: safeUrl(href), error: String(e) }));
    await page.waitForTimeout(1800);
    const routeData = await page.evaluate(() => ({ title: document.title, url: location.href, text: (document.body?.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 3000), links: [...document.querySelectorAll('a[href]')].map(a => a.href) })).catch(() => null);
    if (routeData) {
      const n = results.filter(x => x.viewport === profile.name).length;
      await fs.writeFile(path.join(OUT, 'pages', `${profile.name}-${String(n).padStart(2, '0')}.json`), JSON.stringify(routeData, null, 2));
      await page.screenshot({ path: path.join(OUT, 'pages', `${profile.name}-${String(n).padStart(2, '0')}.png`), fullPage: true }).catch(() => {});
      results.push({ viewport: profile.name, ...routeData });
    }
  }
  await context.close();
}
await browser.close();
await fs.writeFile(path.join(OUT, 'network.json'), JSON.stringify(network, null, 2));
await fs.writeFile(path.join(OUT, 'errors.json'), JSON.stringify(errors, null, 2));
await fs.writeFile(path.join(OUT, 'report.json'), JSON.stringify({ target: TARGET, origin, generatedAt: new Date().toISOString(), pagesVisited: results.length, routesDiscovered: [...seenRoutes], pages: results, note: 'Unauthenticated, read-only browser audit. GET responses and public assets only; no cookies, request headers, credentials, or mutating actions are collected.' }, null, 2));
console.log(`Audit complete. Results: ${OUT}`);
