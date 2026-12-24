// Real-browser pen test. Usage: node tests/browser_check.js <site-dir> <screenshot-dir>
// Serves <site-dir> on localhost, loads every page, and fails if anything executes,
// any request leaves localhost, any dialog opens, or the CSP reports a violation.
const http = require('http'), fs = require('fs'), path = require('path');
const { chromium } = require('playwright');
const [dir, shots] = [path.resolve(process.argv[2]), process.argv[3]];
const types = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.svg': 'image/svg+xml', '.xml': 'application/xml', '.txt': 'text/plain' };
function walk(d) { return fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]); }
const pages = walk(dir).filter(f => f.endsWith('.html')).map(f => '/' + path.relative(dir, f).replace(/index\.html$/, ''));
const server = http.createServer((req, res) => {
  let p = decodeURIComponent(req.url.split('?')[0]); if (p.endsWith('/')) p += 'index.html';
  const f = path.join(dir, p);
  if (!f.startsWith(dir) || !fs.existsSync(f)) { res.writeHead(404, { 'content-type': 'text/html' }); return res.end(fs.readFileSync(path.join(dir, '404.html'))); }
  res.writeHead(200, { 'content-type': types[path.extname(f)] || 'application/octet-stream' }); res.end(fs.readFileSync(f));
});
(async () => {
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + server.address().port;
  const browser = await chromium.launch();
  let failures = 0; const fail = m => { failures++; console.log('FAIL', m); };
  for (const vp of [{ name: 'desktop', width: 1280, height: 900 }, { name: 'phone', width: 390, height: 844 }]) {
    const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height }, deviceScaleFactor: 1 });
    for (const p of pages) {
      const page = await ctx.newPage(); const external = [], csp = [], dialogs = [];
      page.on('request', r => { const u = new URL(r.url()); if (!['127.0.0.1'].includes(u.hostname) && u.protocol.startsWith('http')) external.push(r.url()); });
      page.on('console', m => { if (/content security policy|refused to/i.test(m.text())) csp.push(m.text()); });
      page.on('dialog', d => { dialogs.push(d.message()); d.dismiss(); });
      await page.addInitScript(() => { window.__pwned = false; });
      await page.goto(base + p, { waitUntil: 'load' });
      await page.waitForTimeout(150);
      if (await page.evaluate(() => window.__pwned)) fail(p + ' script executed');
      if (external.length) fail(p + ' external requests: ' + external);
      if (csp.length) fail(p + ' CSP console: ' + csp.join(' | '));
      if (dialogs.length) fail(p + ' dialog: ' + dialogs);
      const inj = await page.evaluate(() => document.querySelectorAll('script,iframe,object,embed,form,style,[onclick],[onerror],[onload],[onmouseover]').length);
      if (inj) fail(p + ' injected active elements: ' + inj);
      await page.waitForTimeout(100);
      const imgs = await page.evaluate(() => [...document.images].map(i => ({ src: new URL(i.src).pathname, ok: i.complete && i.naturalWidth > 0, alt: i.alt })));
      for (const i of imgs) {
        if (!/^\/images\/[a-z0-9_-]+\.(png|jpe?g|gif|webp|svg)$/.test(i.src)) fail(p + ' image outside /images/: ' + i.src);
        if (!i.ok) fail(p + ' image did not load: ' + i.src);
        if (!i.alt) fail(p + ' image without alt text: ' + i.src);
      }
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
      if (overflow) fail(p + ' horizontal overflow at ' + vp.name);
      // click every external link of hostile content: must not navigate away from localhost without noopener
      const bad = await page.evaluate(() => [...document.querySelectorAll('a[href^="http"]')].filter(a => !(a.rel || '').includes('noopener')).length);
      if (bad) fail(p + ' external link without noopener');
      if (shots && ['/', '/bio/', '/archive/', '/comments/'].includes(p) || (shots && p.startsWith('/posts/') && p.includes('hello'))) {
        fs.mkdirSync(shots, { recursive: true });
        await page.screenshot({ path: path.join(shots, `${vp.name}-${p.replace(/\//g, '_') || '_'}.png`), fullPage: true });
      }
      await page.close();
    }
    await ctx.close();
  }
  await browser.close(); server.close();
  console.log(failures ? `${failures} FAILURE(S)` : `OK: ${pages.length} pages x 2 viewports, no script execution, no external requests, no CSP violations`);
  process.exit(failures ? 1 : 0);
})();
