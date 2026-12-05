import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';

const STATIC_PAGES = {
  '/good': '<h1>Good page</h1><label for="name">Name</label><input id="name">',
  '/crawl-runtime-error':
    '<h1>Crawl error fixture</h1><a href="/good">Next page</a>' +
    '<script>console.error("fixture runtime failure")</script>',
  '/journey-error':
    '<h1>Interaction error fixture</h1>' +
    '<button type="button" onclick="console.error(\'interaction console failure\');setTimeout(()=>{throw new TypeError(\'interaction page failure\')},0)">Trigger error</button>',
  '/overflow': '<h1>Overflow</h1><div style="width:1200px">Too wide</div>',
  '/missing-label': '<h1>Form</h1><input type="text">',
  '/broken-link': '<h1>Links</h1><a href="/missing">Missing</a>',
  '/loop-a': '<h1>Loop A</h1><a href="/loop-b">Go to B</a>',
  '/loop-b': '<h1>Loop B</h1><a href="/loop-a">Go to A</a>',
  '/hostile':
    '<h1>Hostile Strings</h1>' +
    '<p data-payload="<script>alert(1)</script>">&lt;script&gt;alert(1)&lt;/script&gt;</p>' +
    '<p data-csv="=CMD(&apos;calc&apos;)">=CMD(&apos;calc&apos;)</p>' +
    '<p data-ansi="\\u001b[31mRED\\u001b[0m">ANSI escape</p>',
  '/gallery':
    '<nav aria-label="Main menu">' +
    '<ul style="list-style:none;display:flex;gap:16px;padding:0">' +
    '<li><a style="display:inline-block;padding:6px 12px" href="/good">Home</a></li>' +
    '<li><a style="display:inline-block;padding:6px 12px" href="/gallery">Gallery</a></li>' +
    '<li><a style="display:inline-block;padding:6px 12px" href="/form">Contact</a></li>' +
    '</ul>' +
    '</nav>' +
    '<main>' +
    '<h1>Product Showcase</h1>' +
    '<button type="button" id="open-gallery">Open gallery</button>' +
    '<div id="gallery-dialog" role="dialog" aria-modal="true" aria-labelledby="gallery-title" hidden>' +
    '<h2 id="gallery-title">Product gallery</h2>' +
    '<p>High-resolution product preview.</p>' +
    '<button type="button" id="close-gallery">Close gallery</button>' +
    '</div>' +
    '</main>' +
    '<script>' +
    'const openBtn = document.getElementById("open-gallery");' +
    'const closeBtn = document.getElementById("close-gallery");' +
    'const dialog = document.getElementById("gallery-dialog");' +
    'function closeDialog() {' +
    '  if (!dialog.hidden) {' +
    '    dialog.hidden = true;' +
    '    openBtn.focus();' +
    '  }' +
    '}' +
    'openBtn.addEventListener("click", () => {' +
    '  dialog.hidden = false;' +
    '  closeBtn.focus();' +
    '});' +
    'closeBtn.addEventListener("click", closeDialog);' +
    'document.addEventListener("keydown", (e) => {' +
    '  if (e.key === "Escape" && !dialog.hidden) {' +
    '    closeDialog();' +
    '  }' +
    '});' +
    '</script>',
  '/gallery-broken':
    '<nav aria-label="Main menu">' +
    '<ul role="menubar">' +
    '<li role="none"><a role="menuitem" href="/good">Home</a></li>' +
    '</ul>' +
    '</nav>' +
    '<main>' +
    '<h1>Broken Product Showcase</h1>' +
    '<button type="button" id="open-gallery">Open gallery</button>' +
    '<div id="gallery-dialog" role="dialog" aria-labelledby="gallery-title" hidden>' +
    '<h2 id="gallery-title">Product gallery</h2>' +
    '<input type="text" placeholder="Filter without label">' +
    '<div role="button" onclick="document.getElementById(\'gallery-dialog\').hidden=true">Close</div>' +
    '</div>' +
    '</main>' +
    '<script>' +
    'const openBtn = document.getElementById("open-gallery");' +
    'const dialog = document.getElementById("gallery-dialog");' +
    'openBtn.addEventListener("click", () => { dialog.hidden = false; });' +
    '</script>',
  '/form':
    '<main>' +
    '<h1>Synthetic Contact Form</h1>' +
    '<form id="contact-form" novalidate>' +
    '<div>' +
    '<label for="email-input">Email address</label>' +
    '<input id="email-input" name="email" type="email" required>' +
    '</div>' +
    '<p id="form-error" role="alert" hidden>Please enter an email address.</p>' +
    '<button type="submit">Submit form</button>' +
    '</form>' +
    '</main>' +
    '<script>' +
    'const form = document.getElementById("contact-form");' +
    'const email = document.getElementById("email-input");' +
    'const errEl = document.getElementById("form-error");' +
    'form.addEventListener("submit", (e) => {' +
    '  e.preventDefault();' +
    '  if (!email.value.trim()) {' +
    '    email.setAttribute("aria-invalid", "true");' +
    '    email.setAttribute("aria-describedby", "form-error");' +
    '    errEl.hidden = false;' +
    '  } else {' +
    '    email.removeAttribute("aria-invalid");' +
    '    email.removeAttribute("aria-describedby");' +
    '    errEl.hidden = true;' +
    '  }' +
    '});' +
    '</script>',
  '/visual-blank': '<main></main>',
  '/visual-clean':
    '<style>' +
    'body{margin:0;padding:24px;font-family:Arial,Helvetica,sans-serif;background:#ffffff;color:#111827;}' +
    '*,*::before,*::after{animation:none!important;transition:none!important;caret-color:transparent!important;}' +
    '.card{border:2px solid #1f2937;padding:16px;width:320px;background:#f9fafb;}' +
    '.btn{display:inline-block;margin-top:12px;padding:10px 18px;background:#1d4ed8;color:#ffffff;border:none;font-weight:700;}' +
    '</style>' +
    '<main class="card">' +
    '<h1>Visual Baseline Fixture</h1>' +
    '<ul id="dataset"><li>Item A</li><li>Item B</li><li>Item C</li></ul>' +
    '<button type="button" class="btn">Primary Action</button>' +
    '</main>',
  '/visual-regression':
    '<style>' +
    'body{margin:0;padding:24px;font-family:Arial,Helvetica,sans-serif;background:#ffffff;color:#111827;}' +
    '*,*::before,*::after{animation:none!important;transition:none!important;caret-color:transparent!important;}' +
    '.card{border:2px solid #1f2937;padding:16px;width:320px;background:#f9fafb;}' +
    '.btn{display:inline-block;margin-top:24px;padding:10px 18px;background:#b91c1c;color:#ffffff;border:none;font-weight:700;}' +
    '</style>' +
    '<main class="card">' +
    '<h1>Visual Baseline Fixture</h1>' +
    '<ul id="dataset"><li>Item A</li><li>Item B</li><li>Item C</li></ul>' +
    '<button type="button" class="btn">Primary Action</button>' +
    '</main>',
  '/resilience':
    '<main style="font-family:Arial,Helvetica,sans-serif;padding:24px">' +
    '<h1>Resilience Fixture</h1>' +
    '<p id="loading-state" role="status">Loading items...</p>' +
    '<p id="error-state" role="alert" hidden></p>' +
    '<ul id="loaded-state" hidden></ul>' +
    '<button type="button" id="retry-btn">Retry</button>' +
    '<hr>' +
    '<form id="synthetic-write-form">' +
    '<input type="hidden" id="idempotency-key" value="synthetic-key-1">' +
    '<button type="submit" id="submit-write-btn">Submit Synthetic Write</button>' +
    '<p id="write-status" role="status"></p>' +
    '</form>' +
    '</main>' +
    '<script>' +
    'const loadingEl = document.getElementById("loading-state");' +
    'const errorEl = document.getElementById("error-state");' +
    'const loadedEl = document.getElementById("loaded-state");' +
    'const retryBtn = document.getElementById("retry-btn");' +
    'async function loadItems() {' +
    '  loadingEl.hidden = false;' +
    '  errorEl.hidden = true;' +
    '  errorEl.textContent = "";' +
    '  loadedEl.hidden = true;' +
    '  loadedEl.innerHTML = "";' +
    '  try {' +
    '    const res = await fetch("/api/fixture-items");' +
    '    if (!res.ok) {' +
    '      throw new Error("Server returned HTTP " + res.status);' +
    '    }' +
    '    const data = await res.json();' +
    '    for (const item of data.items || []) {' +
    '      const li = document.createElement("li");' +
    '      li.textContent = String(item);' +
    '      loadedEl.appendChild(li);' +
    '    }' +
    '    loadedEl.hidden = false;' +
    '  } catch (err) {' +
    '    errorEl.textContent = "Failed to load items: " + (err && err.message ? err.message : "Network error");' +
    '    errorEl.hidden = false;' +
    '  } finally {' +
    '    loadingEl.hidden = true;' +
    '  }' +
    '}' +
    'retryBtn.addEventListener("click", () => { void loadItems(); });' +
    'void loadItems();' +
    'const writeForm = document.getElementById("synthetic-write-form");' +
    'const writeBtn = document.getElementById("submit-write-btn");' +
    'const writeStatus = document.getElementById("write-status");' +
    'let writeInFlight = false;' +
    'writeForm.addEventListener("submit", async (e) => {' +
    '  e.preventDefault();' +
    '  if (writeInFlight) { writeStatus.textContent = "Duplicate prevented"; return; }' +
    '  writeInFlight = true;' +
    '  writeBtn.disabled = true;' +
    '  try {' +
    '    const key = document.getElementById("idempotency-key").value;' +
    '    const res = await fetch("/api/fixture-submit", { method: "POST", headers: { "Content-Type": "application/json", "Idempotency-Key": key }, body: JSON.stringify({ synthetic: true, key }) });' +
    '    const body = await res.json();' +
    '    writeStatus.textContent = body.ok ? "Saved (" + body.count + ")" : "Write failed";' +
    '  } catch {' +
    '    writeStatus.textContent = "Write error";' +
    '  } finally {' +
    '    writeInFlight = false;' +
    '    writeBtn.disabled = false;' +
    '  }' +
    '});' +
    '</script>',
  '/resp-clipping-bad':
    '<style>.clipped-box{width:180px;height:22px;overflow:hidden;border:1px solid #000;line-height:20px;}</style>' +
    '<main><div id="clipped-card" class="clipped-box">Line one<br>Line two clipped<br>Line three clipped</div></main>',
  '/resp-clipping-good':
    '<style>.open-box{width:180px;overflow:visible;border:1px solid #000;line-height:20px;}</style>' +
    '<main><div id="open-card" class="open-box">Line one<br>Line two visible<br>Line three visible</div></main>',
  '/resp-text-overflow-bad':
    '<style>.narrow{width:100px;border:1px solid #000;}</style>' +
    '<main><p id="overflow-text" class="narrow">Supercalifragilisticexpialidocioustokenwithoutbreaks</p></main>',
  '/resp-text-overflow-good':
    '<style>.narrow-wrap{width:100px;border:1px solid #000;overflow-wrap:anywhere;}</style>' +
    '<main><p id="wrapped-text" class="narrow-wrap">Supercalifragilisticexpialidocioustokenwithoutbreaks</p></main>',
  '/resp-overlap-bad':
    '<style>.box-a{display:block;width:160px;height:60px;background:#ddd;}.box-b{display:block;width:160px;height:60px;margin-top:-30px;background:#bbb;}</style>' +
    '<main><button id="btn-a" class="box-a">Button A</button><button id="btn-b" class="box-b">Button B</button></main>',
  '/resp-overlap-good':
    '<style>.box-a{width:160px;height:60px;background:#ddd;display:block;}.box-b{width:160px;height:60px;margin-top:16px;background:#bbb;display:block;}</style>' +
    '<main><button id="btn-a" class="box-a">Button A</button><button id="btn-b" class="box-b">Button B</button></main>',
  '/resp-obstruction-bad':
    '<style>#cover{position:fixed;top:0;left:0;width:300px;height:200px;background:rgba(0,0,0,0.2);}#target-btn{position:fixed;top:40px;left:40px;width:120px;height:40px;}</style>' +
    '<main><button id="target-btn" type="button">Submit</button><div id="cover">Overlay</div></main>',
  '/resp-obstruction-good':
    '<style>#sticky-hdr{position:sticky;top:0;height:40px;background:#eee;}#target-btn{margin-top:24px;width:120px;height:40px;}</style>' +
    '<header id="sticky-hdr">Header</header><main><button id="target-btn" type="button">Submit</button></main>',
  '/resp-cls-bad':
    '<main><button id="main-cta" type="button" style="margin-top:16px;">CTA</button></main>' +
    '<script>window.owervaTriggerLayoutShift = () => { const b = document.createElement("div"); b.style.height = "120px"; b.textContent = "Late banner"; document.querySelector("main").prepend(b); };</script>',
  '/resp-cls-good':
    '<main><div style="min-height:120px;">Reserved slot</div><button id="main-cta" type="button" style="margin-top:16px;">CTA</button></main>',
  '/carousel-good':
    '<main><h1>Carousel</h1><div id="carousel" role="region" aria-label="Products" style="width:300px;overflow-x:auto;white-space:nowrap;"><div style="display:inline-block;width:240px;">Slide 1</div><div style="display:inline-block;width:240px;">Slide 2</div><div style="display:inline-block;width:240px;">Slide 3</div></div></main>',
  '/disc-bad':
    '<main><h1>Title</h1><h3>Skipped Heading</h3></main>' +
    '<script type="application/ld+json">{ invalid json </script>',
  '/privacy-consent':
    '<main>' +
    '<h1>Privacy Consent Fixture</h1>' +
    '<button id="reject-consent" type="button">Reject</button>' +
    '<button id="accept-consent" type="button">Accept</button>' +
    '<button id="trigger-analytics" type="button">Track Event</button>' +
    '</main>' +
    '<script>' +
    'let consent = "pending";' +
    'document.getElementById("reject-consent").addEventListener("click", () => { consent = "rejected"; });' +
    'document.getElementById("accept-consent").addEventListener("click", () => { consent = "accepted"; document.cookie = "prefs=accepted; Path=/; SameSite=Lax"; });' +
    'document.getElementById("trigger-analytics").addEventListener("click", () => {' +
    '  if (consent === "accepted") { void fetch("/api/synthetic-analytics?event=click&secretToken=abc123"); }' +
    '});' +
    '</script>',
  '/privacy-consent-bad':
    '<main>' +
    '<h1>Privacy Consent Violation Fixture</h1>' +
    '<button id="reject-consent" type="button">Reject</button>' +
    '<button id="accept-consent" type="button">Accept</button>' +
    '<button id="trigger-analytics" type="button">Track Event</button>' +
    '</main>' +
    '<script>' +
    'void fetch("/api/synthetic-analytics?event=pageview&apiKey=secret999");' +
    'document.getElementById("reject-consent").addEventListener("click", () => { document.cookie = "track=1; Path=/"; });' +
    'document.getElementById("accept-consent").addEventListener("click", () => {});' +
    'document.getElementById("trigger-analytics").addEventListener("click", () => { void fetch("/api/synthetic-analytics?event=click&apiKey=secret999"); });' +
    '</script>',
};

function wrapHtml(body) {
  return (
    '<!doctype html><html lang="en"><head><title>Fixture</title>' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">' +
    '</head><body>' +
    body +
    '</body></html>'
  );
}

/**
 * Starts the deterministic local fixture HTTP server.
 * Intended for local/CI testing only; never bundle into production images.
 */
export function startFixtureServer(options = {}) {
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 4173;
  const sinkOrigin = options.sinkOrigin ?? 'http://127.0.0.1:4174';
  let dynamicCounter = 0;
  let visualDynamicCounter = 0;
  const syntheticSubmissions = [];
  const seenIdempotencyKeys = new Set();

  const server = createServer((req, res) => {
    const requestUrl = new URL(req.url ?? '/', `http://${host}:${port}`);
    const pathname = requestUrl.pathname;

    if (pathname === '/redirect-sink') {
      res.writeHead(302, {
        Location: `${sinkOrigin}/sink-landing`,
        'Content-Type': 'text/plain; charset=utf-8',
      });
      res.end('Redirecting to controlled sink');
      return;
    }

    if (pathname === '/slow') {
      const requestedDelay = Number(requestUrl.searchParams.get('delayMs') ?? '200');
      const delayMs = Number.isFinite(requestedDelay)
        ? Math.max(0, Math.min(2000, requestedDelay))
        : 200;
      setTimeout(() => {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(wrapHtml(`<h1>Slow page</h1><p>Delayed ${delayMs}ms</p>`));
      }, delayMs);
      return;
    }

    if (pathname === '/dynamic') {
      dynamicCounter += 1;
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(
        wrapHtml(
          `<h1>Dynamic</h1><p id="counter">${dynamicCounter}</p><p id="ts">${new Date().toISOString()}</p>`,
        ),
      );
      return;
    }

    if (pathname === '/visual-dynamic') {
      visualDynamicCounter += 1;
      const dynamicBg = visualDynamicCounter % 2 === 1 ? '#dc2626' : '#2563eb';
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(
        wrapHtml(
          '<style>' +
            'body{margin:0;padding:24px;font-family:Arial,Helvetica,sans-serif;background:#ffffff;color:#111827;}' +
            '*,*::before,*::after{animation:none!important;transition:none!important;caret-color:transparent!important;}' +
            '.card{border:2px solid #1f2937;padding:16px;width:320px;background:#f9fafb;}' +
            `#dynamic-region{margin-top:12px;padding:16px;background:${dynamicBg};height:80px;font-weight:700;}` +
            '</style>' +
            '<main class="card">' +
            '<h1>Visual Dynamic Fixture</h1>' +
            '<ul id="dataset"><li>Item A</li><li>Item B</li><li>Item C</li></ul>' +
            `<div id="dynamic-region" data-testid="dynamic-region">Run #${visualDynamicCounter} (${new Date().toISOString()})</div>` +
            '</main>',
        ),
      );
      return;
    }

    if (pathname === '/api/fixture-items') {
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(
        JSON.stringify({
          items: ['Alpha', 'Beta', 'Gamma'],
          datasetVersion: 'v1',
        }),
      );
      return;
    }

    if (pathname === '/api/fixture-submit' && req.method === 'POST') {
      const idempotencyKey = String(req.headers['idempotency-key'] ?? '');
      if (idempotencyKey && seenIdempotencyKeys.has(idempotencyKey)) {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(
          JSON.stringify({
            ok: true,
            duplicate: true,
            count: syntheticSubmissions.length,
          }),
        );
        return;
      }
      if (idempotencyKey) {
        seenIdempotencyKeys.add(idempotencyKey);
      }
      syntheticSubmissions.push({ key: idempotencyKey, at: new Date().toISOString() });
      res.writeHead(201, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(
        JSON.stringify({
          ok: true,
          duplicate: false,
          count: syntheticSubmissions.length,
        }),
      );
      return;
    }

    if (pathname === '/api/fixture-reset' && req.method === 'POST') {
      syntheticSubmissions.length = 0;
      seenIdempotencyKeys.clear();
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: true, cleared: true }));
      return;
    }

    if (pathname === '/api/synthetic-analytics') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (pathname === '/disc-good') {
      const origin = `http://${req.headers.host ?? `${host}:${port}`}`;
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        '<!doctype html><html lang="en"><head>' +
          '<title>Discoverability Good</title>' +
          `<link rel="canonical" href="${origin}/disc-good">` +
          '<meta name="description" content="Valid discoverability fixture page">' +
          '<meta name="robots" content="index, follow">' +
          '<script type="application/ld+json">{"@context":"https://schema.org","@type":"WebPage","name":"Good"}</script>' +
          '</head><body><main><h1>Main Heading</h1><h2>Subheading</h2></main></body></html>',
      );
      return;
    }

    if (pathname === '/robots.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('User-agent: *\nAllow: /\n');
      return;
    }

    if (pathname === '/sitemap.xml') {
      const origin = `http://${req.headers.host ?? `${host}:${port}`}`;
      res.writeHead(200, { 'Content-Type': 'application/xml; charset=utf-8' });
      res.end(
        `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${origin}/disc-good</loc></url></urlset>`,
      );
      return;
    }

    if (pathname === '/headers') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'no-store',
        'Referrer-Policy': 'no-referrer',
        'Content-Security-Policy': "default-src 'self'",
      });
      res.end(wrapHtml('<h1>Headers</h1><p>Security headers configured</p>'));
      return;
    }

    const body = Object.hasOwn(STATIC_PAGES, pathname)
      ? STATIC_PAGES[pathname]
      : undefined;

    res.writeHead(body ? 200 : 404, {
      'Content-Type': 'text/html; charset=utf-8',
    });
    res.end(wrapHtml(body ?? '<h1>Not found</h1>'));
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const address = server.address();
      const boundPort = typeof address === 'object' && address ? address.port : port;
      resolve({
        server,
        host,
        port: boundPort,
        origin: `http://${host}:${boundPort}`,
        close: () =>
          new Promise((resClose, rejClose) =>
            server.close((err) => (err ? rejClose(err) : resClose())),
          ),
      });
    });
  });
}

/**
 * Starts a controlled sink server that records all incoming requests
 * so tests can assert zero forbidden traffic reaches it.
 */
export function startSinkServer(options = {}) {
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 0;
  const requests = [];

  const server = createServer((req, res) => {
    requests.push({
      method: req.method ?? 'GET',
      url: req.url ?? '/',
      headers: { ...req.headers },
    });
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('controlled-sink-ok');
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const address = server.address();
      const boundPort = typeof address === 'object' && address ? address.port : port;
      resolve({
        server,
        host,
        port: boundPort,
        origin: `http://${host}:${boundPort}`,
        requests,
        close: () =>
          new Promise((resClose, rejClose) =>
            server.close((err) => (err ? rejClose(err) : resClose())),
          ),
      });
    });
  });
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isEntrypoint) {
  const started = await startFixtureServer({ host: '127.0.0.1', port: 4173 });
  console.log(`Fixture: ${started.origin}/good`);
}
