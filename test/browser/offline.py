"""The page works with the network off, asks for nothing, and isn't allowed to."""
from common import *
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = launch(p); errs = []; asked = []
    c = b.new_context(viewport={'width': 1440, 'height': 900}, offline=True); page = c.new_page()
    page.on('pageerror', lambda e: errs.append(str(e))); page.on('request', lambda r: asked.append(r.url))
    page.goto(URL); ready(page)
    check(len(nodes(page)) > 20, 'the demo draws with the network off')
    check(all(u.split(':')[0] in ('file', 'blob', 'data') for u in asked), 'nothing was requested: ' + str([u[:60] for u in asked if not u.startswith(('file', 'blob', 'data'))]))
    c.set_offline(False)
    # an image, a form and a fetch: every way out must be refused by the page's own policy, not by the missing network
    page.evaluate("""() => { window.seen = []; document.addEventListener('securitypolicyviolation', (e) => window.seen.push(e.effectiveDirective)); }""")
    r = page.evaluate("""async () => { const out = {};
      try { await fetch('https://example.com/?x=1'); out.fetch = 'sent'; } catch (e) { out.fetch = 'refused'; }
      try { new WebSocket('wss://example.com'); } catch (e) { /* some browsers throw */ }
      navigator.sendBeacon('https://example.com/b', 'x');
      out.img = await new Promise((r) => { const i = new Image(); i.onload = () => r('sent'); i.onerror = () => r('refused'); i.src = 'https://example.com/a.png'; });
      const s = document.createElement('script'); s.textContent = 'window.injected = 1'; document.body.append(s); out.script = window.injected ? 'ran' : 'refused';
      return out; }""")
    time.sleep(0.5); seen = page.evaluate("() => window.seen")
    check(r == {'fetch': 'refused', 'img': 'refused', 'script': 'refused'}, 'fetch, image and an added script are refused: ' + str(r))
    check(seen.count('connect-src') >= 3 and 'img-src' in seen, 'by the policy itself: ' + str(seen))
    # the worker that reads the logs inherits the policy
    w = page.evaluate("""() => new Promise((r) => { const k = new Worker(URL.createObjectURL(new Blob(["fetch('https://example.com').then(()=>postMessage('sent'),()=>postMessage('refused'))"]))); k.onmessage = (e) => r(e.data); k.onerror = () => r('no worker'); })""")
    check(w == 'refused', 'so does a worker: ' + w)
    b.close(); finish(errs)
