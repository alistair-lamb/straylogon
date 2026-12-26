"""What the browser checks share: a pass/fail list, a browser, and the moves they make on the page (type a filter,
click a node, drag the timeline). Each check script imports this; test/browser/run.py runs them all.
The page's own content security policy stays on, so nothing here may rely on eval inside the page.
Copyright (c) 2026 Alistair Lamb · MIT License"""
import os, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
URL = os.environ.get('PAGE', (ROOT / 'dist' / 'straylogon.html').as_uri())
failures = []

def check(ok, what):
    print(('ok   ' if ok else 'FAIL ') + what)
    if not ok: failures.append(what)

def finish(errs=(), what='all passed'):
    check(not errs, 'no errors on the page' + (': ' + '; '.join(errs)[:300] if errs else ''))
    print('\n' + (str(len(failures)) + ' FAILED' if failures else what))
    sys.exit(1 if failures else 0)

CHROME = os.environ.get('CHROME', '/usr/bin/google-chrome')

def launch(p):
    """Chrome if it's where CHROME says (default /usr/bin/google-chrome), otherwise Playwright's own Chromium."""
    if os.path.exists(CHROME): return p.chromium.launch(executable_path=CHROME, args=['--no-sandbox'])
    return p.chromium.launch(args=['--no-sandbox'])

def new_page(browser, errs, **ctx):
    """A page at 1440x900 (unless ctx says otherwise) that collects page errors in errs."""
    page = browser.new_context(**{'viewport': {'width': 1440, 'height': 900}, **ctx}).new_page()
    page.on('pageerror', lambda e: errs.append(str(e)))
    page.on('console', lambda m: errs.append(m.text) if m.type == 'error' else None)
    return page

def until(page, js, arg=None, timeout=60):
    t = time.time()
    while time.time() - t < timeout:
        if page.evaluate(js, arg): return True
        time.sleep(0.1)
    raise SystemExit('timed out waiting for ' + js)

IDLE = "() => !document.querySelector('#busyOv').classList.contains('on') && document.querySelectorAll('#sk g.nd, #mp g.mn').length > 0"
def ready(page, settle=0.8):
    until(page, IDLE); time.sleep(settle)

def opened(browser, errs, hash='#all=1', **ctx):
    """The page, showing everything unless hash says otherwise: most checks are about more than what stands out."""
    page = new_page(browser, errs, **ctx); page.goto(URL + hash); ready(page); return page

q = lambda page: page.input_value('#q')
panel = lambda page: page.evaluate("() => (document.querySelector('#detail h2') || {}).innerText || ''")
text = lambda page, sel='#detail': page.evaluate("(s) => document.querySelector(s).innerText", sel)
pager = lambda page: text(page, '#pager')
def blur(page): page.evaluate("() => document.activeElement && document.activeElement.blur()")

def typed(page, t, s=0.7):
    """Type a filter, press Enter, and give the keyboard back to the page."""
    page.fill('#q', t); page.press('#q', 'Enter'); blur(page); time.sleep(s)

def nodes(page, col=None):
    return page.evaluate("(c) => Array.from(document.querySelectorAll('#sk g.nd')).map((n) => n.__data__).filter((d) => !c || d.col === c).map((d) => ({ key: d.key, col: d.col, other: d.other, score: d.score, y: d.y0 }))", col)

def node(page, key, ev='click', shift=False, col=None):
    """Send a mouse event to a Sankey node by its key (and column: s, u or v). False if it isn't drawn."""
    return page.evaluate("""([k, ev, shift, col]) => {
      const n = Array.from(document.querySelectorAll('#sk g.nd')).find((n) => n.__data__.key === k && (!col || n.__data__.col === col));
      if (!n) return false;
      const r = n.querySelector('rect').getBoundingClientRect();
      n.dispatchEvent(new MouseEvent(ev, { bubbles: true, cancelable: true, shiftKey: shift, clientX: r.x + 2, clientY: r.y + 2 }));
      return true; }""", [key, ev, shift, col])

def tl_drag(page, a, b, steps=8, s=0.6):
    """Drag on the timeline from a to b, as fractions of its width."""
    tl = page.locator('#tl').bounding_box(); y = tl['y'] + tl['height'] / 2
    page.mouse.move(tl['x'] + 52 + (tl['width'] - 68) * a, y); page.mouse.down()
    page.mouse.move(tl['x'] + 52 + (tl['width'] - 68) * b, y, steps=steps); page.mouse.up(); time.sleep(s)

def load(page, paths, first, s=0.8, box='#file'):
    """Open logs through the file picker and wait until they are what's shown."""
    page.set_input_files(box, paths)
    until(page, "(n) => document.querySelector('#sub').innerText.startsWith(n) && !document.querySelector('#busyOv').classList.contains('on')", first, 600)
    time.sleep(s)

def lead(page, says='asked for tickets', s=0.4):
    """Open a lead: from the overview, through the story it's in."""
    if page.query_selector('#detail .story'): page.click('#detail .story'); time.sleep(s)
    page.locator('#detail .row', has_text=says).first.click(); time.sleep(s)
