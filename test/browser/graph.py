"""The graph of one account or machine."""
from common import *
from playwright.sync_api import sync_playwright
OVER = """() => { const b = Array.from(document.querySelectorAll('#hg text')).filter((t) => !t.classList.contains('hide') && !t.classList.contains('off')).map((t) => t.getBoundingClientRect()); let n = 0; for (let i = 0; i < b.length; i++) for (let j = i + 1; j < b.length; j++) if (b[i].left < b[j].right - 1 && b[j].left < b[i].right - 1 && b[i].top < b[j].bottom - 2 && b[j].top < b[i].bottom - 2) n++; return n; }"""
mid = lambda page: text(page, '#hgtitle').strip()
def gnode(page, name, ev='click'):
    return page.evaluate("""([k, ev]) => { const n = Array.from(document.querySelectorAll('#hg g.hgn')).find((g) => g.__data__.name === k); if (!n) return false; n.dispatchEvent(new MouseEvent(ev, { bubbles: true, clientX: 5, clientY: 5 })); return true; }""", [name, ev])
with sync_playwright() as p:
    b = launch(p); errs = []; page = opened(b, errs)
    node(page, 'svc_report', col='u'); time.sleep(0.5); was = q(page); page.click('#detail [data-act=graph]'); time.sleep(0.8)
    check(page.is_visible('#hgv') and mid(page) == 'svc_report', 'the panel\'s Graph button opens it')
    check(page.evaluate(OVER) == 0, 'no labels overlap'); r = page.evaluate("() => { const a = document.querySelector('#hg').getBoundingClientRect(), l = Array.from(document.querySelectorAll('#hg g.hgn')).map((g) => g.getBoundingClientRect()); return [(Math.max(...l.map((x) => x.right)) - Math.min(...l.map((x) => x.left))) / a.width, (Math.max(...l.map((x) => x.bottom)) - Math.min(...l.map((x) => x.top))) / a.height]; }")
    check(r[0] > 0.7 and r[1] > 0.7, 'it fills the window: %.2f x %.2f' % tuple(r))
    kinds = page.evaluate("() => Array.from(document.querySelectorAll('#hg g.hgn')).map((g) => g.__data__.id[0])"); check(kinds.count('a') == 1 and 'm' in kinds, 'an account has machines and services around it')
    gnode(page, 'WS-147'); time.sleep(0.4); check(panel(page) == 'WS-147' and q(page) == was, 'a click opens a neighbour\'s panel and leaves the filter')
    page.click('#qclear'); time.sleep(0.8); gnode(page, 'WS-147', 'dblclick'); time.sleep(0.8); check(mid(page).replace(' ', '') == 'svc_report›WS-147', 'a double-click puts it in the middle: ' + mid(page))
    names = page.evaluate("() => Array.from(document.querySelectorAll('#hg g.hgn')).map((g) => g.__data__.name || '')"); check('adm-ocampo' in names, 'a machine has accounts around it'); check(page.evaluate(OVER) == 0, 'no labels overlap there either')
    pos = "() => JSON.stringify(Array.from(document.querySelectorAll('#hg g.hgn')).map((g) => g.getAttribute('transform')))"
    where = page.evaluate(pos); tl_drag(page, 0.90, 0.99); off = page.evaluate("() => document.querySelectorAll('#hg g.hgn.off').length"); check(off > 0 and page.evaluate(pos) == where, 'the timeline hides and shows, and nothing moves')
    page.keyboard.press('Backspace'); time.sleep(0.6); check(mid(page) == 'svc_report', 'Backspace steps back')
    with page.expect_download() as d: page.click('#exportBtn'); page.click('[data-x=png]')
    check(open(d.value.path(), 'rb').read()[:4] == b'\x89PNG', 'the graph exports too')
    page.click('#hgback'); time.sleep(0.6); check(page.is_visible('#sk') and not page.is_visible('#hgv'), 'and back to the Sankey')
    b.close(); finish(errs)
