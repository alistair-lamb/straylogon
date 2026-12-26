"""Interesting only, and the map."""
from common import *
from playwright.sync_api import sync_playwright
showing = lambda page: [int(x.replace(',', '')) for x in __import__('re').search(r'Showing ([\d,]+) of ([\d,]+) sign-ins', text(page, '#sub').replace('\n', ' ')).groups()]
WHERE = "() => JSON.stringify(Array.from(document.querySelectorAll('#mp g.mn')).map((g) => [g.__data__.id, g.getAttribute('transform')]))"
def mnode(page, k, ev='click'):
    return page.evaluate("([k, ev]) => { const n = Array.from(document.querySelectorAll('#mp g.mn')).find((g) => g.__data__.id === k); if (!n) return false; n.dispatchEvent(new MouseEvent(ev, { bubbles: true, clientX: 9, clientY: 9 })); return true; }", [k, ev])
lines = lambda page: page.evaluate("() => Array.from(document.querySelectorAll('#mp path.ml:not(.off)')).map((l) => l.__data__.a + ' > ' + l.__data__.b)")
with sync_playwright() as p:
    b = launch(p); errs = []; page = opened(b, errs, '')
    few, every = showing(page); check(page.get_attribute('#odd', 'aria-pressed') == 'true' and 100 < few < 400 and every > 17000, 'interesting only is on to begin with, and says out of how many: %d of %d' % (few, every))
    check({'10.20.41.77', 'WS-147'} <= {x['key'] for x in nodes(page, 's')}, 'and the intrusion is there')
    typed(page, 'user:kelmore'); check('paused by your filter' in text(page, '#odd') and len(nodes(page, 'u')) == 1, 'an ordinary account named in the filter is shown'); page.click('#qclear'); time.sleep(0.6); check(showing(page)[0] == few, 'and clearing the filter brings it back')
    typed(page, '!src:10.20.41.77'); check(showing(page)[0] < few and 'paused' not in text(page, '#odd'), 'leaving something out keeps it on'); page.click('#qclear'); time.sleep(0.5)
    tl_drag(page, 0.05, 0.15); check(page.is_visible('#empty') and 'Nothing stands out here' in text(page, '#empty'), 'a quiet stretch says so instead of going blank'); page.click('[data-show=all]'); time.sleep(0.7); check(not page.is_visible('#empty') and showing(page)[0] > 500, 'with everything a click away')
    page.dblclick('#tl'); time.sleep(0.6); page.click('#odd'); time.sleep(0.6); check(showing(page)[0] == few, 'and on again')
    # the map
    page.click('#view [data-v=map]'); time.sleep(0.6); l = lines(page); check(page.is_visible('#mp') and not page.is_visible('#sk') and '10.20.41.77 > svc_sql02' in l and 'WS-147 > FILE01' in l, 'the map draws who went where: %d lines' % len(l))
    check(showing(page)[0] == few, 'of the same sign-ins'); where = page.evaluate(WHERE); check('"DC01"' not in where or 'WS-147 > DC01' in l, 'with no controller in the middle')
    r = page.evaluate("() => { const a = document.querySelector('#mapv').getBoundingClientRect(), l = Array.from(document.querySelectorAll('#mp g.mn')).map((g) => g.getBoundingClientRect()); return l.every((x) => x.left >= a.left - 1 && x.right <= a.right + 1 && x.top >= a.top - 1 && x.bottom <= a.bottom + 1); }"); check(r, 'and all of it is in view')
    over = page.evaluate("() => { const b = Array.from(document.querySelectorAll('#mp text')).filter((t) => !t.classList.contains('hide')).map((t) => t.getBoundingClientRect()); let n = 0; for (let i = 0; i < b.length; i++) for (let j = i + 1; j < b.length; j++) if (Math.min(b[i].right, b[j].right) - Math.max(b[i].left, b[j].left) > 2 && Math.min(b[i].bottom, b[j].bottom) - Math.max(b[i].top, b[j].top) > 4) n++; return n; }"); check(over == 0, 'no labels on top of each other: %d' % over)
    tl_drag(page, 0.92, 0.99); check(len(lines(page)) < len(l) and page.evaluate(WHERE) == where, 'the timeline hides and shows, and nothing moves')
    page.dblclick('#tl'); time.sleep(0.6); mnode(page, 'WS-147'); time.sleep(0.4); check(panel(page) == 'WS-147' and 'Signed in from here' in text(page) and page.evaluate("() => document.querySelectorAll('#mp path.ml.hot').length") > 10, 'a click opens a machine and lights up its lines')
    page.keyboard.press('Escape'); time.sleep(0.3); page.click('#detail [data-find]'); time.sleep(0.4); check(panel(page) == 'Kerberoasting' and page.evaluate("() => document.querySelectorAll('#mp path.ml.hot').length") == 15, 'a lead lights up its lines')
    page.click('#mpdc'); time.sleep(0.6); check(page.evaluate("() => Array.from(document.querySelectorAll('#mp g.mn.dc')).map((g) => g.__data__.id).sort().join()") == 'DC01,DC02', 'Controllers puts them in')
    h = page.evaluate("() => location.hash"); two = opened(b, errs, h); time.sleep(0.4); check(two.is_visible('#mp') and two.evaluate("() => document.querySelectorAll('#mp g.mn.dc').length") == 2, 'a link opens the map as it was'); two.close(); page.click('#mpdc'); time.sleep(0.5)
    with page.expect_download() as d: page.click('#exportBtn'); page.click('[data-x=png]')
    check(open(d.value.path(), 'rb').read()[:4] == b'\x89PNG', 'the map exports as a picture')
    with page.expect_download() as d: page.click('#exportBtn'); page.click('[data-x=json]')
    import json; j = json.load(open(d.value.path())); check(len(j['map']['lines']) > 20 and j['view']['interesting_only'] is True, 'and as JSON')
    mnode(page, 'WS-147', 'dblclick'); time.sleep(0.8); check(page.is_visible('#hgv') and 'WS-147' in text(page, '#hgtitle'), 'a double-click opens its own graph'); page.click('#hgback'); time.sleep(0.6); check(page.is_visible('#mp'), 'and Back is back to the map')
    page.click('#odd'); time.sleep(1); check('not on the map' in text(page, '#mpmore') and page.evaluate("() => document.querySelectorAll('#mp g.mn').length") == 150, 'everything: 150 machines, and says how many are left out'); page.click('#mpmore'); time.sleep(1.5); check(page.evaluate("() => document.querySelectorAll('#mp g.mn').length") > 150, 'and shows more when asked')
    page.go_back(); time.sleep(1); page.click('#view [data-v=sankey]'); time.sleep(0.7); check(page.is_visible('#sk') and len(nodes(page)) > 10, 'and back to the Sankey')
    # a log with nothing in it that scores
    s = opened(b, errs, ''); load(s, str(ROOT / 'test' / 'data' / 'one-rc4-ticket.evtx'), 'one-rc4-ticket.evtx'); check('Nothing scores 40' in text(s, '#odd') and len(nodes(s)) > 0, 'a log where nothing scores 40 is shown whole, and says why'); s.close()
    b.close(); finish(errs)
