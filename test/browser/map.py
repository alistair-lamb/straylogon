"""Interesting only, and the map."""
import json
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
    typed(page, 'user:kelmore'); check('(paused)' in text(page, '#odd') and len(nodes(page, 'u')) == 1, 'an ordinary account named in the filter is shown'); page.click('#qclear'); time.sleep(0.6); check(showing(page)[0] == few, 'and clearing the filter brings it back')
    typed(page, '!src:10.20.41.77'); check(showing(page)[0] < few and 'paused' not in text(page, '#odd'), 'leaving something out keeps it on'); page.click('#qclear'); time.sleep(0.5)
    tl_drag(page, 0.05, 0.15); check(page.is_visible('#empty') and 'Nothing stands out here' in text(page, '#empty'), 'a quiet stretch says so instead of going blank'); page.click('[data-show=all]'); time.sleep(0.7); check(not page.is_visible('#empty') and showing(page)[0] > 500, 'with everything a click away')
    page.dblclick('#tl'); time.sleep(0.6); page.click('#odd'); time.sleep(0.6); check(showing(page)[0] == few, 'and on again')
    # the map
    page.click('#view [data-v=map]'); time.sleep(0.6); l = lines(page); check(page.is_visible('#mp') and not page.is_visible('#sk') and '10.20.41.77 > svc_sql01' in l and 'WS-147 > FILE01' in l, 'the map draws who went where: %d lines' % len(l))
    check(showing(page)[0] == few, 'of the same sign-ins'); where = page.evaluate(WHERE); check('"DC01"' not in where or 'WS-147 > DC01' in l, 'with no controller in the middle')
    r = page.evaluate("() => { const a = document.querySelector('#mapv').getBoundingClientRect(), l = Array.from(document.querySelectorAll('#mp g.mn')).map((g) => g.getBoundingClientRect()); return l.every((x) => x.left >= a.left - 1 && x.right <= a.right + 1 && x.top >= a.top - 1 && x.bottom <= a.bottom + 1); }"); check(r, 'and all of it is in view')
    over = page.evaluate("() => { const b = Array.from(document.querySelectorAll('#mp text')).filter((t) => !t.classList.contains('hide')).map((t) => t.getBoundingClientRect()); let n = 0; for (let i = 0; i < b.length; i++) for (let j = i + 1; j < b.length; j++) if (Math.min(b[i].right, b[j].right) - Math.max(b[i].left, b[j].left) > 2 && Math.min(b[i].bottom, b[j].bottom) - Math.max(b[i].top, b[j].top) > 4) n++; return n; }"); check(over == 0, 'no labels on top of each other: %d' % over)
    tl_drag(page, 0.92, 0.99); check(len(lines(page)) < len(l) and page.evaluate(WHERE) == where, 'the timeline hides and shows, and nothing moves')
    page.dblclick('#tl'); time.sleep(0.6); mnode(page, 'WS-147'); time.sleep(0.4); check(panel(page) == 'WS-147' and 'Signed in from here' in text(page) and page.evaluate("() => document.querySelectorAll('#mp path.ml.hot').length") > 5, 'a click opens a machine and lights up its lines')
    page.keyboard.press('Escape'); time.sleep(0.3); lead(page); time.sleep(0.4); check(panel(page) == 'Kerberoasting' and page.evaluate("() => document.querySelectorAll('#mp path.ml.hot').length") == 2 and page.evaluate("() => document.querySelectorAll('#mp g.mn.many.hot').length") == 1, 'a lead lights up its lines: one bubble and one service account')
    page.click('#mpdc'); time.sleep(0.6); check(page.evaluate("() => Array.from(document.querySelectorAll('#mp g.mn.dc:not(.off)')).map((g) => g.__data__.id).sort().join()") == 'DC01,DC02', 'Controllers puts them in')
    r = page.evaluate("() => Array.from(document.querySelectorAll('#mp .mw')).length"); check(r > 5, 'with a faint line to who asked each: %d' % r)
    h = page.evaluate("() => location.hash"); two = opened(b, errs, h); time.sleep(0.4); check(two.is_visible('#mp') and two.evaluate("() => document.querySelectorAll('#mp g.mn.dc').length") == 2, 'a link opens the map as it was'); two.close(); page.click('#mpdc'); time.sleep(0.5)
    with page.expect_download() as d: page.click('#exportBtn'); page.click('[data-x=png]')
    check(open(d.value.path(), 'rb').read()[:4] == b'\x89PNG', 'the map exports as a picture')
    with page.expect_download() as d: page.click('#exportBtn'); page.click('[data-x=json]')
    j = json.load(open(d.value.path())); check(len(j['map']['lines']) == len(l) and any(len(x.get('holds') or []) > 10 for x in j['map']['nodes']) and j['view']['interesting_only'] is True, 'and as JSON')
    # what's what, whose is whose
    kinds = page.evaluate("() => Object.fromEntries(Array.from(document.querySelectorAll('#mp g.mn')).map((g) => [g.__data__.id, g.__data__.kind]))"); check([kinds.get(k) for k in ('WS-147', 'FILE01', 'svc_sql01', '10.20.41.77', 'krbtgt')] == ['workstation', 'server', 'service', 'address', 'domain'], 'every kind of thing has its own picture')
    check([x.strip() for x in text(page, '#mpkey').split('\n') if x.strip()] == ['jbrandt', 'adm-ocampo', 'svc_report'], 'the accounts that matter have a colour each'); page.click('#mpkey [data-u=adm-ocampo]'); time.sleep(0.4); check(panel(page) == 'adm-ocampo', 'and the key opens them'); page.keyboard.press('Escape'); time.sleep(0.3)
    # hovering fades the rest, and what it says is in the corner
    at = lambda k: page.evaluate("(k) => { const r = Array.from(document.querySelectorAll('#mp g.mn')).find((g) => g.__data__.id === k).querySelector('.tile').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; }", k)
    page.mouse.move(*at('10.20.41.77')); time.sleep(0.4); dim = page.evaluate("() => Array.from(document.querySelectorAll('#mp path.ml')).map((l) => [l.classList.contains('hot'), +getComputedStyle(l).strokeOpacity])"); check(any(h for h, _ in dim) and all(o < 0.1 for h, o in dim if not h) and all(o == 1 for h, o in dim if h), 'hovering fades every other line'); check('10.20.41.77' in text(page, '#mpinfo') and 'Worst score' in text(page, '#mpinfo'), 'and the corner says what it is')
    # drag one: it moves, nothing else does, and it's still there after the timeline is used
    x, y = at('FILE01'); page.mouse.move(x, y); page.mouse.down(); page.mouse.move(x + 60, y + 90, steps=6); page.mouse.up(); time.sleep(0.4); x2, y2 = at('FILE01'); after = json.loads(page.evaluate(WHERE)); check(abs(x2 - x - 60) < 2 and abs(y2 - y - 90) < 2 and sum(a != b for a, b in zip(json.loads(where), after)) == 1, 'a machine can be dragged, on its own')
    tl_drag(page, 0.90, 0.99); page.dblclick('#tl'); time.sleep(0.6); x3, y3 = at('FILE01'); check(abs(x3 - x2) < 0.1 and abs(y3 - y2) < 0.1, 'and stays where it was put'); page.click('#mpfit'); time.sleep(0.8); check(page.evaluate(WHERE) == where, 'until Reset')
    # bubbles
    n = page.evaluate("() => document.querySelectorAll('#mp g.mn').length"); big = page.evaluate("() => document.querySelector('#mp g.mn.many').__data__.id"); mnode(page, big); time.sleep(0.9); more = page.evaluate("() => document.querySelectorAll('#mp g.mn').length"); check(more > n + 8 and page.is_visible('#mpfold'), 'a bubble opens: %d to %d' % (n, more)); page.click('#mpfold'); time.sleep(0.9); check(page.evaluate(WHERE) == where, 'and folds back to the same picture')
    mnode(page, 'WS-147', 'dblclick'); time.sleep(0.8); check(page.is_visible('#hgback') and 'WS-147' in text(page, '#hgtitle') and page.is_visible('#mp'), 'a double-click puts it in the middle of the same map'); check(at('WS-116')[0] < at('WS-147')[0] < at('FILE01')[0], 'from on the left, to on the right')
    page.click('#hgback'); time.sleep(0.8); check(page.evaluate(WHERE) == where and not page.is_visible('#hgback'), 'and Back is back to the same map')
    page.click('#odd'); time.sleep(1); check('not on the map' in text(page, '#mpmore') and page.evaluate("() => document.querySelectorAll('#mp g.mn').length") == 150, 'everything: 150 machines, and says how many are left out'); page.click('#mpmore'); time.sleep(1.5); check(page.evaluate("() => document.querySelectorAll('#mp g.mn').length") > 150, 'and shows more when asked')
    page.go_back(); time.sleep(1); page.click('#view [data-v=sankey]'); time.sleep(0.7); check(page.is_visible('#sk') and len(nodes(page)) > 10, 'and back to the Sankey')
    # a log with nothing in it that scores
    s = opened(b, errs, ''); load(s, str(ROOT / 'test' / 'data' / 'one-rc4-ticket.evtx'), 'one-rc4-ticket.evtx'); check('Nothing scores 40' in text(s, '#odd') and len(nodes(s)) > 0, 'a log where nothing scores 40 is shown whole, and says why'); s.close()
    b.close(); finish(errs)
