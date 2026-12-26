"""The diagram, its pages, bands, the panel, the timeline and play, colours, themes and small screens."""
from common import *
from playwright.sync_api import sync_playwright
stat = lambda page, i: page.evaluate("(i) => +document.querySelectorAll('#detail .stat b')[i].innerText.replace(/,/g, '')", i)
with sync_playwright() as p:
    b = launch(p); errs = []; page = opened(b, errs)
    check(page.evaluate("() => document.documentElement.dataset.theme") == 'light', 'light is the default')
    check('synthetic' in text(page, '#sub') and 'made-up company' in text(page), 'the demo says it is synthetic, twice')
    check('what stands out' in pager(page), 'page 1 is what stands out: ' + pager(page).replace('\n', ' '))
    n = nodes(page); check([x['key'] for x in n if x['col'] == 's'][:1] == ['10.20.41.77'] or '10.20.41.77' in [x['key'] for x in n if x['col'] == 's'], 'and it holds the intrusion')
    for col in 'sudv':
        l = sorted([x for x in n if x['col'] == col and not x['other']], key=lambda x: x['y']); check([x['score'] for x in l] == sorted([x['score'] for x in l], reverse=True), 'scores run down column ' + col)
    total = int(pager(page).split('of ')[1].split('\n')[0]); bad = {'ends': 0, 'overlap': 0, 'fold': 0}
    for i in range(total):
        r = page.evaluate("""() => { const c = document.querySelector('#chart').getBoundingClientRect(), pg = document.querySelector('#pager').getBoundingClientRect();
          const by = {}; for (const g of document.querySelectorAll('#sk g.nd')) { const d = g.__data__, t = g.querySelector('text'); if (!t.classList.contains('hide')) (by[d.col] = by[d.col] || []).push(t.getBoundingClientRect()); }
          let overlap = 0; for (const l of Object.values(by)) { l.sort((a, b) => a.y - b.y); for (let i = 1; i < l.length; i++) if ((l[i].y + l[i].height / 2) - (l[i - 1].y + l[i - 1].height / 2) < 11) overlap++; }
          const ids = new Set(Array.from(document.querySelectorAll('#sk g.nd')).map((g) => g.__data__.id));
          const ends = Array.from(document.querySelectorAll('#sk path.lnk')).filter((l) => !ids.has(l.__data__.source.id) || !ids.has(l.__data__.target.id)).length;
          const fold = Array.from(document.querySelectorAll('#sk g.nd rect')).filter((x) => x.getBoundingClientRect().bottom > pg.top + 2).length;
          return { ends, overlap, fold }; }""")
        for k in bad: bad[k] += r[k]
        page.keyboard.press('ArrowRight'); time.sleep(0.42)
    check(bad == {'ends': 0, 'overlap': 0, 'fold': 0}, 'all %d pages: every band has both ends, no labels overlap, nothing is below the fold: %s' % (total, bad))
    page.reload(); ready(page)
    # bands
    box = page.evaluate("""() => { const l = Array.from(document.querySelectorAll('#sk path.lnk')).sort((a, b) => b.__data__.width - a.__data__.width)[0], m = l.getPointAtLength(l.getTotalLength() * 0.3), r = document.querySelector('#sk').getBoundingClientRect(); return [r.x + m.x, r.y + m.y]; }""")
    was = q(page); page.mouse.click(*box); time.sleep(0.5)
    check(q(page) == was and '→' in panel(page), 'clicking a band opens its details and leaves the filter alone: ' + panel(page))
    page.keyboard.press('Escape'); time.sleep(0.3); check(panel(page) == 'Log overview', 'Esc lets go of it')
    # a finding, then a path
    page.click('#detail [data-find]'); time.sleep(0.4); check(panel(page) == 'Kerberoasting' and 'Use not visible in these logs' in text(page), 'the worst finding opens, and says use isn\'t visible')
    hot = page.evaluate("() => document.querySelectorAll('#sk path.lnk.hot').length"); check(hot >= 15, 'and lights up its paths: %d' % hot)
    page.click('#detail .row[data-conv]'); time.sleep(0.4); t = text(page)
    check(all(x in t for x in ('Score', 'Limits', 'Encryption', 'RC4', 'Events (')), 'a path shows what added up, its limits and its events')
    typed(page, 'user:adm-ocampo svc:FILE01 src:WS-147'); page.click('#detail .row[data-conv]'); time.sleep(0.3); check('privileged' in text(page), 'a privileged sign-in is joined from 4672')
    typed(page, 'svc:FILE01 user:svc_report src:APP03'); page.click('#detail .row[data-conv]'); time.sleep(0.3); check('seen used in FILE01\'s own log' in text(page).replace('\n', ' '), 'where the server\'s log is here, it says the tickets were used')
    page.click('#qclear'); time.sleep(0.6); page.click('#detail [data-act=overview]'); time.sleep(0.3)
    # time
    all_n = stat(page, 0); tl_drag(page, 0.86, 0.96); check(q(page).startswith('time:2026-12-0') and 'Z-' in q(page), 'dragging writes the window into the filter, in UTC: ' + q(page))
    check(stat(page, 0) < all_n and panel(page) == 'Time window', 'and everything follows it')
    page.click('#tz'); time.sleep(0.5); check('Z' not in q(page).split('time:')[1], 'Local rewrites the term'); page.click('#tz'); time.sleep(0.4)
    page.dblclick('#tl'); time.sleep(0.6); tl_drag(page, 0.1, 0.2); page.click('#play'); time.sleep(1.2); a = q(page); time.sleep(1.2); check(q(page) != a, 'play slides the window'); page.click('#play'); time.sleep(0.5)
    page.dblclick('#tl'); time.sleep(0.7); check(q(page) == '' and stat(page, 0) == all_n, 'a double-click clears it')
    check(page.evaluate("() => !!document.querySelector('#tl .learn')"), 'the timeline shades the days the rules were still learning')
    # width, scale, colour
    page.click('#metric [data-v=failures]'); time.sleep(0.6); check('10.20.41.77' in [x['key'] for x in nodes(page, 's')], 'Failed draws the failures')
    page.click('#metric [data-v=signins]'); page.click('#colorby [data-v=src]'); time.sleep(0.6); check('--c' in page.evaluate("() => document.querySelector('#sk path.lnk').style.stroke"), 'colour by source'); page.click('#colorby [data-v=score]'); time.sleep(0.5)
    # what's hidden
    page.click('#machine'); time.sleep(0.7); check('Hide machinery' in text(page, '#sub') and stat(page, 0) > all_n, 'machinery can be shown'); page.click('#machine'); time.sleep(0.5)
    page.click('#tgt'); time.sleep(0.7); check(stat(page, 0) > all_n, 'so can ticket-granting tickets'); page.click('#tgt'); time.sleep(0.5)
    page.click('#theme'); check(page.evaluate("() => document.documentElement.dataset.theme") == 'dark', 'dark is one click away'); page.reload(); ready(page); check(page.evaluate("() => document.documentElement.dataset.theme") == 'dark', 'and remembered')
    # the picture
    with page.expect_download() as d: page.click('#exportBtn'); page.click('[data-x=png]')
    png = open(d.value.path(), 'rb').read(); check(png[:4] == b'\x89PNG' and len(png) > 50000, 'PNG export, %d KB' % (len(png) / 1024))
    with page.expect_download() as d: page.click('#exportBtn'); page.click('[data-x=svg]')
    check('what stands out' in open(d.value.path()).read() or 'Page 1 of' in open(d.value.path()).read(), 'SVG export, with its page number')
    with page.expect_download() as d: page.click('#exportBtn'); page.click('[data-x=json]')
    import json; j = json.load(open(d.value.path())); check(j['log'].get('synthetic') is True and j['paths'][0]['sign_ins'] > 0 and any(x['reasons'] for x in j['paths']), 'JSON export')
    for w, h in ((1100, 650), (1920, 992), (420, 800)):
        s = opened(b, errs, viewport={'width': w, 'height': h}); check(len(nodes(s)) > 5 and s.evaluate("() => document.documentElement.scrollWidth <= innerWidth"), 'fits %dx%d' % (w, h)); s.close()
    b.close(); finish(errs)
