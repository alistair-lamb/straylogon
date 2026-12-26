"""Adding files to a log that is open: duplicates, time zones, what changed, and saving everything as one file."""
import gzip, json, subprocess, tempfile
from common import *
from playwright.sync_api import sync_playwright
stat = lambda page, i: page.evaluate("(i) => +document.querySelectorAll('#detail .stat b')[i].innerText.replace(/,/g, '')", i)
over = lambda page: page.evaluate("() => { document.querySelector('#detail [data-act=overview]') && document.querySelector('#detail [data-act=overview]').click(); }") or time.sleep(0.3)
total = lambda page: (over(page), stat(page, 0))[1]
JS = """import('%s').then((s) => { const fs = require('fs'), at = '%s/', a = s.domain({ seed: 7 }).events, on = (h) => a.filter((e) => e.host.toLowerCase().startsWith(h)), one = on('dc01'), xml = (l) => l.map(s.toXML).join('\\n');
  fs.writeFileSync(at + 'dc01.xml', xml(one)); fs.writeFileSync(at + 'dc02.xml', xml(on('dc02'))); fs.writeFileSync(at + 'file01.xml', xml(on('file01')));
  fs.writeFileSync(at + 'seconds.csv', s.toCSV(one.map((e) => ({ ...e, t: Math.floor(e.t), host: 'DC01', rec: '' }))));
  fs.writeFileSync(at + 'pacific.csv', s.toCSV(one.map((e) => ({ ...e, t: e.t - 8 * 3600 }))).replace(/(T[\\d:.]+)Z/g, '$1')); })"""
with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
    subprocess.run(['node', '-e', JS % (ROOT / 'tools' / 'synth.mjs', tmp)], check=True)
    b = launch(p); errs = []; page = opened(b, errs, timezone_id='America/New_York'); f = lambda n: tmp + '/' + n
    load(page, f('dc01.xml'), 'dc01.xml'); n = stat(page, 0); check(n > 8000 and text(page, '#open') == 'Add logs', 'one controller: %d sign-ins' % n)
    load(page, f('seconds.csv'), '2 files'); check('No lead moved' in text(page) and '16,935 records' in text(page), 'a copy with whole seconds, a short name and no record numbers changes nothing, and says so')
    check(total(page) == n, 'and the count stays %d' % n)
    # a file that doesn't name its zone
    page.set_input_files('#file', f('pacific.csv')); until(page, "() => document.querySelector('#zoneOv').classList.contains('on')")
    check(page.input_value('#zoneList select') == 'America/Los_Angeles' and 'records are also in another file' in text(page, '#zoneList').replace('its records', 'records'), 'a file with no zone is asked about, and the zone that fits is found: ' + page.input_value('#zoneList select'))
    page.click('#zoneOv [data-z=cancel]'); time.sleep(0.5); check('2 files' in text(page, '#sub'), 'Cancel leaves it out')
    page.set_input_files('#file', f('pacific.csv')); until(page, "() => document.querySelector('#zoneOv').classList.contains('on')"); page.click('#zoneOv [data-z=go]'); until(page, "() => document.querySelector('#sub').innerText.startsWith('3 files')"); ready(page)
    check(total(page) == n, 'read in its zone, it is all duplicates')
    # the second controller, with a filter, a window and a lead held
    typed(page, 'src:10.20.41.77'); tl_drag(page, 0.5, 0.99); was = q(page); page.click('#detail [data-find]'); time.sleep(0.4); lead = panel(page)
    page.set_input_files('#file', f('dc02.xml')); until(page, "() => document.querySelector('#sub').innerText.startsWith('4 files')"); ready(page)
    t = text(page); check(panel(page) == 'What changed' and 'Scored higher' in t and 'dc02.xml' in t, 'a second controller: what changed is listed'); check(q(page) == was, 'the filter and the window stay: ' + q(page))
    page.click('#qclear'); time.sleep(0.6); check({x['key'] for x in nodes(page, 'd')} == {'DC01', 'DC02'}, 'both controllers are in the third column')
    both = total(page)
    # the files, and taking them away
    page.click('#files'); time.sleep(0.3); t = text(page); check(all(x in t for x in ('dc01.xml', 'seconds.csv', 'pacific.csv', 'America/Los_Angeles', 'already in another file')), 'the files are listed with their zone and duplicates')
    for name in ('seconds.csv', 'pacific.csv'):
        page.click('#files'); time.sleep(0.2); page.evaluate("(n) => { const h = Array.from(document.querySelectorAll('#detail h3.fn')).find((x) => x.innerText === n); let e = h; while (!(e.querySelector && e.querySelector('[data-act=drop-file]'))) e = e.nextElementSibling; e.querySelector('button').click(); }", name); time.sleep(0.2); ready(page)
    check('2 files' in text(page, '#sub') and total(page) == both, 'without the copies, the same %d sign-ins' % both)
    leads = page.evaluate("() => Array.from(document.querySelectorAll('#detail .row')).slice(0, 9).map((r) => r.innerText)")
    # save it, open it again somewhere else, then beside the originals
    page.click('#exportBtn'); page.click('[data-x=all]'); time.sleep(0.2); check('real names' in text(page, '#saveOv') and "isn't evidence" in text(page, '#saveOv'), 'saving says what the file is and what it is not')
    with page.expect_download(timeout=120000) as d: page.click('#saveOv [data-sv=gz]')
    saved = f(d.value.suggested_filename); d.value.save_as(saved); first = json.loads(gzip.open(saved, 'rt').readline()); check(first['straylogon']['file'] in ('dc01.xml', 'dc02.xml') and first['TimeCreated'].endswith('Z') and saved.endswith('.jsonl.gz'), 'each event says its file: ' + first['straylogon']['file'])
    page.set_input_files('#file', saved); until(page, "() => document.querySelector('#sub').innerText.startsWith('3 files')"); ready(page); check('No lead moved' in text(page) and total(page) == both, 'beside the originals it adds nothing')
    other = opened(b, errs); load(other, saved, 'merged'); check(stat(other, 0) == both and other.evaluate("() => Array.from(document.querySelectorAll('#detail .row')).slice(0, 9).map((r) => r.innerText)") == leads, 'on its own it gives the same sign-ins and the same leads'); other.close()
    # the target's own log confirms it
    asked = lambda: page.evaluate("() => { const g = Array.from(document.querySelectorAll('#sk g.nd')).find((n) => n.__data__.col === 'v' && n.__data__.key === 'FILE01'); return g && g.classList.contains('asked'); }")
    typed(page, 'svc:FILE01'); a = asked(); page.set_input_files('#file', f('file01.xml')); until(page, "() => document.querySelector('#sub').innerText.startsWith('4 files')"); ready(page); check(a is True and asked() is False, 'FILE01 is only what the controllers were asked for until its own log is added')
    typed(page, 'dc:DC02'); check([x['key'] for x in nodes(page, 'd')] == ['DC02'], 'dc:DC02 shows what DC02 answered')
    page.click('#files'); time.sleep(0.2); page.click('[data-act=start-over]'); until(page, "() => document.querySelector('#sub').innerText.startsWith('Demo')"); ready(page); check(text(page, '#open') == 'Open logs', 'Start over goes back to the demo')
    b.close(); finish(errs)
