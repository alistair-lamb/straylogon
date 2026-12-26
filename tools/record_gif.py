"""Records the README's GIF and stills from the page itself, so they can be made again after any change:
  node build.mjs && python3 tools/record_gif.py        (needs Playwright, Chrome and ffmpeg)
The demo company's log is split by domain controller, as real ones come: DC01 is open, DC02 is dropped in, the leads
move, the story they make is opened, the map shows it, and one machine is put in the middle. Everything in it is made up."""
import os, subprocess, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'test' / 'browser'))
from common import launch, new_page, ready, until, URL
from playwright.sync_api import sync_playwright

W, H, WIDE = 1440, 860, 1100                                  # the window, and how wide the GIF is
SPLIT = "import('%s').then((s) => { const fs = require('fs'), a = s.domain({ seed: 7 }).events; for (const h of ['DC01', 'DC02']) fs.writeFileSync('%s/' + h + '.xml', a.filter((e) => e.host.toUpperCase().startsWith(h)).map(s.toXML).join('\\n')); })"
CURSOR = """() => { const c = document.createElement('div'); c.id = 'cur'; c.innerHTML = '<svg width="26" height="26" viewBox="0 0 24 24"><path d="M4 2l15 11.5-6.6.8L9 21z" fill="#16191d" stroke="#fff" stroke-width="1.6"/></svg><span></span>';
  c.style.cssText = 'position:fixed;z-index:999;left:0;top:0;pointer-events:none;transition:transform .55s cubic-bezier(.4,0,.2,1);transform:translate(720px,430px)';
  const f = c.querySelector('span'); f.style.cssText = 'display:none;position:absolute;left:20px;top:18px;padding:5px 10px;border-radius:7px;background:#fff;color:#16191d;border:1px solid #cfd4da;box-shadow:0 6px 18px rgba(0,0,0,.25);font:600 13px ui-monospace,Menlo,Consolas,monospace;white-space:nowrap';
  document.body.appendChild(c); }"""

with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
    subprocess.run(['node', '-e', SPLIT % (ROOT / 'tools' / 'synth.mjs', tmp)], check=True)
    b = launch(p); errs = []; page = new_page(b, errs, viewport={'width': W, 'height': H}); page.goto(URL); ready(page)
    page.set_input_files('#file', tmp + '/DC01.xml'); until(page, "() => document.querySelector('#sub').innerText.startsWith('DC01.xml')"); ready(page, 1.2)
    page.evaluate(CURSOR)
    frames = []
    def film(s, still=False):                                 # still: nothing moves, so one picture held that long is enough
        end = time.time() + s
        while True:
            t = time.time(); path = '%s/%04d.png' % (tmp, len(frames)); page.screenshot(path=path)
            left = end - time.time()
            if still or left <= 0: frames.append((path, max(0.1, s if still else time.time() - t))); return
            frames.append((path, max(0.1, time.time() - t)))
    def go(x, y): page.evaluate("([x, y]) => { document.querySelector('#cur').style.transform = 'translate(' + x + 'px,' + y + 'px)'; }", [x, y]); film(0.6)
    def spot(sel): r = page.locator(sel).first.bounding_box(); return r['x'] + min(r['width'] / 2, 150), r['y'] + r['height'] / 2
    label = lambda t: page.evaluate("(t) => { const s = document.querySelector('#cur span'); s.textContent = t; s.style.display = t ? 'block' : 'none'; }", t)

    film(1.3, True)
    page.evaluate("() => { document.querySelector('#cur').style.transform = 'translate(1330px,840px)'; }"); time.sleep(0.6); label('DC02.xml')
    page.evaluate("() => document.querySelector('#dropOv').classList.add('on')"); go(640, 470); film(0.7, True); label(''); page.evaluate("() => document.querySelector('#dropOv').classList.remove('on')")
    page.set_input_files('#file', tmp + '/DC02.xml'); film(0.3, True); until(page, "() => document.querySelector('#sub').innerText.startsWith('2 files')"); time.sleep(0.2)
    film(0.5); film(1.8, True)
    back = '#detail [data-act=overview]'; go(*spot(back)); page.click(back); page.evaluate("() => document.querySelector('#toast').classList.remove('on')"); film(0.3); film(1.2, True)
    story = '#detail .story'; go(*spot(story)); page.click(story); film(0.3); film(2.6, True)
    go(*spot('#view [data-v=map]')); page.click('#view [data-v=map]'); film(0.3); film(1.4, True)
    page.evaluate("() => document.querySelector('#detail [data-act=overview]').click()"); time.sleep(0.4); film(0.8, True)
    def host(k): r = page.evaluate("(k) => { const r = Array.from(document.querySelectorAll('#mp g.mn')).find((g) => g.__data__.id === k).querySelector('.tile').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; }", k); return r
    x, y = host('WS-147'); go(x, y); page.mouse.move(x, y); film(0.3); film(1.5, True)
    page.mouse.dblclick(x, y); film(0.6); page.mouse.move(500, 800); go(500, 800); film(2.4, True)
    if errs: raise SystemExit(errs)
    with open(tmp + '/list.txt', 'w') as f:
        for path, s in frames: f.write("file '%s'\nduration %.3f\n" % (path, s))
        f.write("file '%s'\n" % frames[-1][0])
    out = ROOT / 'docs' / 'demo.gif'
    subprocess.run(['ffmpeg', '-v', 'error', '-y', '-f', 'concat', '-safe', '0', '-i', tmp + '/list.txt', '-filter_complex', 'fps=12,scale=%d:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=160:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle' % WIDE, '-loop', '0', str(out)], check=True)
    print(out.name, '%.1f s, %.2f MB, %d pictures' % (sum(s for _, s in frames), out.stat().st_size / 1e6, len(frames)))
    # the stills: the demo as it opens, and its map
    page.close(); page = new_page(b, errs, viewport={'width': W, 'height': H}); page.goto(URL); ready(page, 1.2); page.screenshot(path=str(ROOT / 'docs' / 'screenshot.png'))
    page.click('#view [data-v=map]'); time.sleep(0.8); page.screenshot(path=str(ROOT / 'docs' / 'map.png'))
    # and Windows with Entra ID: the same company's controllers, and its cloud sign-ins
    subprocess.run(['node', '-e', "import('%s').then((s) => require('fs').writeFileSync('%s/SignIns.json', s.toPortal(s.entra({ seed: 7 }).rows)))" % (ROOT / 'tools' / 'synth_entra.mjs', tmp)], check=True)
    page.close(); page = new_page(b, errs, viewport={'width': W, 'height': H}); page.goto(URL); ready(page); page.set_input_files('#file', [tmp + '/DC01.xml', tmp + '/DC02.xml', tmp + '/SignIns.json']); until(page, "() => document.querySelector('#sub').innerText.startsWith('3 files')"); ready(page, 1); page.click('#view [data-v=map]'); time.sleep(1); page.screenshot(path=str(ROOT / 'docs' / 'entra.png'))
    b.close()
