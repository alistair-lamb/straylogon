"""Times a big log in Chrome and watches the renderer's memory: python3 test/browser/big.py file.evtx [more files] [+ files to add afterwards]
Not part of run.py. Make a big file with tools/make_evtx.mjs. Linux only (reads /proc)."""
import os, sys, threading, time
from common import *
from playwright.sync_api import sync_playwright

def renderers():
    out = []
    for p in filter(str.isdigit, os.listdir('/proc')):
        try:
            cmd = open('/proc/' + p + '/cmdline').read()
            if '--type=renderer' in cmd: out.append(int([l for l in open('/proc/' + p + '/status') if l.startswith('VmRSS')][0].split()[1]) / 1024)
        except Exception: pass
    return out
peak = [0]; go = [True]
def watch():
    while go[0]: peak[0] = max([peak[0]] + renderers()); time.sleep(0.2)
files = sys.argv[1:]; later = files[files.index('+') + 1:] if '+' in files else []; files = files[:files.index('+')] if '+' in files else files
name = os.path.basename(files[0]) if len(files) == 1 else str(len(files)) + ' files'
with sync_playwright() as p:
    b = launch(p); errs = []; page = opened(b, errs)
    threading.Thread(target=watch, daemon=True).start()
    t = time.time(); page.set_input_files('#file', files); seen = ''
    while time.time() - t < 1500:
        time.sleep(0.25)
        s = page.evaluate("() => [document.querySelector('#busyOv').classList.contains('on'), document.querySelector('#busyP').innerText, document.querySelector('#toast').classList.contains('on') ? document.querySelector('#toast').innerText : '', document.querySelector('#sub').innerText]")
        if s[1] != seen and ('oin' in s[1]): print('  %.1f s  %s' % (time.time() - t, s[1]))
        seen = s[1]
        if not s[0] and (s[3].startswith(name) or s[2]): break
    print('opened in %.1f s, renderer peak %.0f MB' % (time.time() - t, peak[0])); print(' ', s[3].replace('\n', ' | ')[:300], s[2])
    time.sleep(2); print('  after: %.0f MB' % max(renderers()))
    def timed(what, js):
        t = time.time(); page.evaluate(js); print('  %s: %.0f ms' % (what, (time.time() - t) * 1000))
    timed('turn a page', "() => document.querySelector('#pnext').click()")
    timed('filter enc:rc4', "() => { const q = document.querySelector('#q'); q.value = 'enc:rc4'; q.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' })); return new Promise((r) => setTimeout(r, 0)).then(() => new Promise((r) => setTimeout(r, 0))); }")
    timed('clear it', "() => document.querySelector('#qclear').click()")
    timed('show machinery', "() => document.querySelector('#machine').click()")
    timed('interesting only', "() => document.querySelector('#odd').click()"); timed('the map', "() => document.querySelector('#view [data-v=map]').click()"); timed('back', "() => document.querySelector('#view [data-v=sankey]').click()")
    if later:
        t = time.time(); page.set_input_files('#file', later); time.sleep(1)
        until(page, "() => !document.querySelector('#busyOv').classList.contains('on')", timeout=1500)
        print('added %d more in %.1f s, renderer peak %.0f MB' % (len(later), time.time() - t, peak[0])); print(' ', text(page, '#sub').replace('\n', ' | ')[:200], '|', text(page, '#toast'))
    go[0] = False; page.screenshot(path='/tmp/big.png'); print(errs[:3]); b.close()
