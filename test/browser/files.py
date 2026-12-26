"""Opening logs: EVTX, several at once, a baseline, and files that aren't logs."""
import subprocess, tempfile
from common import *
from playwright.sync_api import sync_playwright
D = ROOT / 'test' / 'data'
with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
    js = "import('%s').then(async (s) => { const fs = require('fs'), a = s.domain({ seed: 7 }).events, cut = a[0].t + 7.5 * 86400; fs.writeFileSync('%s/old.jsonl', a.filter((e) => e.t < cut).map(s.toJSON).join('\\n')); fs.writeFileSync('%s/new.xml', a.filter((e) => e.t >= cut).map(s.toXML).join('\\n')); })" % (ROOT / 'tools' / 'synth.mjs', tmp, tmp)
    subprocess.run(['node', '-e', js], check=True)
    b = launch(p); errs = []; page = opened(b, errs)
    page.set_input_files('#file', str(D / 'kerbrute.evtx')); until(page, "() => document.querySelector('#sub').innerText.startsWith('kerbrute.evtx')"); time.sleep(0.8)
    check('EVTX' in text(page, '#sub') and 'spraying' in text(page) and 'Too short to say what is new' in text(page), 'an EVTX file opens, scores, and says it is too short for first-time rules')
    load(page, [str(D / 'kerbrute.evtx'), str(D / 'golden-ticket.evtx'), str(D / 'asrep-roast.evtx')], '4 files'); check('53 sign-in events' in text(page, '#sub') and panel(page) == 'What changed', 'three more are added, and the one that was already open counts once: ' + text(page, '#sub').split('\n')[1])
    page.set_input_files('#file', str(ROOT / 'LICENSE')); time.sleep(1); check('Could not read LICENSE' in text(page, '#toast') and '4 files' in text(page, '#sub'), 'something else is refused, and what was open stays')
    page.close(); page = opened(b, errs); load(page, tmp + '/new.xml', 'new.xml'); short = text(page); check('first time on this machine' not in short, 'the last day and a half on its own has no "first time"')
    page.set_input_files('#basefile', tmp + '/old.jsonl'); until(page, "() => /Baseline: 7d/.test(document.querySelector('#sub').innerText)"); time.sleep(1)
    check('first time on this machine' in text(page) and 'of it from the baseline' in text(page), 'with the older log as the baseline, it does')
    page.click('#baseline'); time.sleep(1); check('Add a baseline' in text(page, '#sub') and 'first time on this machine' not in text(page), 'and the baseline comes off again')
    page.close(); page = opened(b, errs); load(page, tmp + '/old.jsonl', 'old.jsonl'); page.set_input_files('#basefile', tmp + '/new.xml'); until(page, "() => /isn't older/.test(document.querySelector('#toast').innerText)"); check(True, 'a newer log is refused as the baseline')
    b.close(); finish(errs)
