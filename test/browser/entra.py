"""Entra ID's sign-in logs: on their own, beside Windows, on the map, in the filter and the panel."""
import json, subprocess, tempfile
from common import *
from playwright.sync_api import sync_playwright
MAKE = "Promise.all([import('%s/synth_entra.mjs'), import('%s/synth.mjs')]).then(([E, W]) => { const fs = require('fs'), { rows } = E.entra({ seed: 7 }), of = (k) => rows.filter((r) => r.signInEventTypes[0] === k), put = (n, s) => fs.writeFileSync('%s/' + n, s); put('InteractiveSignIns.json', E.toPortal(of('interactiveUser'))); put('NonInteractiveSignIns.json', E.toPortal(of('nonInteractiveUser'))); put('MSISignIns.json', '[]'); put('DC01.xml', W.domain({ seed: 7 }).events.filter((e) => /^dc01/i.test(e.host)).map(W.toXML).join('\\n')); })"
kind = lambda page, k: page.evaluate("(k) => { const g = Array.from(document.querySelectorAll('#mp g.mn')).find((g) => g.__data__.id === k); return g ? g.__data__.kind : null; }", k)
with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
    tools = str(ROOT / 'tools'); subprocess.run(['node', '-e', MAKE % (tools, tools, tmp)], check=True)
    b = launch(p); errs = []; page = opened(b, errs, '')
    page.set_input_files('#file', [tmp + '/' + n for n in ('InteractiveSignIns.json', 'NonInteractiveSignIns.json', 'MSISignIns.json')]); until(page, "() => document.querySelector('#toast').innerText.includes('left out')"); ready(page, 0.6)
    check('MSISignIns.json has nothing in it' in text(page, '#toast') and 'Entra JSON' in text(page, '#sub'), 'the portal\'s files open, and an empty one is left out and named')
    d = [x['key'] for x in nodes(page, 'd')]; check(d == ['Entra ID'] and 'Answered by' in text(page, '#cols') and 'Office 365 Exchange Online' in [x['key'] for x in nodes(page, 'v')], 'Entra ID is in the third column, apps in the fourth')
    t = text(page); check(all(x in t for x in ('MFA turned down 8 times', 'one session in two places', 'signed in with a device code', '39 accounts from 12 addresses')), 'the leads are there, in words'); check('Controllers' not in t and 'None from the app log' in t and 'non-interactive' in t, 'and what the logs cover, with nothing about controllers')
    page.click('#detail [data-conv]'); time.sleep(0.5); t = text(page); check('App used' in t and 'OfficeHome' in t and 'MFA not approved' in t and 'NL, Amsterdam (AS64555)' in t and 'Encryption' not in t, 'a path says which app, from where, and how')
    typed(page, 'app:"Azure Active Directory PowerShell"'); check(len(nodes(page, 'v')) == 1 and '39' in text(page), 'app: filters by the app used'); typed(page, 'status:mfa country:NL'); check([x['key'] for x in nodes(page, 'u')] == ['evarga'] or 'evarga' in [x['key'] for x in nodes(page, 'u')], 'so do status:mfa and country:'); page.click('#qclear'); time.sleep(0.6)
    page.click('#view [data-v=map]'); time.sleep(0.8); check(kind(page, 'Microsoft Graph') == 'app' and kind(page, '198.18.7.23') == 'address' and kind(page, 'WS-132') == 'workstation', 'the map has a cloud for apps, and named devices are workstations')
    page.click('#mpdc'); time.sleep(0.8); check(kind(page, 'Entra ID') == 'entra', 'and Entra ID joins when controllers are asked for'); page.click('#mpdc'); time.sleep(0.4)
    # a controller's log on top: both, side by side
    page.set_input_files('#file', tmp + '/DC01.xml'); until(page, "() => document.querySelector('#sub').innerText.startsWith('3 files')"); ready(page, 0.8); page.click('#view [data-v=sankey]'); time.sleep(0.8)
    check({'Entra ID', 'DC01'} <= {x['key'] for x in nodes(page, 'd')}, 'DC01 and Entra ID, side by side'); page.click('#detail [data-act=overview]'); time.sleep(0.4); t = text(page); check('Windows history' in t and 'Entra ID history' in t and 'asked for tickets to 15 service accounts' in t and 'MFA prompts to' in t and len(page.query_selector_all('#detail .story')) == 2, 'the two intrusions are two stories in one list, each log with its own history')
    typed(page, 'user:evarga'); check([x['key'] for x in nodes(page, 'u')] == ['evarga'] and len(nodes(page, 'd')) == 2, 'one person, on both sides'); typed(page, 'dc:"Entra ID"'); check([x['key'] for x in nodes(page, 'd')] == ['Entra ID'], 'dc:"Entra ID" shows its side'); page.click('#qclear'); time.sleep(0.5)
    with page.expect_download() as dl: page.click('#exportBtn'); page.click('[data-x=json]')
    j = json.load(open(dl.value.path())); check(j['log']['entra_events']['1'] > 5000 and any(x.get('entra') for x in j['paths']), 'and the JSON export says which app and where')
    b.close(); finish(errs)
