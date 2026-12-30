"""Leads put together into a story: the card, the panel, both views, the filter and what's exported."""
import json
from common import *
from playwright.sync_api import sync_playwright
hot = lambda page: page.evaluate("() => document.querySelectorAll('#mp path.ml.hot').length")
with sync_playwright() as p:
    b = launch(p); errs = []; page = opened(b, errs, '')
    page.evaluate("() => { window.copied = ''; Object.defineProperty(navigator, 'clipboard', { value: { writeText: (t) => { window.copied = t; return Promise.resolve(); } } }); }")
    card = text(page, '#detail .story'); check(len(page.query_selector_all('#detail .story')) == 1 and '10.20.41.77, then WS-147' in card and '5 leads' in card, 'the intrusion is one card, not five')
    order = [card.index(x) for x in ('account names that don\'t exist', 'Tried passwords on', 'jbrandt asked for tickets', 'svc_report reached', 'adm-ocampo used NTLM')]; check(order == sorted(order), 'in the order it happened, with account names as they\'re written')
    page.click('#detail .story'); time.sleep(0.4); t = text(page); check(panel(page) == '10.20.41.77, then WS-147' and 'may be one person\'s work' in t and 'svc_report is one of the service accounts whose tickets were taken' in t and 'from WS-147 as well' in t, 'a click opens it, and each lead says why it\'s in it')
    page.keyboard.press('Escape'); time.sleep(0.3); check(panel(page) == 'Log overview', 'Esc goes back')
    page.focus('#detail .story'); page.keyboard.press('Enter'); time.sleep(0.4); check(panel(page).startswith('10.20.41.77'), 'the keyboard opens it too')
    page.click('#view [data-v=map]'); time.sleep(0.8); n = hot(page); every = page.evaluate("() => document.querySelectorAll('#mp path.ml').length"); check(4 < n < every, 'the map lights up its lines: %d of %d' % (n, every)); page.click('#view [data-v=sankey]'); time.sleep(0.7)
    page.click('[data-act=copy-story]'); time.sleep(0.3); c = page.evaluate('() => window.copied'); first, then = c.split('What happened next'); check(first.count('\n- ') == 5 and then.count('\n- ') == 2 and 'WS-147 → svc_report → SCCM01 (score 15, ' in then and 'jbrandt asked for tickets to 15 service accounts (score 100, from 10.20.41.77; from 10.20.41.77 as well)' in c, 'Copy as text')
    n = page.evaluate("() => Array.from(document.querySelectorAll('#detail [data-next]'), (x) => x.innerText)"); check('then 2 quieter steps' in card and len(n) == 2 and 'SCCM01' in n[0] and 'ticket had been taken' in n[0] and 'the same account' in n[1], 'what happened next is listed, each step with a reason')
    page.click('#detail [data-next]'); time.sleep(0.5); check(panel(page) == 'WS-147 → svc_report → SCCM01' and q(page) == '', 'a step opens its path: ' + panel(page)); page.click('[data-act=back]'); time.sleep(0.4); check(panel(page).startswith('10.20.41.77') and page.evaluate("() => document.querySelector('#detail').scrollTop") > 100, 'and back to the story, where the list was'); page.click('[data-act=overview]'); time.sleep(0.3)
    typed(page, 'src:WS-147'); page.click('#detail .story'); time.sleep(0.4); page.evaluate("() => Array.from(document.querySelectorAll('#detail [data-next]')).pop().click()"); time.sleep(0.7); check(panel(page) == 'WS-111 → adm-ocampo → WS-107' and q(page) == 'src:WS-111 user:adm-ocampo', 'one the filter left out moves the filter to it: ' + q(page)); page.click('[data-act=back]'); time.sleep(0.7); check(q(page) == 'src:WS-147' and '2 leads' in text(page), 'and back puts the filter back'); page.keyboard.press('Escape'); typed(page, '')
    page.click('#detail .story'); time.sleep(0.4)
    lead(page); check(panel(page) == 'Kerberoasting', 'a step opens its lead'); page.keyboard.press('Escape'); time.sleep(0.3)
    page.click('#detail .story'); page.click('[data-act=only-story]'); time.sleep(0.7); check(q(page) == 'src:10.20.41.77,WS-147' and {x['key'] for x in nodes(page, 's')} == {'10.20.41.77', 'WS-147'}, 'Show only these sources: ' + q(page))
    with page.expect_download() as d: page.click('#exportBtn'); page.click('[data-x=json]')
    s = json.load(open(d.value.path()))['stories']; check(len(s) == 1 and s[0]['from'] == ['10.20.41.77', 'WS-147'] and [x['score'] for x in s[0]['steps']] == [45, 85, 100, 45, 85] and s[0]['steps'][1]['linked_because'] == 'from 10.20.41.77 as well', 'the JSON export has it'); check([x['to'] for x in s[0]['next']] == [['SCCM01'], ['WS-107']] and s[0]['next'][0]['score'] == 15, 'and what happened next')
    typed(page, 'user:kelmore'); check(not page.query_selector('#detail .story'), 'an account with nothing against it has none')
    typed(page, 'src:WS-147'); check('2 leads' in text(page, '#detail .story'), 'a filter tells only the part it leaves')
    b.close(); finish(errs)
