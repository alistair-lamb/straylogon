"""The filter bar is the one place the filter lives, and clicks edit it."""
from common import *
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = launch(p); errs = []; page = opened(b, errs)
    typed(page, 'enc:rc4'); n = [x['key'] for x in nodes(page, 'u') if not x['other']]
    node(page, 'jbrandt', col='u'); time.sleep(0.6); check(q(page) == 'enc:rc4 user:jbrandt' and panel(page) == 'jbrandt', 'a click sets its field and opens its panel: ' + q(page))
    node(page, 'svc_report', col='v'); time.sleep(0.6); check(q(page) == 'enc:rc4 user:jbrandt svc:svc_report', 'another field joins it')
    node(page, 'svc_report', col='v'); time.sleep(0.6); check(q(page) == 'enc:rc4 user:jbrandt' and panel(page) == 'Log overview', 'the same click takes it out, and the panel goes back')
    page.click('#qback'); time.sleep(0.6); check(q(page) == 'enc:rc4 user:jbrandt svc:svc_report', '↶ undoes it'); page.click('#qclear'); time.sleep(0.6)
    page.keyboard.down('Shift'); node(page, 'jbrandt', shift=True, col='u'); node(page, 'svc_report', shift=True, col='u'); time.sleep(0.2); check(len(nodes(page, 'u')) > 10, 'with Shift held, nothing goes yet'); page.keyboard.up('Shift'); time.sleep(0.6)
    check(q(page) == 'user:jbrandt,svc_report', 'letting go applies both: ' + q(page))
    page.keyboard.press('Escape'); time.sleep(0.5); page.click('#qclear'); time.sleep(0.6)
    node(page, 'svc_report', col='u'); time.sleep(0.6); page.click('#detail [data-act=hide]'); time.sleep(0.6); check(q(page) == '!user:svc_report', 'Hide this'); page.click('#qclear'); time.sleep(0.5)
    typed(page, 'bogus:1'); check(page.evaluate("() => document.querySelector('#qbox').classList.contains('bad')"), 'a mistake turns the bar red'); page.click('#qclear'); time.sleep(0.5)
    page.fill('#q', ''); page.type('#q', 'user:jbra'); time.sleep(0.3); check('jbrandt' in text(page, '#ac'), 'autocomplete knows the log\'s accounts'); page.keyboard.press('Tab'); time.sleep(0.6); check(q(page).strip() == 'user:jbrandt', 'Tab takes it')
    blur(page); page.click('#qclear'); time.sleep(0.5)
    page.click('#detail [data-find]'); time.sleep(0.3); page.click('#detail [data-act=only-find]'); time.sleep(0.6); check(q(page) == 'tag:kerberoast src:10.20.41.77 user:jbrandt' and len(nodes(page, 'v')) == 15, 'Show only this: ' + q(page))
    page.click('#qclear'); time.sleep(0.5)
    # settings: an account expected without pre-authentication
    typed(page, 'tag:asrep-roast'); check('kiosk-lobby' in [x['key'] for x in nodes(page, 'u')], 'the AS-REP roasting is there')
    page.click('#settings'); page.fill('#setExpected', 'Kiosk-Lobby@tallow.example'); page.click('[data-s=save]'); time.sleep(1.2); check(not nodes(page), 'and gone once the account is listed as expected')
    check(page.evaluate("() => JSON.stringify(localStorage)").find('iosk') < 0, 'account names are never stored')
    b.close(); finish(errs)
