"""Links and the address bar: they reopen the view, and carry no names that weren't typed."""
import re, urllib.parse
from common import *
from playwright.sync_api import sync_playwright
ALL = "() => location.hash"
with sync_playwright() as p:
    b = launch(p); errs = []; page = opened(b, errs)
    page.evaluate("() => { window.copied = ''; Object.defineProperty(navigator, 'clipboard', { value: { writeText: (t) => { window.copied = t; return Promise.resolve(); } } }); }")
    node(page, 'jbrandt', col='u'); time.sleep(0.5); node(page, 'svc_report', col='v'); time.sleep(0.5); tl_drag(page, 0.8, 0.95); shown = q(page)
    h = urllib.parse.unquote(page.evaluate(ALL)); check('jbrandt' not in h and 'svc_report' not in h and '@' in h, 'the address holds numbers for clicked names: ' + h[:110])
    page.click('#qlink'); time.sleep(0.3); link = page.evaluate("() => window.copied"); check('jbrandt' not in link and 'No account or machine names' in text(page, '#toast'), 'the page says so: ' + text(page, '#toast')[:90])
    check(not re.search(r'home|Users|/', link.split('#')[0]), 'and the link doesn\'t give away where the file sits: ' + link.split('#')[0])
    two = opened(b, errs, '#' + link.split('#')[1]); check(q(two) == shown, 'a fresh tab shows the same view: ' + q(two)); two.close()
    typed(page, 'user:kelmore'); page.click('#qlink'); time.sleep(0.3); check('kelmore' in text(page, '#toast') and 'kelmore' in page.evaluate("() => window.copied"), 'a typed name goes in, and the page names it')
    page.click('#qclear'); time.sleep(0.5); node(page, 'svc_report', col='u'); time.sleep(0.4); page.click('#detail [data-act=graph]'); time.sleep(0.6)
    g = page.evaluate(ALL); check('graph=a' in g and 'svc_report' not in urllib.parse.unquote(g), 'the graph\'s trail is a number too')
    two = opened(b, errs, g); check(two.is_visible('#hgback') and 'svc_report' in text(two, '#hgtitle'), 'and opens the same graph'); two.close()
    page.go_back(); time.sleep(0.8); check(page.is_visible('#sk') and q(page) == 'user:svc_report', 'the browser\'s Back steps through views'); page.go_back(); time.sleep(0.8); check(q(page) == '', 'and again')
    f = opened(b, errs, '#q=user%3A%404&fp=00000000'); check('Load the log this link was made from' in text(f, '#linkbar') and q(f) == '', 'a link from another log waits for it'); f.close()
    b.close(); finish(errs)
