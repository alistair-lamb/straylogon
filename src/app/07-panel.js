  /* straylogon viewer: The side panel: what a log, account, machine, band or path is, and why it scores.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License */
  // ------------------------------------------------------------ analysis helpers
  // what each tag says about this path, with its numbers
  const TAG_TEXT = {
    'asrep-roast': () => 'AS-REP roasting: signed in with no pre-authentication',
    'no-preauth': (d) => 'no pre-authentication, as on ' + d.days + ' days',
    kerberoast: (d, f) => 'Kerberoasting: tickets for ' + f.d.services.size + ' service accounts in ' + fmtDur(Math.max(1, f.t1 - f.t0)) + (f.d.rc4 ? ', ' + f.d.rc4 + ' with RC4' : ''),
    'roast-rc4': () => 'RC4 ticket to crack',
    'rc4-change': (d) => 'RC4, after ' + plural(d.aes, 'AES ticket') + ' for ' + d.what,
    'rc4-rare': (d) => 'RC4, when ' + (100 - 100 * d.share).toFixed(d.share < 0.01 && d.share > 0 ? 1 : 0) + '% of tickets are AES',
    spray: (d, f) => 'password spraying: ' + f.d.accounts.size + ' accounts from ' + D.log.places[f.src] + (f.d.outage ? ', and the same ones failed on ' + (f.d.outage - 1) + ' other machines at the time: maybe a service was down' : ''),
    'user-enum': (d, f) => 'user enumeration: ' + f.d.accounts.size + ' names that don\'t exist, from ' + D.log.places[f.src],
    'spray-hit': (d, f) => (d.mfa ? 'right password' : 'signed in') + ' while ' + (d.wide ? 'that network' : D.log.places[f.src]) + ' was guessing',
    'spray-wide': (d, f) => 'password spraying: ' + f.d.accounts.size + ' accounts from ' + f.d.from.size + ' addresses on one network' + (f.d.asn ? ' (AS' + f.d.asn + ')' : ''),
    guessing: (d, f) => 'password guessing: ' + fmtInt(f.d.n) + ' failures in ' + fmtDur(Math.max(1, f.t1 - f.t0)) + (f.d.own ? ', from machines it normally uses' : ''),
    'guessing-hit': (d, f) => (d.mfa ? 'right password' : 'signed in') + ' after ' + fmtInt(f.d.n) + ' failures',
    'many-accounts': (d, f) => f.d.accounts.size + ' accounts new to this machine in ' + fmtDur(Math.max(1, f.t1 - f.t0)),
    sweep: (d, f) => 'reached ' + f.d.servers.size + ' servers in ' + fmtDur(Math.max(1, f.t1 - f.t0)),
    'mfa-push': (d, f) => 'MFA turned down ' + fmtInt(f.d.n) + ' times',
    'mfa-push-hit': (d, f) => 'signed in after turning MFA down ' + fmtInt(f.d.n) + ' times',
    'mfa-probe': (d, f) => 'tried ' + f.d.apps + ' apps after being stopped',
    'device-code': (d) => 'signed in with a device code' + (d.app ? ', for ' + d.app : ''),
    'device-code-usual': (d) => 'device code, as on ' + d.days + ' days',
    'session-moved': (d, f) => 'one session in two places: began on ' + D.log.places[f.d.from] + (d.swap ? ', then another system' : ''),
    'password-only': (d) => 'only a password (' + d.how + ')',
    'new-country': (d) => 'first time from ' + d.country + (d.t ? ', ' + fmtWhen(d.t) : ''),
    'entra-risk': (d) => 'Entra ID called it ' + d.level + ' risk',
    sideways: (d) => 'onto a computer that ' + d.owner + ' uses',
    borrowed: (d) => 'used from a computer that ' + d.owner + ' uses' + (d.own ? ', to get into its own' : ''),
    'stepping-stone': (d, f) => { const l = StraylogonStory.places(f.d.route); return 'part of a chain: ' + l.slice(0, 5).join(', then ') + (l.length > 5 ? ' and ' + (l.length - 5) + ' more' : ''); },
    'bad-company': (d, f) => 'new to a machine where ' + f.d.bad.size + ' accounts score 40 or more',
    'new-machine': (d) => 'first time on this machine' + (d.t ? ', ' + fmtWhen(d.t) : ''),
    'new-service': (d) => 'first time to this service' + (d.t ? ', ' + fmtWhen(d.t) : ''),
    'fan-out': (d, f) => (f.d.who === 'machine' ? 'this machine' : 'this account') + ' reached ' + f.d.servers.size + ' servers in ' + fmtDur(Math.max(1, f.t1 - f.t0)) + (f.d.knows ? ', ' + (f.d.usual ? 'never more than ' + f.d.usual + ' in an hour before' : 'none before') : ''),
    'ntlm-switch': (d) => 'NTLM, after ' + plural(d.kerb, 'Kerberos sign-in') + (d.byServer ? ' to this server' : ' from this machine'),
    'two-places': (d) => 'while it was still in use on ' + d.home + (d.often ? ', though it\'s often on ' + d.usual + ' machines at once' : ''),
    'many-places': (d, f) => 'active from ' + f.d.n + ' machines within half an hour, ' + (f.d.usual > 1 ? f.d.usual + ' is usual' : 'one is usual'),
    'odd-hours': (d) => 'at an hour it never keeps, ' + d.far + ' hours from any other' + (d.fresh ? ', from a machine new to it to a server it knows' : ''),
    surge: (d) => plural(d.n, 'sign-in') + ' here within an hour, never more than ' + fmtInt(d.usual) + ' before',
    'logon-type': (d) => 'remote desktop to a server it knows, for the first time ' + (d.only ? 'anywhere' : 'here'),
    'dc-remote': () => 'remote desktop onto a domain controller, from a machine that never did that',
    'new-account': (d) => 'an account nobody had seen before ' + fmtWhen(d.t),
    'woke-up': (d) => 'back after ' + d.days + ' quiet days',
    'service-by-hand': (d) => (d.sure ? 'a service account' : 'an account only Windows had used') + ', used ' + (d.remote ? 'over remote desktop' : 'at the keyboard') + ' for the first time',
    'service-at-desk': (d) => 'a service account, from a computer that ' + d.owner + ' uses',
    automated: (d) => 'a person\'s account, started as a ' + (d.task ? 'scheduled task' : 'service') + ' for the first time',
    stranger: () => 'a computer with no computer account in these logs',
    'piling-up': (d, f) => f.d.kinds.size + ' quiet signs within a day: ' + Array.from(f.d.kinds).join(', '),
    'no-tgt': () => 'no ticket-granting ticket in the 10 hours before',
    privileged: () => 'privileged sign-in',
    'explicit-creds': (d) => 'explicit credentials' + (d.by ? ' (' + d.by.split('\\').pop() + ')' : ''),
    delegation: (d) => 'delegated' + (d.by ? ' by ' + d.by : ''),
  };
  function tagText(g) { return TAG_TEXT[g.id](g.d || {}, g.f >= 0 ? D.J.findings[g.f] : null); }
  const tagsFor = (c, but) => D.J.tags[c.i].filter((g) => but === undefined || g.f !== but).map((g) => [RULES[g.id].context ? '' : 'w', tagText(g)]);
  const tagHTML = (t) => t.map(([k, s]) => '<span class="tag ' + k + '">' + esc(s) + '</span>').join('');
  const pill = (score) => (score ? '<span class="tag s ' + StraylogonRules.level(score) + '" title="Score out of 100">' + score + '</span>' : '');
  const scorePill = (c) => pill(scoreOf(c));
  function scoreHTML(c) {
    const tags = D.J.tags[c.i], score = scoreOf(c);
    if (!tags.length) return '';
    const sum = d3.sum(tags, (g) => g.points);
    return '<h3>Score</h3><div class="score"><b class="' + StraylogonRules.level(score) + '">' + score + '</b><dl>' +
      tags.map((g) => '<dt>+' + g.points + '</dt><dd>' + esc(cap(tagText(g))) + '<span>' + esc(RULES[g.id].why) + '</span><details><summary>Limits</summary>' + esc(RULES[g.id].limit) + '</details></dd>').join('') + '</dl></div>' +
      (sum > 100 ? '<p class="note">Adds up to ' + sum + ', capped at 100.</p>' : '');
  }
  const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
  const pathLabel = (c) => c.src + ' → ' + c.user + ' → ' + c.svc;
  function bandColour(c) { if (mapped() && tint(c.user)) return tint(c.user); return S.colorBy === 'score' ? shadeOf(scoreOf(c))[0] : 'var(--c' + (S.colorBy === 'src' ? D.colSrc.get(c.src) || 0 : D.colUser.get(c.user) || 0) + ')'; }
  function convRow(c, but) {   // but: a finding the panel already names
    return '<div class="row" data-conv="' + esc(c.key) + '" tabindex="0"><span class="sw" style="background:' + bandColour(c) + '"></span>' +
      '<div class="m"><div title="' + esc(pathLabel(c)) + '">' + esc(pathLabel(c)) + '</div><div>' + plural(c.n, 'sign-in') + (c.fail ? ' · ' + fmtInt(c.fail) + ' failed' : '') + ' · ' + (c.last - c.first < 60 ? fmtWhen(c.first) : fmtWhen(c.first) + ' to ' + fmtWhen(c.last)) + '</div>' +
      '<div class="tags">' + scorePill(c) + tagHTML(tagsFor(c, but)) + '</div></div></div>';
  }

  // One burst can touch a hundred paths. "Worth a look" lists it once, by its worst path, with the rest a click away, and
  // leads that look like one person's work go together (src/story.js).
  const leads = (convs) => StraylogonStory.leads(convs, D.J);
  function storiesNow() { if (VIEW.told) return VIEW.told; return (VIEW.told = StraylogonStory.stories(leads(VIEW.convs), D.log, D.J)); }
  const storyOf = (key) => storiesNow().stories.find((s) => s.key === key);

  // ---- what happened next: the later steps by a lead's accounts and machines (src/next.js), whatever the filter says
  const NEXT_FIRST = 8;
  const nextIndex = () => D.J.next || (D.J.next = StraylogonNext.index(D.log, D.J));
  const leadKey = (l) => (l.f >= 0 ? 'f' + l.f : 'p' + l.top.src + '\n' + l.top.user);
  function allLeads() { if (!D.J.leads) { D.J.leads = new Map(); for (const l of leads(D.convs)) D.J.leads.set(leadKey(l), l); } return D.J.leads; }
  const leadWith = (i) => { for (const l of allLeads().values()) if (l.convs.some((c) => c.i === i)) return l; return null; };
  // ls: leads of this view; each counts whole, also what the filter leaves out
  function nextOf(ls) {
    const whole = ls.map((l) => allLeads().get(leadKey(l)) || l), key = whole.map(leadKey).join('|'), had = D.J.nexts || (D.J.nexts = new Map());
    if (!had.has(key)) { const r = StraylogonNext.after(nextIndex(), whole); had.set(key, { rows: StraylogonNext.rows(nextIndex(), r.steps, NEXT_FIRST), more: r.more }); }
    return had.get(key);
  }
  // the steps listed first for every lead that stands out, for "Interesting only" to keep
  function followUps() {
    const out = []; let n = 0;
    for (const l of allLeads().values()) { if (l.score < StraylogonRules.MEDIUM || n++ >= 200) break; for (const r of nextOf([l]).rows) if (!r.late) for (const s of r.steps) out.push([s.x.c, s.at]); }
    return out;
  }
  const nextSays = (r) => (r.tag ? tagText(r.tag) : r.failed ? 'failed' : 'not seen earlier in these logs');
  const nextPath = (r) => r.src + ' → ' + r.user + ' → ' + (r.svcs.length > 2 ? r.svcs[0] + ' and ' + (r.svcs.length - 1) + ' more' : r.svcs.join(', '));
  function nextHTML(ls, what) {
    if (!ls.length || Math.max(...ls.map((l) => l.score)) < StraylogonRules.MEDIUM) return '';
    const { rows, more } = nextOf(ls), late = rows.filter((r) => r.late).length, all = S.nextAll === shownFor || !late;
    let h = '<h3>What happened next</h3>';
    if (!rows.length) return h + '<p class="note">Nothing odd or new by the same accounts and machines in the three days after.</p>';
    h += '<p class="note" style="margin:0 0 6px">Where the accounts and machines in this ' + what + ' turned up in the three days after, if it was odd or new. A low score is still a low score: some of this will be ordinary work.</p>';
    h += rows.filter((r) => all || !r.late).map((r) => '<div class="row nx" data-next="' + esc(r.svcs.length === 1 ? r.src + '\n' + r.user + '\n' + r.svcs[0] : r.src + '\n' + r.user) + '" tabindex="0"><span class="sw" style="background:' + shadeOf(r.score)[0] + '"></span><div class="m"><div title="' + esc(nextPath(r)) + '">' + esc(nextPath(r)) + '</div><div class="why">' + fmtWhen(r.at) + ' · ' + esc(r.why) + '</div><div class="tags">' + pill(r.score) + tagHTML([[r.tag ? 'w' : '', nextSays(r)]].concat(r.score >= StraylogonRules.MEDIUM ? [['', 'a lead of its own']] : [])) + '</div></div></div>').join('');
    if (late) h += '<p class="note"><a href="#" data-act="next-all">' + (all ? 'Show fewer' : 'Show ' + late + ' more, less odd or further away') + '</a></p>';
    return h + (more ? '<p class="note">It goes on. Only the first ' + StraylogonNext.MOST + ' steps are followed.</p>' : '');
  }
  const leadAttr = (l) => (l.convs.length === 1 ? 'data-conv="' + esc(l.top.key) + '"' : l.f < 0 ? 'data-pair="' + esc(l.top.src + '\n' + l.top.user) + '"' : 'data-find="' + l.f + '"');
  const said = (x) => (x.lead.convs.some((c) => x.says.startsWith(c.user)) ? x.says : cap(x.says));      // an account's name keeps its own case
  const storyWhen = (s) => fmtWhen(s.t0) + (s.t1 - s.t0 > 60 ? ' to ' + fmtWhen(s.t1) : '');
  const storyName = (s) => s.from.slice(0, 3).join(', then ') + (s.from.length > 3 ? ' and ' + (s.from.length - 3) + ' more' : '');
  function storyCard(s) {
    const most = 7;
    return '<div class="story" data-story="' + esc(s.key) + '" tabindex="0"><div class="sh">' + pill(s.score) + '<b class="mono">' + esc(storyName(s)) + '</b></div><div class="sk">' + s.steps.length + ' leads that look like one story · ' + storyWhen(s) + '</div><ol>' +
      s.steps.slice(0, most).map((x) => '<li><span>' + fmtWhen(x.t0) + '</span>' + esc(said(x)) + '</li>').join('') + (s.steps.length > most ? '<li>and ' + (s.steps.length - most) + ' more</li>' : '') + quieter(s) + '</ol></div>';
  }
  function quieter(s) { const n = nextOf(s.steps.map((x) => x.lead)).rows.filter((r) => r.score < StraylogonRules.MEDIUM).length; return n ? '<li class="quiet">then ' + plural(n, 'quieter step') + ' by the same accounts and machines</li>' : ''; }
  function storyHTML(key) {
    const s = storyOf(key);
    if (!s) return null;
    const srcs = Array.from(new Set(s.steps.flatMap((x) => x.srcs)));
    return '<button class="back" data-act="overview">← Overview</button><h2 class="mono" style="font-size:15px">' + esc(storyName(s)) + '</h2><div class="kicker">' + storyWhen(s) + (isUTC() ? ' UTC' : '') + ' · ' + s.steps.length + ' leads</div><div>' + pill(s.score) + '</div>' +
      '<p class="note">These leads share something, so they may be one person\'s work. Each says why it\'s here. The score is the worst one\'s: being in a story adds nothing.</p>' +
      '<div class="acts">' + (srcs.length <= 20 ? '<button data-act="only-story" data-v="' + esc(s.key) + '" title="Filter to where these came from">Show only ' + (srcs.length === 1 ? 'this source' : 'these ' + srcs.length + ' sources') + '</button>' : '') + '<button data-act="copy-story" data-v="' + esc(s.key) + '">Copy as text</button></div><h3>What happened</h3>' +
      s.steps.map((x) => '<div class="row" ' + leadAttr(x.lead) + ' tabindex="0"><span class="sw" style="background:' + shadeOf(x.lead.score)[0] + '"></span><div class="m"><div class="say">' + esc(said(x)) + '</div><div>' + fmtWhen(x.t0) + (x.t1 - x.t0 > 60 ? ' to ' + fmtWhen(x.t1) : '') + ' · from ' + esc(x.srcs.length > 3 ? x.srcs.length + ' addresses' : x.srcs.join(', ')) + '</div><div class="tags">' + pill(x.lead.score) + (x.why ? '<span class="tag">' + esc(x.why) + '</span>' : '') + '</div></div></div>').join('') + nextHTML(s.steps.map((x) => x.lead), 'story');
  }
  const nextText = (s) => { const l = nextOf(s.steps.map((x) => x.lead)).rows.filter((r) => !r.late); return l.length ? '\nWhat happened next, some of it perhaps ordinary:\n' + l.map((r) => '- ' + fmtStamp(r.at) + '  ' + nextPath(r) + ' (score ' + r.score + ', ' + nextSays(r) + '; ' + r.why + ')').join('\n') : ''; };
  const storyText = (s) => storyName(s) + ', ' + fmtStamp(s.t0) + ' to ' + fmtStamp(s.t1) + ' ' + (isUTC() ? 'UTC' : zoneName()) + '\n' + s.steps.map((x) => '- ' + fmtStamp(x.t0) + '  ' + said(x) + ' (score ' + x.lead.score + ', from ' + (x.srcs.length > 3 ? x.srcs.length + ' addresses' : x.srcs.join(', ')) + (x.why ? '; ' + x.why : '') + ')').join('\n') + nextText(s) + '\nPut together by straylogon from sign-in logs. The links are guesses from shared names and addresses.';
  const some = (set, names, many) => { const l = Array.from(set); return l.length === 1 ? names[l[0]] : fmtInt(l.length) + ' ' + many; };
  function leadRow(l) {
    if (l.convs.length === 1) return convRow(l.top);
    const L = D.log, u = new Set(l.convs.map((c) => L.convUser[c.i])), s = new Set(l.convs.map((c) => L.convSrc[c.i])), v = new Set(l.convs.map((c) => L.convSvc[c.i]));
    const ids = new Map(); for (const c of l.convs) for (const g of D.J.tags[c.i]) if (!RULES[g.id].context && (!ids.has(g.id) || g.points > ids.get(g.id).points)) ids.set(g.id, g);
    const t = d3.extent(l.convs.flatMap((c) => [c.first, c.last])), f = l.f < 0 ? { t0: t[0], t1: t[1] } : D.J.findings[l.f];
    const says = Array.from(ids.values()).sort((a, b) => b.points - a.points).map((g) => ['w', g.f === l.f || g.f < 0 ? (g.id.startsWith('new-') ? RULES[g.id].name.toLowerCase() : tagText(g)) : RULES[g.id].name.toLowerCase()]);
    const told = l.score >= StraylogonRules.MEDIUM ? StraylogonStory.tell(StraylogonStory.facts(l, L, D.J)) : '';        // a lead says what happened, as in a story; the rest say where
    return '<div class="row" ' + (l.f < 0 ? 'data-pair="' + esc(l.top.src + '\n' + l.top.user) + '"' : 'data-find="' + l.f + '"') + ' tabindex="0"><span class="sw" style="background:' + (S.colorBy === 'score' ? shadeOf(l.score)[0] : bandColour(l.top)) + '"></span>' +
      '<div class="m">' + (told ? '<div class="say">' + esc(told[0].toUpperCase() + told.slice(1)) + '</div><div>from ' + esc(some(s, L.places, 'sources')) + ' · ' : '<div>' + esc(some(s, L.places, 'sources') + ' → ' + some(u, L.accounts, 'accounts') + ' → ' + some(v, L.places, 'services')) + '</div><div>') + plural(l.convs.length, 'path') + ' · ' + fmtWhen(f.t0) + (f.t1 - f.t0 > 60 ? ' to ' + fmtWhen(f.t1) : '') + '</div>' +
      '<div class="tags">' + pill(l.score) + tagHTML(says.slice(0, 3)) + (says.length > 3 ? '<span class="tag">+' + (says.length - 3) + ' more</span>' : '') + '</div></div></div>';
  }

  // ------------------------------------------------------------ detail panel
  const detail = $('#detail');
  function select(sel) {
    S.sel = sel;
    if (sel.type === 'conv' && VIEW && VIEW.pages && !HG.on) {
      const c = VIEW.convMap.get(sel.key);
      const i = VIEW.pages[S.page] && VIEW.pages[S.page].convs.includes(c) ? S.page : StraylogonPager.pageOf(VIEW.pages, c);
      if (i >= 0 && i !== S.page) { S.page = i; detail.classList.add('open'); render({ anim: 300 }); return; }
    }
    if ((sel.type === 'finding' || sel.type === 'story') && VIEW && VIEW.pages && !HG.on) {        // go to the page that shows the most of it
      const told = sel.type === 'story' && storyOf(sel.key), mine = new Set(sel.type === 'finding' ? D.J.findings[+sel.key].convs : told ? told.convs.map((c) => c.i) : []), on = VIEW.pages.map((p) => p.convs.filter((c) => mine.has(c.i)).length), i = on.indexOf(d3.max(on));
      if (on[i] > on[S.page]) { S.page = i; detail.classList.add('open'); render({ anim: 300 }); return; }
    }
    applyFocus();
    refreshDetail();
    detail.classList.add('open');
  }
  function setDetail(sel) { S.sel = sel; refreshDetail(); }

  let shownFor = '', trail = [];                                          // trail: the panels that led here, so a list can be worked through
  const selKey = (s) => (s ? s.type + s.key : '');
  // open something from a list in the panel, and remember where that was
  function follow(open) {
    const was = S.sel && ['story', 'finding', 'pair', 'conv'].includes(S.sel.type) && !HG.on ? { sel: S.sel, q: S.query, at: detail.scrollTop } : null;
    open();
    if (was && !HG.on && selKey(S.sel) !== selKey(was.sel)) { trail.push({ ...was, to: selKey(S.sel) }); refreshDetail(); }
  }
  function goBack() { const t = trail.pop(); if (!t) return; if (S.query !== t.q) setQuery(t.q); select(t.sel); detail.scrollTop = t.at; }
  function refreshDetail() {
    if (!D || !VIEW) return;
    const s = S.sel;
    let html;
    if (!s) html = overviewHTML();
    else if (s.type === 'help') html = helpHTML();
    else if (s.type === 'rules') html = rulesHTML();
    else if (s.type === 'files') html = filesHTML();
    else if (s.type === 'mlink') html = mapLinkHTML(s.key);
    else if (s.type === 'changes') html = changesHTML();
    else if (s.type === 'finding') html = findingHTML(+s.key);
    else if (s.type === 'story') html = storyHTML(s.key);
    else if (s.type === 'pair') html = pairHTML(s.key);
    else if (s.type === 'conv') html = convHTML((HG.on ? HG.view : VIEW).convMap.get(s.key));
    else if (s.type === 'hnode') html = hostHTML(s.key);
    else if (s.type === 'path') html = pathHTML(VIEW.graph.paths.get(s.key));
    else if (s.type === 'node') html = nodeHTML(VIEW.graph.nodes.find((n) => n.id === s.key));
    detail.innerHTML = html || overviewHTML();
    const now = selKey(s), last = trail[trail.length - 1];
    if (last && last.to !== now) trail = [];
    else if (last) { const o = detail.querySelector('.back'); if (o) { o.insertAdjacentHTML('beforebegin', '<button class="back" data-act="back">← Back to the ' + (last.sel.type === 'story' ? 'story' : last.sel.type === 'conv' ? 'path' : 'lead') + '</button>'); o.textContent = 'Overview'; } }
    if (now !== shownFor) { detail.scrollTop = 0; shownFor = now; }
  }

  function overviewHTML() {
    const v = VIEW, told = storiesNow(), list = told.rest, top = list.filter((l) => l.score >= (v.odd ? StraylogonRules.MEDIUM : 15)).slice(0, 9);
    const n = d3.sum(v.convs, (c) => c.n), bad = d3.sum(v.convs, (c) => c.fail);
    let h = '<h2>' + (S.win ? 'Time window' : 'Log overview') + '</h2>' +
      '<div class="kicker">' + (S.query ? 'Filtered: <code>' + esc(S.query) + '</code>' : v.odd ? 'What stands out, and what happened around it' : 'All sign-ins') + (S.win ? ' · ' + fmtWhen(S.win[0]) + ' to ' + fmtWhen(S.win[1]) : '') + '</div>' +
      '<div class="grid">' +
      '<div class="stat"><div>Sign-ins</div><b>' + fmtInt(n) + '</b></div>' +
      '<div class="stat"><div>Failed</div><b>' + fmtInt(bad) + '</b></div>' +
      '<div class="stat"><div>Accounts</div><b>' + fmtInt(new Set(v.convs.map((c) => c.user)).size) + '</b></div>' +
      '<div class="stat"><div>Machines and addresses</div><b>' + fmtInt(new Set(v.convs.map((c) => c.src)).size) + '</b></div></div>';
    if (D.demo) h += '<p class="note demo">This is a made-up company, written by a script: nine days, about 200 people, and one intrusion in the last two days. Open your own logs, or drop them here.</p>';
    h += '<h3>Worth a look</h3>';
    // the stories and what's in none of them, worst first
    const show = told.stories.map((s) => [s.score, 1, storyCard(s)]).concat(top.map((l) => [l.score, 0, leadRow(l)])).sort((a, b) => b[0] - a[0] || b[1] - a[1]);
    h += show.length ? show.map((x) => x[2]).join('') : '<p class="note">Nothing in this view looks unusual.</p>';
    const more = list.length - top.length;
    if (v.odd) h += '<p class="note">Leads under 40 are hidden with the ordinary sign-ins. Open a lead to see what came after it, quiet steps too. <a href="#" data-act="all">Show everything</a></p>';
    else if (more > 0 && top.length) h += '<p class="note">' + fmtInt(more) + ' more that scored lower. <a href="#" data-act="more">Show only paths that score 15 or higher</a></p>';
    h += coverageHTML();
    h += '<h3>Busiest paths</h3>' + v.convs.slice(0, 8).map((c) => convRow(c)).join('');
    h += '<p class="note" style="margin-top:16px">Hover a band to trace it, click for details. Drag across the timeline to replay a slice of time. <a href="#" data-act="help">Filter syntax</a> · <a href="#" data-act="rules">What the rules look for</a></p>';
    h += '<p class="note credit">straylogon ' + esc(VERSION) + ' · MIT License · runs entirely in this browser, and the page is not allowed to use the network</p>';
    return h;
  }
  // What these logs can and can't show. Most wrong conclusions from sign-in logs start here.
  function coverageHTML() {
    const L = D.log, J = D.J, logs = L.logs.filter((x) => x.n).sort((a, b) => b.dc - a.dc || b.n - a.n), dcs = logs.filter((x) => x.dc), rest = logs.filter((x) => !x.dc && !x.cloud && x.logons);
    const line = (dt, dd) => '<dt>' + dt + '</dt><dd>' + dd + '</dd>';
    const nm = (x) => esc((x.key >= 0 ? L.places[x.key] : x.host.replace(/^zeek:/, ''))) + (x.zeek ? ' (Zeek)' : '');
    const few = (l) => l.slice(0, 5).map(nm).join(', ') + (l.length > 5 ? ' and ' + (l.length - 5) + ' more' : '');
    let h = '<h3>What these logs cover</h3><dl class="kv">';
    const C = L.cloud; if (C) h += cloudCover(L, C, J, line);
    if (C && C.only) return h + '</dl>';
    h += line('Controllers', dcs.length ? few(dcs) : 'none, so no Kerberos tickets');
    h += line('Servers', rest.length ? few(rest) : 'none, so nobody can say if a ticket was used');
    const own = logs.filter((x) => !x.cloud), w0 = C ? d3.min(own, (x) => x.from) : D.t0, w1 = C ? d3.max(own, (x) => x.to) : D.t1, hist = J.info.history + (w1 - w0);
    h += line(C ? 'Windows history' : 'History', fmtDur(hist) + (D.ready ? ', ' + fmtDur(D.ready.span) + ' of it from the baseline' : '') + '. ' + (J.info.starts == null ? 'Too short to say what is new or sudden: that takes 3 days. Add an older log as the baseline.' : J.info.starts <= w0 + 1 ? 'First-time rules cover the whole log.' : 'First-time rules start ' + fmtWhen(J.info.starts) + '.'));
    if (J.info.tickets) h += line('RC4', (J.info.rc4 ? fmtInt(J.info.rc4) + ' of ' : 'none of ') + plural(J.info.tickets, 'service ticket'));
    if (dcs.length) h += line('Missing logs', J.info.tgtLog === 'gaps' ? Math.round(J.info.tgtGaps * 100) + '% of sign-ins have no ticket-granting ticket here, so another controller\'s log is probably missing. The no-tgt rule is off.' : J.info.tgtLog === 'short' ? 'Can\'t tell: that takes over 10 hours of log and 10 accounts.' : 'No sign of any.');
    if (L.notes.duplicates) h += line('Duplicates', fmtInt(L.notes.duplicates) + ' records were in more than one file and counted once');
    for (const x of L.notes.clocks || []) h += line('Clock', esc(L.places[x.host]) + ' runs about ' + fmtDur(Math.abs(x.gap)) + ' ' + (x.gap > 0 ? 'ahead of' : 'behind') + ' the controllers, going by ' + plural(x.n, 'sign-in') + ' both logged. Times are shown as logged.');
    if (L.notes.zeekTwice) h += line('Seen twice', plural(L.notes.zeekTwice, 'request') + ' that Zeek and the controller both recorded, counted once');
    if (dcs.some((x) => x.zeek)) h += line('Zeek', 'Doesn\'t record pre-authentication, so AS-REP roasting can\'t be found in ' + (dcs.every((x) => x.zeek) ? 'these logs' : 'what only Zeek saw') + '. For that, add the Security log from ' + esc(Array.from(new Set(dcs.filter((x) => x.zeek && !dcs.some((y) => !y.zeek && y.key === x.key)).map((x) => L.places[x.key]))).slice(0, 4).join(', ') || 'every controller') + '.');
    const alike = (L.notes.alike || []).filter(([z]) => !(z in SET.alias));
    if (alike.length) h += line('Two names?', (L.zeekCounts && d3.sum(Object.values(L.zeekCounts)) && alike.some(([z]) => z[0] !== '@') ? 'Zeek and Windows' : 'Entra ID and Windows') + ' seem to call these by different names, so their history is split:<br><span class="mono">' + alike.slice(0, 6).map(([z, w, n]) => esc(z + ' = ' + w) + (n ? '</span> <span class="n">' + esc(n) + '</span><span class="mono">' : '')).join('<br>') + '</span>' + (alike.length > 6 ? '<br>and ' + (alike.length - 6) + ' more' : '') + '<br><button class="lnkb" data-act="alias">Count each pair as one</button>');
    const j = L.joins.ticket + L.joins.ntlm + L.joins.fail + L.joins.explicit;
    if (j) h += line('Joined', plural(j, 'sign-in') + ' logged by both a controller and the machine, counted once');
    return h + '</dl>';
  }

  // what Entra's own logs can show: which of them are here, and what this export left out
  function cloudCover(L, C, J, line) {
    const missing = [1, 2, 3].filter((k) => !C.by[k]).map((k) => ENTRA.STREAM_NAME[k]);
    let h = line('Entra ID', [1, 2, 3, 4].filter((k) => C.by[k]).map((k) => fmtInt(C.by[k]) + ' ' + ENTRA.STREAM_NAME[k]).join(', ') + (missing.length ? '. None from the ' + missing.join(' or ') + ' log' + (missing.length > 1 ? 's' : '') + (C.by[2] ? '' : ', which is where a stolen token shows') : ''));
    h += line(C.only ? 'History' : 'Entra ID history', fmtDur(J.info.cloud.history + C.t1 - C.t0) + '. ' + (J.info.cloud.starts === null ? 'Too short to say what is new: that takes 3 days.' : 'First-time rules start ' + fmtWhen(J.info.cloud.starts) + '.'));
    if (C.steps) h += line('Steps', fmtInt(C.steps) + ' records of sign-ins still under way, counted once as each one ended');
    if (C.by[1] || C.by[2]) h += line('Devices', C.devices ? 'named in ' + Math.round(100 * C.devices / C.n) + '% of sign-ins. The rest show an address' : 'no names in this export, so every source is an address');
    if (!C.sessions) h += line('Sessions', 'no session IDs, so a session used in two places can\'t be seen');
    if (!C.asn) h += line('Networks', 'no network numbers (ASN), so spraying from many addresses can\'t be seen');
    return h;
  }

  // the files that are open: what each holds, and what to do with it
  function filesHTML() {
    const st = new Map(D.stats.files.map((f) => [f.id, f]));
    let h = '<button class="back" data-act="overview">← Overview</button><h2>' + (D.demo ? 'The demo' : plural(D.files.length, 'file')) + '</h2><div class="kicker">' + fmtInt(D.log.n) + ' sign-in events once merged' + (D.log.notes.duplicates ? ', ' + plural(D.log.notes.duplicates, 'duplicate') + ' left out' : '') + '</div>';
    h += '<div class="acts"><button data-act="add-files">' + (D.demo ? 'Open logs' : 'Add files') + '</button>' + (IN_FRAME ? '' : '<button data-act="save">Save as one file</button>') + (D.demo ? '' : '<button data-act="start-over">Start over</button>') + '</div>';
    if (D.demo) return h + '<p class="note">A made-up company, written by a script. Opening your own logs replaces it.</p>';
    for (const f of D.files) {
      const s = st.get(f.id) || { dup: 0 };
      h += '<h3 class="mono fn">' + esc(f.name) + '</h3><dl class="kv"><dt>From</dt><dd>' + esc(f.hosts.slice(0, 4).map((x) => (x === ENTRA.HOST ? ENTRA.PLACE : x.replace(/^zeek:/, 'Zeek at '))).join(', ')) + (f.hosts.length > 4 ? ' and ' + (f.hosts.length - 4) + ' more' : '') + '</dd><dt>Time</dt><dd>' + fmtStamp(f.t0) + '<br>' + fmtStamp(f.t1) + '</dd>' +
        '<dt>Sign-ins</dt><dd>' + fmtInt(f.n) + ' events' + (s.dup ? ', ' + fmtInt(s.dup) + ' already in another file' : '') + '</dd>' + (f.bare ? '<dt>Zone</dt><dd>' + esc(f.zone || 'UTC') + ' <button class="lnkb" data-act="zone" data-v="' + f.id + '">Change</button></dd>' : '') + '</dl>' +
        (D.files.length > 1 ? '<div class="acts"><button data-act="drop-file" data-v="' + f.id + '">Remove</button></div>' : '');
    }
    return h;
  }
  // after a file was added or taken away: which leads that moved
  function changesHTML() {
    const c = lastChange;
    if (!c) return null;
    const row = (l, live) => '<div class="row"' + (live ? (l.f >= 0 ? ' data-find="' + l.f + '"' : ' data-conv="' + esc(l.key) + '"') + ' tabindex="0"' : ' style="cursor:default"') + '><span class="sw" style="background:' + shadeOf(l.score)[0] + '"></span><div class="m"><div>' + esc(l.src + ' → ' + l.who) + '</div><div>' + esc(l.says) + ' · ' + fmtWhen(l.t) + '</div><div class="tags">' + (l.was === undefined ? pill(l.score) : '<span class="tag">was ' + l.was + '</span>' + pill(l.score)) + '</div></div></div>';
    const part = (title, l, live, note) => (l.length ? '<h3>' + title + ' (' + fmtInt(l.length) + ')</h3>' + (note ? '<p class="note" style="margin:0 0 6px">' + note + '</p>' : '') + l.slice(0, 40).map((x) => row(x, live)).join('') + (l.length > 40 ? '<p class="note">and ' + (l.length - 40) + ' more</p>' : '') : '');
    let h = '<button class="back" data-act="overview">← Overview</button><h2>What changed</h2><div class="kicker">' + esc(c.added ? 'Added ' + c.added.join(', ') : c.removed ? 'Removed ' + c.removed : c.zone || '') + '</div><p style="margin:0">Everything was scored again.' + (c.dup ? ' ' + plural(c.dup, 'record') + ' in more than one file ' + (c.dup === 1 ? 'was' : 'were') + ' counted once.' : '') + '</p>';
    h += part('New', c.fresh, true) + part('Scored higher', c.up, true) + part('Scored lower', c.down, true) + part('Gone', c.gone, false, 'Under 40 now, usually because the other log shows it had happened before.');
    if (!(c.fresh.length + c.up.length + c.down.length + c.gone.length)) h += '<p class="note">No lead moved.</p>';
    if (c.still) h += '<p class="note">' + plural(c.still, 'lead') + ' stayed the same.</p>';
    return h + '<div class="acts"><button data-act="files">All open files</button></div>';
  }

  const kindOf = (k) => { const t = D.type.get(k); return t === 3 ? 'signing in to the domain itself' : t === 4 ? 'an NTLM check. The controller\'s log names the workstation, not the server that was being reached' : t === 5 ? 'app or API in the cloud' : k === ENTRA.PLACE && D.log.cloud ? 'Microsoft\'s cloud sign-in service' : D.dcs.has(k) ? 'domain controller' : t === 2 ? 'service account' : 'machine'; };

  function pathHTML(p) {
    if (!p) return null;
    if (p.convs.length === 1) return convHTML(p.convs[0], true);
    return '<button class="back" data-act="overview">← Overview</button>' +
      '<h2 class="mono" style="font-size:14px">' + esc(pathTitle(p)) + '</h2>' +
      '<div class="kicker">' + p.convs.length + ' paths grouped into this band</div>' + sums(p.convs) +
      '<h3>Paths</h3>' + byScore(p.convs).slice(0, 200).map((c) => convRow(c)).join('');
  }
  const byScore = (l) => l.slice().sort((a, b) => scoreOf(b) - scoreOf(a) || b.v - a.v);
  const sums = (convs) => '<div class="grid" style="margin-top:10px"><div class="stat"><div>Sign-ins</div><b>' + fmtInt(d3.sum(convs, (c) => c.n)) + '</b></div><div class="stat"><div>Failed</div><b>' + fmtInt(d3.sum(convs, (c) => c.fail)) + '</b></div></div>';

  function findingHTML(i) {
    const f = D.J.findings[i], L = D.log;
    if (!f) return null;
    const mine = new Set(f.convs), convs = byScore(VIEW.convs.filter((c) => mine.has(c.i)));
    if (!convs.length) return null;
    const r = RULES[f.rule], g = D.J.tags[convs[0].i].find((x) => x.f === i) || D.J.tags[convs[0].i][0];
    const src = new Set(convs.map((c) => c.src)), user = new Set(convs.map((c) => c.user));
    let h = '<button class="back" data-act="overview">← Overview</button><h2>' + esc(r.name) + '</h2><div class="kicker">' + fmtStamp(f.t0) + ' to ' + fmtStamp(f.t1) + (isUTC() ? ' UTC' : '') + ' · ' + plural(convs.length, 'path') + '</div>';
    h += '<p style="margin:0">' + esc(cap(tagText(g).replace(/^[^:]+: /, ''))) + '.</p><p class="note">' + esc(r.why) + '</p><p class="note"><b>Limits.</b> ' + esc(r.limit) + '</p>';
    if (f.rule === 'kerberoast') h += '<p class="note"><b>Were the tickets used?</b> ' + (f.d.used ? fmtInt(f.d.used) + ' of them, going by the servers\' own logs.' : 'Use not visible in these logs. A cracked ticket is never used at all, so that wouldn\'t clear it.') + '</p>';
    h += '<div class="acts"><button data-act="only-find" data-v="' + i + '">Show only this</button>' + (user.size === 1 ? graphButton('a:' + convs[0].user, 'Graph: account') : '') + (src.size === 1 ? graphButton('m:' + convs[0].src, 'Graph: source') : '') + '</div>';
    const l = allLeads().get('f' + i);
    return h + '<h3>Paths</h3>' + convs.slice(0, 300).map((c) => convRow(c, i)).join('') + (l ? nextHTML([l], 'lead') : '');
  }
  const graphButton = (k, text) => '<button data-act="graph" data-v="' + esc(k) + '" title="Everything it dealt with, as a graph">' + text + '</button>';

  // one account from one source, whatever it signed in to
  function pairHTML(key) {
    const [src, user] = key.split('\n'), convs = byScore(VIEW.convs.filter((c) => c.src === src && c.user === user));
    if (!convs.length) return null;
    return '<button class="back" data-act="overview">← Overview</button><h2 class="mono" style="font-size:14px">' + esc(src + ' → ' + user) + '</h2><div class="kicker">' + esc(user) + ' signed in from ' + esc(src) + ' to ' + plural(convs.length, 'service') + '</div>' + sums(convs) +
      '<div class="acts">' + graphButton('a:' + user, 'Graph: account') + graphButton('m:' + src, 'Graph: source') + '</div><h3>Paths</h3>' + convs.slice(0, 200).map((c) => convRow(c)).join('') + (allLeads().has('p' + key) ? nextHTML([allLeads().get('p' + key)], 'lead') : '');
  }

  function nodeHTML(nd) {
    if (!nd) return null;
    const col = COLS.find((x) => x.k === nd.col);
    const convs = byScore(nd.other ? nd.paths.flatMap((pk) => VIEW.graph.paths.get(pk).convs) : VIEW.convs.filter((c) => col.keys(c).includes(nd.key)));
    const field = FIELD_OF[nd.col];
    let h = '<button class="back" data-act="overview">← Overview</button><h2 class="mono">' + esc(nd.other || !nd.key ? cap(nodeLabel(nd).main) : nd.key) + '</h2><div class="kicker">' + (nd.other ? '' : nd.col === 'u' ? 'Account' : nd.col === 's' ? 'Signed in from here' : nd.col === 'd' ? (nd.key === ENTRA.PLACE && D.log.cloud ? 'Microsoft\'s cloud sign-in service: it answered these' : nd.key ? 'Domain controller: it answered these' : 'The controller\'s own log would say which one answered') : cap(kindOf(nd.key))) + '</div>';
    if (!nd.other && nd.col !== 'd') h += entityHTML((nd.col === 'u' ? 'a:' : 'm:') + nd.key);
    h += sums(convs);
    if (!nd.other) h += '<div class="acts">' + (nd.key ? graphButton((nd.col === 'u' ? 'a:' : 'm:') + nd.key, 'Graph') : '') + partButtons(field, valueOf(nd)) + '</div>';
    h += '<h3>Paths (' + fmtInt(convs.length) + ')</h3>' + convs.slice(0, 200).map((c) => convRow(c)).join('');
    return h;
  }
  // what the whole log knows about one account or machine
  function entityHTML(key) {
    const L = D.log, name = key.slice(2), acct = key[0] === 'a', id = (acct ? L.accounts : L.places).indexOf(name);
    if (id < 0) return '';
    const ips = new Map(), tgt = [0, 0], mine = acct ? L.convUser : L.convSrc;
    let first = Infinity, last = -Infinity, priv = 0;
    for (let c = 0; c < mine.length; c++) {
      if (mine[c] !== id) continue;
      for (let q = L.start[c]; q < L.start[c + 1]; q++) {
        const i = L.rows[q];
        if (L.t[i] < first) first = L.t[i]; if (L.t[i] > last) last = L.t[i];
        if (L.kind[i] === KIND.TGT) tgt[0]++; else if (L.kind[i] === KIND.RENEW) tgt[1]++;
        if (L.flags[i] & FLAG.PRIV) priv++;
        if (!acct && L.ip[i]) { const p = L.ips[L.ip[i]]; ips.set(p, (ips.get(p) || 0) + 1); }
      }
    }
    if (first === Infinity) return '';
    const line = (dt, dd) => '<dt>' + dt + '</dt><dd>' + dd + '</dd>', list = Array.from(ips).sort((a, b) => b[1] - a[1]).map(([p]) => p);
    return '<dl class="kv">' + (!acct && list.length && !(list.length === 1 && list[0] === name) ? line('Addresses', '<span class="mono">' + list.slice(0, 6).map(esc).join('<br>') + '</span>' + (list.length > 6 ? '<br>and ' + (list.length - 6) + ' more' : '')) : '') +
      (!acct && list.length === 1 && list[0] === name ? line('Name', 'unknown. No machine account asked for tickets from this address near these times') : '') +
      line('First seen', fmtStamp(first)) + line('Last seen', fmtStamp(last)) + (tgt[0] ? line('Domain sign-ins', plural(tgt[0], 'ticket-granting ticket') + (tgt[1] ? ', ' + plural(tgt[1], 'renewal') : '')) : '') + (priv ? line('Privileged', plural(priv, 'sign-in')) : '') + '</dl>';
  }

  // Everything the log holds for one path, whatever the time window
  function factsOf(c) {
    const L = D.log, count = () => new Map(), up = (m, k) => m.set(k, (m.get(k) || 0) + 1);
    const ev = count(), enc = count(), sk = count(), why = count(), lt = count(), ips = count(), adv = count(), pre = count(), auth = count(), app = count(), where = count(), how = count(), sys = count(), sessions = new Set();
    let tickets = 0, used = 0, zeek = 0;
    for (let q = L.start[c]; q < L.start[c + 1]; q++) {
      const i = L.rows[q], k = L.kind[i];
      up(ev, k === TOKEN ? 'Entra ID ' + ENTRA.STREAM_NAME[L.id[i]] : (L.flags[i] & FLAG.ZEEK ? 'Zeek ' : '') + L.id[i]);
      if (k === TOKEN) { const x = ENTRA.infoOf(L.extras[L.extra[i]]); up(auth, 'Entra ID'); up(app, x.app || 'not named'); if (x.country) up(where, x.country + (x.city ? ', ' + x.city : '') + (x.asn ? ' (AS' + x.asn + ')' : '')); up(how, [x.client, ENTRA.deviceCode(x) ? 'device code' : x.protocol, x.token && !/^none$/i.test(x.token) ? x.token.replace(/([A-Z])/g, ' $1').toLowerCase() : ''].filter(Boolean).join(', ') || 'not said'); if (x.os || x.browser) up(sys, [x.os, x.browser].filter(Boolean).join(', ')); if (L.sess[i] >= 0) sessions.add(L.sess[i]); }
      if (L.enc[i] !== 255) up(enc, L.enc[i]);
      if (L.skey[i] !== 255 && !(L.flags[i] & FLAG.FAIL)) up(sk, L.skey[i]);
      if (L.flags[i] & FLAG.FAIL) up(why, L.status[i]);
      if (L.lt[i] !== 255) up(lt, L.lt[i]);
      if (L.ip[i]) up(ips, L.ips[L.ip[i]]);
      if (L.auth[i] === 1 || L.auth[i] === 2) up(auth, L.auth[i] === 1 ? 'Kerberos' : 'NTLM');
      if (k === KIND.TGT && L.pre[i] !== 255) up(pre, L.pre[i]);
      if ((k === KIND.TICKET || k === KIND.TGT) && L.extra[i] && !(L.flags[i] & FLAG.DELEGATED) && !(L.flags[i] & FLAG.ZEEK)) up(adv, L.extras[L.extra[i]]);
      if (k === KIND.TICKET) { tickets++; if (L.flags[i] & FLAG.USED) used++; if (L.flags[i] & FLAG.ZEEK) zeek++; }
    }
    const l = (m) => Array.from(m).sort((a, b) => b[1] - a[1]);
    const svc = L.convSvc[c], own = L.logs.filter((x) => x.key === svc && x.logons > 0);
    return { events: l(ev), enc: l(enc), sk: l(sk), why: l(why), lt: l(lt), addresses: l(ips).map(([p]) => p), adv: l(adv), pre: l(pre), auth: l(auth), app: l(app), where: l(where), how: l(how), sys: l(sys), sessions: sessions.size, cloud: L.svcType[svc] === 5, tickets, used, visible: own.length > 0 || (zeek > 0 && D.stats.ap > 0), own };
  }
  function useText(f, svc) {
    if (!f.tickets) return '';
    if (f.visible) {
      const rest = f.tickets - f.used;
      return (f.used ? fmtInt(f.used) + ' of ' + plural(f.tickets, 'ticket') + ' seen used' : 'asked for, but no matching sign-in') + (f.own.length ? ' in ' + esc(svc) + '\'s own log' : ', by ticket hash') + (rest && f.used ? '. The rest have no matching sign-in there' : '') + '.';
    }
    return 'Use not visible in these logs. ' + (D.type.get(svc) === 2 ? 'A ticket names the service account, not the server it runs on.' : 'Add ' + esc(svc) + '\'s Security log to see it.');
  }

  function convHTML(c, fromPath) {
    if (!c) return null;
    const L = D.log, f = factsOf(c.i), line = (dt, dd) => (dd ? '<dt>' + dt + '</dt><dd>' + dd + '</dd>' : '');
    const times = (l, name) => l.map(([k, n]) => esc(name(k)) + (l.length > 1 ? ' <span class="n">×' + fmtInt(n) + '</span>' : '')).join('<br>');
    let h = '<button class="back" data-act="overview">← Overview</button>';
    h += '<h2 class="mono" style="font-size:14px">' + esc(pathLabel(c)) + '</h2>';
    h += '<div class="kicker">' + esc(c.user) + ' signed in from ' + esc(c.src) + (c.svc === 'krbtgt' ? ' to the domain' : D.type.get(c.svc) === 4 ? ' with NTLM' : ' to ' + esc(c.svc)) + '</div>';
    h += '<div>' + scorePill(c) + tagHTML(tagsFor(c)) + '</div>' + sums([c]);
    h += scoreHTML(c);
    h += '<h3>Details</h3><dl class="kv">' +
      line('Account', '<span class="mono">' + esc(c.user) + '</span>') + line('From', '<span class="mono">' + esc(c.src) + '</span>' + (f.addresses.length && f.addresses.some((x) => x !== c.src) ? '<br><span class="n mono">' + f.addresses.slice(0, 4).map(esc).join(', ') + (f.addresses.length > 4 ? ' and ' + (f.addresses.length - 4) + ' more' : '') + '</span>' : '')) +
      line(f.cloud ? 'Answered by' : 'Controller', c.legs.map((l) => (l.dc ? '<span class="mono">' + esc(l.dc) + '</span>' : 'not in these logs') + (c.legs.length > 1 ? ' <span class="n">×' + fmtInt(l.n) + '</span>' : '')).join('<br>')) +
      line('Target', '<span class="mono">' + esc(c.svc) + '</span><br><span class="n">' + kindOf(c.svc) + (D.type.get(c.svc) === 1 ? c.own ? '. Its own log shows the sign-in' : '. Asked for; its own log isn\'t here' : '') + '</span>') +
      (f.cloud ? line('App used', times(f.app.slice(0, 6), (x) => x)) + line('Where', times(f.where.slice(0, 6), (x) => x)) + line('How', times(f.how.slice(0, 5), (x) => x)) + line('System', times(f.sys.slice(0, 5), (x) => x)) + line('Sessions', f.sessions ? fmtInt(f.sessions) : '') : '') +
      line('Signed in with', times(f.auth, (x) => x)) + line('Sign-in type', times(f.lt, (x) => LOGON[x] || 'type ' + x)) +
      line('Encryption', times(f.enc, encName)) + line('Session key', f.sk.length && (f.sk.length !== f.enc.length || f.sk.some(([k]) => !f.enc.some(([e]) => e === k))) ? times(f.sk, encName) : '') + line('Client offered', times(f.adv.slice(0, 3), (x) => x.replace(/-CTS-HMAC-SHA1-96/g, '').replace(/-HMAC/g, ''))) + line('Pre-authentication', times(f.pre, (x) => PREAUTH[x] || 'type ' + x)) +
      line('Failures', times(f.why, (x) => statusText(x, f.cloud ? TOKEN : 0))) + line('Tickets', useText(f, c.svc)) +
      line('First seen', fmtStamp(c.first)) + line('Last seen', fmtStamp(c.last)) + '</dl>';
    const inQ = [['src', c.src], ['user', c.user], ['svc', c.svc]].some(([k, v]) => { const x = FE.has(S.query, k, v); return x.shown || x.hidden; });
    h += '<div class="acts">' + graphButton('a:' + c.user, 'Graph: account') + graphButton('m:' + c.src, 'Graph: source') + (D.type.get(c.svc) <= 2 || f.cloud ? graphButton('m:' + c.svc, f.cloud ? 'Graph: app' : 'Graph: service') : '') +
      '<button data-act="only-conv" data-k="' + esc(c.key) + '">Show only this</button><button data-act="hide" data-f="svc" data-v="' + esc(c.svc) + '" title="Add !svc:' + esc(c.svc) + ' to the filter">Hide service</button>' +
      '<button data-act="clear-conv" data-k="' + esc(c.key) + '"' + (inQ ? '' : ' disabled') + ' title="' + (inQ ? 'Take its source, account and service out of the filter' : 'The filter doesn\'t name it') + '">Clear filter</button>' +
      '<button data-act="copy-conv" data-k="' + esc(c.key) + '">Copy as JSON</button></div>';
    const lead = scoreOf(c) >= StraylogonRules.MEDIUM && leadWith(c.i); if (lead) h += nextHTML([lead], 'lead');
    h += eventsHTML(c.i);
    return h;
  }
  function eventsHTML(ci) {
    const L = D.log, all = Array.from(L.rows.subarray(L.start[ci], L.start[ci + 1])), win = S.win, rows = win ? all.filter((i) => L.t[i] >= win[0] && L.t[i] <= win[1]) : all, MOST = 300;
    const what = (i) => {
      const x = [], fl = L.flags[i];
      if (fl & FLAG.FAIL) x.push('<b class="bad">' + esc(statusText(L.status[i], L.kind[i])) + (L.kind[i] === TOKEN && L.opts[i] > 1 ? ' ×' + L.opts[i] : '') + '</b>');
      if (L.kind[i] === TOKEN) { const y = ENTRA.infoOf(L.extras[L.extra[i]]); if (!(fl & FLAG.FAIL) && L.status[i]) x.push(esc(statusText(L.status[i], TOKEN))); x.push(esc(y.app)); if (ENTRA.deviceCode(y)) x.push('<b class="bad">device code</b>'); else if (y.protocol) x.push(esc(y.protocol)); if (L.places[L.src[i]] !== L.ips[L.ip[i]]) x.push('<span class="mono">' + esc(L.ips[L.ip[i]]) + '</span>'); }
      if (L.enc[i] !== 255) x.push(encName(L.enc[i]));
      if (L.lt[i] !== 255) x.push(LOGON[L.lt[i]] || 'type ' + L.lt[i]);
      if (L.auth[i] === 2 && L.id[i] !== 4776) x.push('NTLM');
      if (L.pre[i] === 0) x.push('<b class="bad">no pre-authentication</b>');
      if (fl & FLAG.PRIV) x.push('privileged');
      if (fl & FLAG.EXPLICIT) x.push('explicit credentials');
      if (L.kind[i] === KIND.TICKET && fl & FLAG.USED) x.push('used');
      return x.join(', ');
    };
    return '<h3>Events (' + fmtInt(rows.length) + (win && rows.length !== all.length ? ' of ' + fmtInt(all.length) + ', in this window' : '') + ')</h3><div class="scroll"><table><tr><th>Time</th><th>Event</th><th>What</th><th>Log</th></tr>' +
      rows.slice(0, MOST).map((i) => '<tr><td>' + (long() ? fmtStamp(L.t[i]) : fmtClock(L.t[i])) + '</td><td title="' + esc(L.kind[i] === TOKEN ? ENTRA.STREAM_NAME[L.id[i]] : EVENT[L.id[i]]) + '">' + (L.kind[i] === TOKEN ? 'Entra ID' : L.flags[i] & FLAG.ZEEK ? 'Zeek' : L.id[i]) + '</td><td class="wrap">' + what(i) + '</td><td title="' + esc(L.hosts[L.host[i]]) + '">' + esc(L.kind[i] === TOKEN ? 'Entra' : L.hosts[L.host[i]].replace(/^zeek:.*/, 'Zeek').split('.')[0]) + '</td></tr>').join('') +
      '</table></div>' + (rows.length > MOST ? '<p class="note">First ' + MOST + ' of ' + fmtInt(rows.length) + '.</p>' : '') +
      (rows.some((i) => L.flags[i] & FLAG.ABSORBED) ? '<p class="note">The controller and the server both logged some of these. They count once.</p>' : '');
  }

  // "Hide this" adds !field:value to the filter bar; "Clear filter" takes out only what the filter says about this one
  function partButtons(field, v) {
    const x = FE.has(S.query, field, v);
    return '<button data-act="hide" data-f="' + field + '" data-v="' + esc(v) + '" title="Add !' + field + ':' + esc(v) + ' to the filter">Hide this</button>' +
      '<button data-act="clear-part" data-f="' + field + '" data-v="' + esc(v) + '"' + (x.shown || x.hidden ? '' : ' disabled') + ' title="' + (x.shown || x.hidden ? 'Take ' + field + ':' + esc(v) + ' out of the filter, and nothing else' : 'The filter doesn\'t name it') + '">Clear filter</button>';
  }

  function rulesHTML() {
    return '<button class="back" data-act="overview">← Overview</button><h2>What the rules look for</h2><p class="note">Points add up along a path and stop at 100. 60 and up is high, 40 and up is medium. Nothing but a combination reaches high. It ranks leads; it doesn\'t give verdicts.</p>' +
      Object.entries(RULES).map(([id, r]) => '<h3>+' + r.points + ' · ' + esc(r.name) + ' <a href="#" data-act="try" data-q="tag:' + id + '"><code>tag:' + id + '</code></a></h3><p style="margin:0">' + esc(r.why) + '</p><p class="note" style="margin:4px 0 0">' + esc(r.limit) + '</p>').join('');
  }
  function helpHTML() {
    return '<button class="back" data-act="overview">← Overview</button><h2>Filter syntax</h2><div class="help">' +
      '<p>Type <code>field:value</code> pairs. Different fields must all match; repeating a field, or a comma between values, means either value. Put <code>!</code> in front to exclude.</p>' +
      '<p><code>user:lgrove</code> <code>user:CORP\\lgrove</code> <code>user:lgrove@corp.example</code> <code>user:svc_*</code></p>' +
      '<p><code>src:WS-104</code> <code>src:10.20.0.0/16</code> <code>svc:FILE01,FILE02</code> <code>dc:DC01</code></p>' +
      '<p><code>event:4769</code> <code>enc:rc4</code> <code>logon:rdp</code> <code>auth:ntlm</code></p>' +
      '<p>For Entra ID: <code>auth:entra</code> <code>app:"Azure Portal"</code> <code>country:US</code> <code>logon:noninteractive</code> <code>status:mfa</code></p>' +
      '<p><code>status:fail</code> <code>status:ok</code> <code>status:password</code> <code>status:nouser</code> <code>status:blocked</code> <code>status:0x18</code></p>' +
      '<p><code>time:03:04:01Z-03:09:01Z</code> (the timeline writes this one for you)</p>' +
      '<p>These test a whole path, one source, account and service: <code>score&gt;=60</code> <code>score:high</code> <code>signins&gt;100</code> <code>failures&gt;=5</code> <code>tag:kerberoast</code> <code>!tag:privileged</code>. <a href="#" data-act="rules">All the tags</a></p>' +
      '<p>A bare word searches every account, machine and service name.</p>' +
      '<h3>Try on the demo</h3>' +
      ['score>=40', 'tag:kerberoast', 'enc:rc4', 'status:fail', 'auth:ntlm', 'user:svc_* !src:MON01,SCAN01,BACKUP01'].map((q) => '<p><a href="#" data-act="try" data-q="' + esc(q) + '"><code>' + esc(q) + '</code></a></p>').join('') +
      '<h3>Clicks</h3><p>The filter bar holds the whole filter, and clicks edit it. Click a source, account, controller or target to put it in the filter, replacing only that part. Hold Shift and click several to have any of them; they apply when you let go of Shift. Click it again, or press Esc, to take it back out. ↶ undoes the last change; it\'s the same as the browser\'s Back. Clicking a band only opens its details.</p>' +
      '<h3>Interesting only</h3><p>On to begin with, in every view. It keeps the paths that score 40 or more, what the same account or machine did in the ten minutes around whatever gave them their score, and what happened next, drawn faintly. The top line always says how many sign-ins that is out of how many. Naming something in the filter shows all of it, ordinary or not.</p>' +
      '<h3>The map</h3><p><b>Map</b> at the top draws machines and services, and a line for each account that went from one to another. The pictures say what each is: a screen for a workstation, a rack for a server, a shield for a domain controller, a cog for a service account, a globe for an address with no name, a cloud for an app behind Entra ID, a triangle for the domain. The accounts that matter have a colour each. Thick, glowing lines score high. What only happened around it is small, at the edge.</p><p>A fan of alike things is one bubble with a number; click it to open it. Drag anything to move it. Double-click a machine to put it in the middle with everything it dealt with: where people came from on the left, what was reached on the right. Controllers are left off, because every sign-in goes through one; <b>Controllers</b> puts them on.</p>' +
      '<h3>Stories</h3><p>Leads that look like one person\'s work are put together under <b>Worth a look</b>, in the order they happened: the same source, an account that had just been got into, a service account whose ticket had just been taken, a server that was just reached, or the same network in the cloud. Click one to see why each lead is in it. It changes no score.</p>' +
      '<h3>What happened next</h3><p>Under every lead and story: where its accounts, and the machines it came from or reached, turned up in the three days after, when that was odd or new. The quiet part of a break-in is usually there, and so is some ordinary work. It changes no score either.</p>' +
      '<h3>What\'s hidden</h3><p>Windows signs in to itself all day. <b>Machinery</b> is computer accounts talking to domain controllers, SYSTEM, the desktop window and font sessions, and service sign-ins. <b>Ticket-granting</b> is event 4768, which would send every band to krbtgt. The buttons at the top show them. Anything that scores 40 or more is never hidden, and naming them in the filter (<code>event:4768</code>, <code>user:WS-104$</code>) shows them too.</p>' +
      '<h3>Time</h3><p>The time window is part of the filter: dragging on the timeline writes <code>time:…</code>, and typing one moves the timeline. Times are in UTC (the <code>Z</code>) unless you switch the button under ▶ to <b>Local</b>. A time can name its own zone: <code>time:19:04-19:09-08:00</code>. When the log runs past midnight the term has dates. Delete the term, or double-click the timeline, for the whole log.</p>' +
      '<h3>Links</h3><p><b>Copy link</b> (🔗 by the filter) gives an address that opens this view. It all sits after the <code>#</code>, which browsers never send to a server. Names you clicked are written as numbers that mean nothing without the same log. Names you typed go in as you typed them, and the page tells you so. Whoever opens it loads the same log to see the view.</p>' +
      '<h3>Pages</h3><p>When there is more than one screen holds, the diagram splits into pages. The first is what stands out: every path that scores 40 or more. The rest hold everything, a share of the services each. Turn pages with the arrows under the diagram, or ← and →.</p></div>';
  }

  // a step may be somewhere the filter doesn't reach: then the filter goes to it
  function openStep(key) {
    const [src, user, svc] = key.split('\n'), here = () => (HG.on ? HG.view : VIEW).convs.some((c) => c.src === src && c.user === user && (!svc || c.svc === svc));
    if (!here()) { if (HG.on) closeHostGraph(true); S.lastClick = null; for (const [f, v] of [['src', src], ['user', user]]) S.clicked.add(f + ':' + v); setQuery(FE.set(FE.set('', 'src', src), 'user', user)); }
    select(svc ? { type: 'conv', key } : { type: 'pair', key });
  }
  detail.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.matches('.row, .story')) e.target.click(); });
  detail.addEventListener('click', (e) => {
    if (e.target.closest('summary')) return;
    const a = e.target.closest('[data-act],[data-conv],[data-find],[data-pair],[data-story],[data-next]');
    if (!a) return;
    e.preventDefault();
    if (a.dataset.story) { select({ type: 'story', key: a.dataset.story }); return; }
    if (a.dataset.conv) { follow(() => select({ type: 'conv', key: a.dataset.conv })); return; }
    if (a.dataset.pair) { follow(() => select({ type: 'pair', key: a.dataset.pair })); return; }
    if (a.dataset.find) { follow(() => select({ type: 'finding', key: a.dataset.find })); return; }
    if (a.dataset.next) { follow(() => openStep(a.dataset.next)); return; }
    const act = a.dataset.act, find = (k) => (HG.on ? HG.view : VIEW).convMap.get(k);
    const clicked = (f, v) => S.clicked.add(f + ':' + v);
    if (act === 'overview') { S.sel = null; applyFocus(); refreshDetail(); }
    else if (act === 'back') goBack();
    else if (act === 'help' || act === 'rules' || act === 'files') select({ type: act });
    else if (act === 'all') $('#odd').click();
    else if (act === 'alias') { for (const [z, w] of D.log.notes.alike || []) if (!(z in SET.alias)) { SET.alias[z] = w; SET.aliasText = (SET.aliasText ? SET.aliasText + '\n' : '') + z + '=' + w; } changeFiles('zones', { zones: [] }, { zone: 'Two names for one thing, paired' }); }
    else if (act === 'add-files') $('#file').click();
    else if (act === 'start-over') startOver();
    else if (act === 'save') openSave();
    else if (act === 'drop-file') { const f = D.files.find((x) => x.id === +a.dataset.v); if (f) changeFiles('keep', { ids: D.files.filter((x) => x !== f).map((x) => x.id) }, { removed: f.name }); }
    else if (act === 'zone') { const f = D.files.find((x) => x.id === +a.dataset.v); if (f) askZones([{ ...f, guess: null }]).then((z) => { if (z) changeFiles('zones', { zones: z }, { zone: f.name + ' read as ' + z[0][1] }); }); }
    else if (act === 'try') setQuery(a.dataset.q);
    else if (act === 'next-all') { S.nextAll = S.nextAll === shownFor ? null : shownFor; refreshDetail(); }
    else if (act === 'more') addToken('score>=15');
    else if (act === 'copy-story') { const s = storyOf(a.dataset.v); if (s) copyText(storyText(s), 'Story copied. It names accounts and machines'); }
    else if (act === 'only-story') {
      const s = storyOf(a.dataset.v); if (!s) return;
      if (HG.on) closeHostGraph(true);
      S.lastClick = null;
      setQuery(Array.from(new Set(s.steps.flatMap((x) => x.srcs))).reduce((q, v, k) => { clicked('src', v); return k ? FE.add(q, 'src', v) : FE.set(q, 'src', v); }, qEl.value.trim()));
    }
    else if (act === 'graph') openHostGraph(a.dataset.v);
    else if (act === 'hg-center') { if (HG.on) recenter(a.dataset.v); else openHostGraph(a.dataset.v); }
    else if (act === 'hg-sankey') { const f = a.dataset.v[0] === 'a' ? 'user' : a.dataset.f || 'src', v = a.dataset.v.slice(2); if (HG.on) closeHostGraph(true); S.view = 'sankey'; showStage(); S.sel = null; S.lastClick = null; clicked(f, v); const q = FE.set(qEl.value.trim(), f, v); if (q === S.query) render({ timeline: true }); else setQuery(q); }
    else if (act === 'hide') { S.lastClick = null; clicked(a.dataset.f, a.dataset.v); setQuery(FE.hide(qEl.value.trim(), a.dataset.f, a.dataset.v)); }
    else if (act === 'clear-part') { S.lastClick = null; setQuery(FE.clear(qEl.value.trim(), a.dataset.f, a.dataset.v)); }
    else if (act === 'only-find') {
      // the shortest filter that says it: its tag, plus the source or account when there is just one
      const f = D.J.findings[+a.dataset.v], convs = VIEW.convs.filter((c) => f.convs.includes(c.i));
      let q = FE.set(qEl.value.trim(), 'tag', f.rule);
      for (const [k, g] of [['src', (c) => c.src], ['user', (c) => c.user]]) { const s = new Set(convs.map(g)); if (s.size === 1) { const v = Array.from(s)[0]; clicked(k, v); q = FE.set(q, k, v); } }
      if (HG.on) closeHostGraph(true);
      S.lastClick = null; setQuery(q);
    } else if (act === 'only-conv' || act === 'clear-conv') {
      const c = find(a.dataset.k);
      if (!c) return;
      S.lastClick = null;
      const only = act === 'only-conv';
      if (only && HG.on) closeHostGraph(true);
      setQuery([['src', c.src], ['user', c.user], ['svc', c.svc]].reduce((q, [f, v]) => { if (only) clicked(f, v); return only ? FE.set(q, f, v) : FE.clear(q, f, v); }, qEl.value.trim()));
      if (only) select({ type: 'conv', key: c.key });
    } else if (act === 'copy-conv') { const c = find(a.dataset.k); if (c) copyText(JSON.stringify(convJSON(c), null, 2), 'Path copied as JSON. It names the account and machines'); }
  });

  $('#sub').addEventListener('click', (e) => {
    const flip = (k) => { S[k] = !S[k]; resetPages(); if (HG.on) hgRefilter(); else render({ timeline: true }); renderSub(VIEW); syncURL(true); };
    if (e.target.closest('#files')) select({ type: 'files' });
    if (e.target.closest('#machine')) flip('machine');
    if (e.target.closest('#tgt')) flip('tgt');
    if (e.target.closest('#odd')) flip('odd');
    if (e.target.closest('#baseline')) { if (BASE.state) { dropBaseline(); rejudge(); } else $('#basefile').click(); }
  });
