/* straylogon rules — reads the sign-ins once, in time order, remembering what each account and machine usually does, and
 * tags the ones that look odd. Tags add up to a score, capped at 100: 60 and up is high, 40 and up is medium. It ranks
 * leads; it doesn't give verdicts. An older log can be read first, so "usual" starts from there.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const { KIND, HIDE, FLAG, NONE } = root.StraylogonCollect || require('./collect.js');
  const Entra = root.StraylogonEntra || require('./entra.js');
  const HIGH = 60, MEDIUM = 40;
  const HOUR = 3600, DAY = 86400;
  // Every threshold, in one place
  const T = {
    HISTORY: 3 * DAY, KNOWN_DAYS: 3,                        // before "first time" or "suddenly" means anything
    ROAST_WINDOW: 300, ROAST_RC4: 3, ROAST_ANY: 6,          // service accounts asked for, in five minutes
    SPRAY_WINDOW: 1800, SPRAY: 10, SPRAY_SHARE: 0.5,        // accounts failing from one source, in half an hour
    OUTAGE: 5, OVERLAP: 0.7,                                // machines at it at once, and how few of their accounts are different
    FAST_WINDOW: 10, FAST: 5,                               // or this many in ten seconds, which nobody types
    FAN_WINDOW: HOUR, FAN: 10, FAN_TIMES: 3, FAN_NEW: 20,   // servers reached in an hour
    GUESS_WINDOW: 600, GUESS: 10, GUESS_WRONG: 3, GUESS_HIT: HOUR, GUESS_BIG: 30, MANY: 20, // failures for one account in ten minutes, and a sign-in soon after
    SWEEP_WINDOW: 10, SWEEP: 10, SWEEP_BIG: 20, SWEEP_GAP: HOUR,                            // servers one account reached in ten seconds
    HOP_WINDOW: DAY, HOP: 5, HOP_MANY: 20, HOP_TIMES: 3,                               // accounts new to one machine, in a day
    SEAT_DAYS: 2, SEAT_SHARE: 0.5, SEATS: 4, VISITORS: 3,     // whose computer it is: there on two days, and half of all the days anyone was; not one of a dozen; and few others visit it
    STEP: DAY, STEP_MANY: 20,                               // reached, and then used to go on, within a day
    BAD: 3, BAD_SHARE: 0.3,                                 // accounts with medium or high scores from one machine, and out of how many
    NEW_SHARE: 0.5,                                         // of a burst's servers, how many the account had never used
    COMMON: 0.02,                                           // what more than this share of pairs do is ordinary in this log
    HABIT: 5,                                               // accounts doing the same from one machine, on three days, make it that machine's habit
    REGULAR_DAYS: 3,                                        // the same burst on this many days is a routine
    AES_BEFORE: 10, RC4_SHARE: 0.05, RARE_TICKETS: 300, RARE_SHARE: 0.02,
    NTLM_KERB: 5, NTLM_DAYS: 2, NTLM_SHARE: 0.05,
    TICKET_LIFE: 10 * HOUR + 300, TGT_MISSING: 0.1,
    BOTH_WINDOW: 1800, BOTH_DAYS: 3, BOTH_HOP: 12 * HOUR, BOTH_SHARED: 5, PLACES: 5, PLACES_TIMES: 3,   // busy at its usual machine within half an hour before and after; who came through that machine; a machine this many accounts use is shared; and this many places at once, against what the account reaches on three days
    ODD_DAYS: 5, ODD_HOURS: 4, ODD_GAP: 4 * HOUR, ODD_LONG: 12 * HOUR,       // days an account has to be seen on, and how far from any hour it has ever kept; quiet this long before is an arrival; past this, a computer that was left on
    PILE: 3, PILE_WINDOW: DAY, PILE_MACHINE: false,         // different kinds of sign from one account within a day; true: on one machine
    LATE: 5 * DAY,                                          // an account that first turns up this far into the log is new
    JOINED: 0.8, JOINED_MIN: 20, OFTEN_HERE: 3,             // most computers have a computer account in this log; one that comes this many days isn't a stranger
    WAY_HERE: 1,                                            // earlier days the account has been on a server, before a new way of signing in there means anything
    ASLEEP: 14 * DAY, ASLEEP_LONG: 30 * DAY, NAPS: 2, WAKE_NEAR: 3 * DAY, WAKERS: 10,    // quiet this long, and this many times its longest quiet spell before; and how many others woke up in the same week
    SURGE: 50, SURGE_TIMES: 5,                              // sign-ins to one server in a clock hour, and against the busiest hour before
  };
  // How somebody signed in, by Windows' logon type. An unlock (7, 13) is logged at the desk and over remote desktop alike, so it says nothing
  const WAYS = { 2: 1, 11: 1, 3: 2, 4: 4, 5: 4, 8: 8, 9: 16, 10: 32, 12: 32 }, BY_HAND = 1 | 32, REMOTE = 32;
  // What a service account tends to be called. The other two ways to know one: it has tickets of its own (an SPN), or Windows started it
  const SERVICE_NAME = /(^|[^a-z])(svc|service)([^a-z]|$)/i;
  // Signs that say different things. A new machine and a new server are one thing, somebody somewhere new, so they're one kind
  const SIGN = { 'new-machine': 'place', 'new-service': 'place', sideways: 'place', borrowed: 'place', 'odd-hours': 'time', 'logon-type': 'way', 'ntlm-switch': 'way', 'rc4-change': 'way', 'no-tgt': 'way', 'fan-out': 'amount', sweep: 'amount', 'many-places': 'amount', guessing: 'password', 'guessing-hit': 'password', 'spray-hit': 'password', 'new-account': 'who', stranger: 'machine', 'dc-remote': 'way', 'woke-up': 'who', 'service-by-hand': 'way', 'service-at-desk': 'place', automated: 'way' };
  const SIGN_NAMES = { who: 'as an account nobody had seen', machine: 'from a computer that isn\'t in the domain', place: 'somewhere new', time: 'at an odd hour', way: 'in another way than usual', amount: 'far more than usual', password: 'after wrong passwords' }, SIGN_SAYS = { 'woke-up': 'as an account that had been quiet for weeks' };

  const RULES = {
    'asrep-roast': { points: 40, name: 'AS-REP roasting', why: 'The account signed in without proving it knows its password first (pre-authentication type 0). Anyone can ask for such an account\'s ticket and crack its password offline.', limit: 'Accounts with pre-authentication switched off do this every time they sign in. List the ones you know under Settings. When the same account does it from the same place on four or more days, it only gets no-preauth.' },
    'no-preauth': { points: 10, name: 'No pre-authentication, as usual', why: 'Pre-authentication is switched off for this account, and it signs in this way from here regularly. It can still be AS-REP roasted, so it\'s worth fixing.', limit: 'An attacker who asks from the same machine on four or more days would look the same.' },
    kerberoast: { points: 45, name: 'Kerberoasting', why: 'One account asked for tickets to many service accounts in a few minutes. Each ticket can be cracked offline for that service account\'s password.', limit: 'Needs 3 service accounts with RC4, or 6 with any encryption, within five minutes. Slow or picky roasting stays under that. A routine that does it on three or more days isn\'t tagged. Tickets for computer accounts don\'t count, because their passwords can\'t be cracked.' },
    'roast-rc4': { points: 15, name: 'RC4 ticket to crack', why: 'The ticket came encrypted with RC4, which is much quicker to crack than AES.', limit: 'Some old service accounts have no AES keys and always get RC4.' },
    'rc4-change': { points: 30, name: 'RC4 where it normally gets AES', why: 'This account\'s tickets are normally AES, and this one was RC4. Roasting tools ask for RC4 on purpose. On domain controllers with Microsoft\'s 2026 updates, AES is the default, so RC4 means more.', limit: 'Needs at least 10 earlier tickets for the service (5 sign-ins for a user), 95% of them AES. The event shows the ticket the service got, not why.' },
    'rc4-rare': { points: 15, name: 'RC4 in a log that\'s nearly all AES', why: 'Almost every ticket in this log is AES. There isn\'t enough history for this service to say what it normally gets.', limit: 'An old service that\'s rarely used looks the same.' },
    spray: { points: 45, name: 'Password spraying', why: 'One source failed to sign in to many different accounts that exist. Trying one password on everyone avoids locking anyone out.', limit: 'Needs 10 accounts in half an hour, or 5 in ten seconds, and at least half of the accounts active from that source failing. Slower spraying, or spraying from many addresses, stays under that. A broken app or an expired password on a shared machine can look similar. When the same accounts fail on five or more machines at once, a service is probably down, and it only adds 20.' },
    'user-enum': { points: 45, name: 'User enumeration', why: 'One source tried many account names that don\'t exist. That\'s guessing at usernames.', limit: 'Needs 10 names in half an hour, or 5 failures in ten seconds. A script with an old staff list looks the same.' },
    'spray-hit': { points: 30, name: 'Signed in during the guessing', why: 'An account that had never signed in from this source did so while it was spraying passwords or trying names. One of the guesses may have worked.', limit: 'If the log starts just before the guessing, someone\'s ordinary sign-in from there can look new.' },
    guessing: { points: 40, name: 'Password guessing', why: 'Many wrong passwords for one account in a few minutes.', limit: 'Needs 10 failures in ten minutes, at least 3 of them wrong passwords and the rest lockouts. An old password saved in a service, a phone or a mail app looks the same, so it only adds 20 points when all of it comes from machines the account normally uses, when that machine sees this from many people, or when twenty or more accounts do it in a log of three days or longer and it\'s under 30 failures. It isn\'t tagged when it happens on three or more days. Slower guessing stays under that.' },
    'guessing-hit': { points: 30, name: 'Signed in after the guessing', why: 'The account signed in within an hour of those wrong passwords, from the same source, which it had never signed in from before.', limit: 'In a short log, someone who forgot their password and then remembered it can look the same.' },
    'new-machine': { points: 15, name: 'First time on this machine', why: 'The account had never signed in from here before.', limit: 'People do get new laptops. Only judged after three days of history, for accounts seen on three earlier days. For an address with no machine name, only a new network counts, since addresses move: the /24, or in Entra ID\'s log the network\'s owner (its ASN). An account that\'s on a new machine every other day isn\'t tagged.' },
    'many-accounts': { points: 30, name: 'Many accounts new to this machine', why: 'Five or more accounts that normally sign in elsewhere used this machine for the first time within a day. Someone working through stolen passwords does that from one place.', limit: 'A new terminal server or a shared computer in a new office looks the same. Only judged after three days of history, and only when more accounts are new in a day than had ever used the machine before. It adds 10 when the log has hardly seen the machine, unless it\'s 20 accounts or more.' },
    sideways: { points: 15, name: 'Onto somebody else\'s computer', why: 'The account signed in over the network to a computer that one other person uses, for the first time. People sign in to servers. Intruders go from one person\'s computer to the next.', limit: 'Nothing in a log says whose computer it is. It goes by who signed in from it on most days, needs two days of that, can take a server with one service account for a computer, and leaves out machines that several others visit. An account that goes round other people\'s computers on three or more days, like the help desk\'s, isn\'t tagged.' },
    borrowed: { points: 25, name: 'Used from somebody else\'s computer', why: 'This account belongs to one person\'s computer. It was used from another person\'s, to get into a third one or back into its own. That is what a password taken from memory looks like.', limit: 'Somebody who sits down at a colleague\'s desk and connects to their own computer looks the same, so getting back into its own computer adds 20. Only judged when the log shows whose both computers are, and only for sign-ins to people\'s computers, not to servers.' },
    'stepping-stone': { points: 25, name: 'Reached, then used to go further', why: 'A person\'s computer was signed in to from another machine, and within a day it was used to get into the next person\'s computer.', limit: 'Two unrelated visits on the same day can look like a chain. The one who arrived has to be new there, and so does the one who left. Machines reached in a burst of more than 20 don\'t count as a first step.' },
    'bad-company': { points: 25, name: 'New to a machine that\'s in trouble', why: 'At least three other accounts have a score of 40 or more from this machine, and they\'re a good part of everyone seen there. This account turned up there, or went somewhere new from there, when that had begun. An intruder\'s quiet sign-ins come from the same place as the loud ones.', limit: 'Says something about the machine, not about this sign-in. Only added to sign-ins that are under 40 without it. Needs three accounts, and three in ten of everyone who signs in from there, so a gateway that everybody uses doesn\'t count.' },
    'new-service': { points: 10, name: 'First time to this service', why: 'The account had never asked for this server or service before.', limit: 'Only judged after three days of history, for accounts seen on three earlier days. A new project looks the same. An account that does it every other day isn\'t tagged, unless it\'s also new to the machine it came from.' },
    'fan-out': { points: 30, name: 'Suddenly reaching many servers', why: 'Many different servers in one hour, at least three times this account\'s or machine\'s busiest hour on earlier days.', limit: 'Admins do this on patch day. Without three days of history it takes 20 servers and only adds 20 points. It adds 15 when the account had used most of those servers before. A burst that goes on for three days isn\'t sudden, and isn\'t tagged. Domain controllers, and servers most machines talk to, don\'t count.' },
    sweep: { points: 40, name: 'Many servers in seconds', why: 'One account reached 10 or more servers in ten seconds. Tools that map a network, such as BloodHound, do that. People don\'t.', limit: 'Scanners, monitoring and software deployment do it too, so it isn\'t tagged when the account does it on three or more days. With three days of history, at least half of the servers have to be new to the account. A machine whose visitors all do it on three days has a logon script, and isn\'t tagged. Where twenty or more accounts do it in a log of three days or longer, a sweep of fewer than 20 servers adds 15. A short log can\'t tell. It replaces the fan-out tag, so the same burst doesn\'t count twice.' },
    'ntlm-switch': { points: 25, name: 'NTLM where it normally uses Kerberos', why: 'This pair normally signs in with Kerberos. A stolen password hash only works with NTLM (pass the hash).', limit: 'Connecting by IP address instead of by name also falls back to NTLM. Where more than one in fifty pairs go back and forth, it only adds 10. A domain controller\'s 4776 names the workstation, not the server.' },
    'two-places': { points: 0, name: 'In two places at once', context: true, why: 'The account turned up on a machine it had never used, while somebody was still using it on its usual one: active there within half an hour before, and opening something new or signing in again within half an hour after. A stolen account is used while its owner is at work.', limit: 'No points, only a note: replaying published break-ins, it never found one that nothing else had, and somebody at a colleague\'s desk looks the same. Only said when the machine is new to the account, so it needs three days of history, and not when the account signed in from one of the two to the other, or when five or more accounts use the new machine.' },
    'many-places': { points: 20, name: 'In far more places than usual', why: 'The account was active from at least five machines within half an hour, and at least three times as many as is usual for it. Usual is what it has reached on three earlier days, so an account that\'s always in four places isn\'t odd in four.', limit: 'A new script that runs everywhere, or a first day of helping people at their desks, looks the same. Needs three days of history. An address counts as a place when no machine name is known for it. A server the account signed in to from one of the others doesn\'t count. Not tagged when it happens on three or more days. It says so once, for all the places.' },
    'odd-hours': { points: 10, name: 'At an hour it never keeps', why: 'The account signed in at least four hours away from any time of day it had been seen at before, on a machine where it had been quiet for four hours. It adds 25 when it had never used that machine before, and went to a server it already knew.', limit: 'People do work late, travel and get called at night. Needs five earlier days. It goes by the hour, not the day of the week, so a Sunday afternoon isn\'t odd. A computer that was left on, and still signs in by itself, is left out, so an intruder on that same computer is too. An address with no machine name only adds 10, because that\'s often somebody working from home.' },
    surge: { points: 0, name: 'Far more sign-ins than usual to one server', context: true, why: 'At least 50 sign-ins to one server within an hour, and at least five times this account\'s busiest hour there on earlier days. It counts how often, where fan-out counts how many servers.', limit: 'No points, only a note: replaying published break-ins, it never found one that nothing else had. A new script or a mail client that\'s stuck does the same. Needs three earlier days on that server, and mostly needs the server\'s own log, because a domain controller logs one ticket for hours of use. Failures don\'t count here. Not tagged when it happens on three or more days.' },
    'logon-type': { points: 20, name: 'Remote desktop, where it never used it', why: 'The account had been to this server before, but never over remote desktop, there or anywhere else. Somebody may be using the same account for the same server, by hand.', limit: 'Everybody uses remote desktop for the first time once, so even on a new machine this stays just under a lead by itself. Needs logon types, so the servers\' own logs, and three earlier days of them. Only judged on a server the account had been to on an earlier day: on a new one everything is new, and new-service says so. When the account does this elsewhere and it\'s only new for this server, it adds 10.' },
    'dc-remote': { points: 30, name: 'Remote desktop onto a domain controller', why: 'Somebody opened a remote desktop on a domain controller, from a machine that had never done that before. Few people have a reason to, and nearly every intruder ends up there.', limit: 'An administrator with a new computer does it too. Needs three days of history and the controller\'s own sign-in events (4624 with logon type 10). A jump server that\'s used for this isn\'t tagged after its first day.' },
    'new-account': { points: 10, name: 'An account nobody had seen', why: 'The account first turned up at least five days into the log. Every other rule compares an account with its own past, and this one has none. Intruders make accounts, and wake up old ones.', limit: 'New colleagues and people back from holiday look the same. Only says so for its first day. Where one account in fifty turns up late, and at least twenty do, people just don\'t come every day, and nothing is said. Otherwise, the same account reaching ten servers in an hour is a fan-out, without waiting for three days of history.' },
    'woke-up': { points: 10, name: 'Quiet for weeks, and back', why: 'The account had done nothing for at least two weeks, and never been away half as long before. Intruders like accounts nobody is watching. It adds 25 after a month.', limit: 'People come back from long holidays, and a job that runs once a month looks like this the second time. Needs a log, or a log with an older one, longer than the gap. Only says so for the first day. Time in which the log itself is empty doesn\'t count, and nothing is said when ten accounts, or one in fifty, come back in the same few days.' },
    'service-by-hand': { points: 40, name: 'A service account, used by hand', why: 'Somebody signed in at the keyboard or over remote desktop as an account that belongs to a service, which it had never done. Services don\'t sit down at a computer.', limit: 'An administrator who sets up or repairs a service may do it too. A service account is one with tickets of its own (an SPN) or one called svc or service. One that only Windows had started, on three days, adds 20: it may be a person with a scheduled task who was away. Needs logon types, so the logs of the machine it was done on: a domain controller\'s tickets don\'t say how somebody signed in. After three days of it, it\'s a habit and isn\'t tagged.' },
    'service-at-desk': { points: 25, name: 'A service account, from somebody\'s computer', why: 'An account that belongs to a service was used for the first time from a computer that one person uses. Services run on servers. This much a domain controller\'s log does show.', limit: 'Somebody testing a service from their own desk looks the same. Whose computer it is comes from who signed in from it on most days, as for sideways.' },
    automated: { points: 15, name: 'A person\'s account, started by Windows', why: 'An account that a person signs in with by hand was started as a scheduled task or a service, for the first time. Intruders do that to stay.', limit: 'People do schedule their own scripts. Needs logon types, so the log of the machine it runs on, with three days of the account signing in by hand. Only says so for its first day.' },
    stranger: { points: 15, name: 'A computer that isn\'t in the domain', why: 'This computer gave a name that has no computer account in the log, where nearly every other computer has one. An intruder\'s own machine shows its name when it signs in with NTLM or remote desktop.', limit: 'A contractor\'s laptop or somebody\'s own computer is the same. Only judged when at least 20 named computers, and four in five, have a computer account here. A computer that comes on three or more days isn\'t tagged.' },
    'piling-up': { points: 25, name: 'Several quiet signs together', why: 'One account gave three different kinds of quiet sign within a day, such as somewhere new, at an odd hour and in another way than usual. Each is ordinary by itself. An intruder has trouble keeping all of them ordinary at once.', limit: 'Somebody\'s first evening on a new project can do this. A new machine and a new server count as one kind, because one explains the other. What many accounts in the log do doesn\'t count. Only added when none of it is a lead already. An intruder who does one quiet thing a day, or changes account for each, stays under it.' },
    'no-tgt': { points: 15, name: 'Service ticket with no ticket-granting ticket', why: 'No ticket-granting ticket for this account from this machine in the ten hours before. A forged one (a golden ticket) never shows up in the log.', limit: 'Another domain controller may have issued it. Not judged in the first ten hours of the log, with fewer than ten accounts to compare, or when more than one in ten sign-ins lack one, which means a controller\'s log is missing.' },
    privileged: { points: 5, name: 'Privileged sign-in', context: true, why: 'Signed in with administrator rights (4672). Context, not an alarm.', limit: 'Only seen in the log of the server that was signed in to.' },
    'explicit-creds': { points: 5, name: 'Explicit credentials', context: true, why: 'Someone typed or stored this account\'s password to use it from another session (4648). Context, not an alarm.', limit: 'Logged on the machine it was done from, so it needs that machine\'s log.' },
    delegation: { points: 5, name: 'Delegation', context: true, why: 'A service asked for this ticket on the user\'s behalf (constrained delegation). Context, not an alarm.', limit: 'Unconstrained delegation leaves nothing in this field.' },
    ...Entra.RULES,
  };
  const POINTS = Object.fromEntries(Object.entries(RULES).map(([k, r]) => [k, r.points]));
  const level = (score) => (score >= HIGH ? 'high' : score >= MEDIUM ? 'medium' : score > 0 ? 'low' : 'none');

  // ---- failure codes: a wrong password, no such account, or an account that can't sign in just now
  const NO_USER = new Set([0x6, 0xC0000064]);
  const BAD_PASSWORD = new Set([0x18, 0xC000006A, 0xC000006D, 0xC000006E]);
  const BLOCKED = new Set([0x12, 0x17, 0xC0000072, 0xC0000234, 0xC0000071, 0xC0000193, 0xC0000224, 0xC000015B, 0xC0000070, 0xC000006F]);
  function failure(status) { return NO_USER.has(status) ? 'nouser' : BAD_PASSWORD.has(status) ? 'password' : BLOCKED.has(status) ? 'blocked' : null; }
  const isRC4 = (e) => e === 23 || e === 24, isAES = (e) => e >= 17 && e <= 20;

  // What is remembered between logs. Plain maps of plain objects, so it can be copied.
  function newState() { return { span: 0, cloudSpan: 0, from: 0, to: 0, ent: new Map(), pair: new Map(), svc: new Map(), g: { tickets: 0, rc4: 0 }, clock: { n: 0, t: 0 }, clockC: { n: 0, t: 0 }, spn: new Set() }; }
  const copyState = (s) => (typeof structuredClone === 'function' ? structuredClone(s) : JSON.parse(JSON.stringify(s)));
  const get = (map, key, make) => { let v = map.get(key); if (!v) map.set(key, v = make()); return v; };
  const newEnt = () => ({ days: 0, day: -1, aes: 0, rc4: 0, max: 0, today: 0, fanDays: 0 });
  const newPair = () => ({ seen: 0, born: -1e18, day: -1, days: 0, kerb: 0, kerbDays: 0, kerbDay: -1, ntlm: 0, pre: 0, preDay: -1, roast: 0, roastDay: -1, tgt: -1e18, fresh: -1e18 });

  // log: what collect.js made. opt: { expected: accounts with pre-authentication off (lower case), state: from an older
  // log, until: ignore rows from this time on }. -> { tags: [per conversation], findings, state, info }
  function judge(log, opt) {
    opt = opt || {};
    const st = opt.state ? copyState(opt.state) : newState();
    const expected = opt.expected || new Set();
    const { n, t, kind, status, enc, pre, auth, flags, src, user, svc, conv, hide, ip } = log;
    const A = log.accounts, P = log.places, dcs = new Set(log.dcs.concat(log.common)), nC = log.convSrc.length;
    const until = opt.until === undefined ? Infinity : opt.until;
    const tags = new Array(nC).fill(null), findings = [];
    // when a tag was earned, to the nearest ten minutes: the page shows what happened around it
    let now = 0;
    const when = (g, at) => { if (g.at.length < 64 && !g.at.some((x) => Math.abs(x - at) < 600)) g.at.push(at); };
    const tag = (c, id, data, f, points, at) => {
      if (at === undefined) at = now;
      const m = tags[c] || (tags[c] = new Map()), was = m.get(id), p = points === undefined ? RULES[id].points : points;
      if (was) { was.n++; when(was, at); if (p > was.points) was.points = p; if (was.f < 0 && f >= 0) { was.f = f; was.d = data || was.d; } return; }
      m.set(id, { id, points: p, n: 1, d: data || {}, f: f === undefined ? -1 : f, at: [at] });
    };
    const find = (rule, i, data) => { findings.push({ rule, t0: t[i], t1: t[i], src: src[i], user: user[i], convs: new Set(), d: data || {} }); return findings.length - 1; };
    const touch = (f, i, c) => { const x = findings[f]; if (t[i] > x.t1) x.t1 = t[i]; if (t[i] < x.t0) x.t0 = t[i]; x.convs.add(c === undefined ? conv[i] : c); };

    // each conversation's memory, looked up once
    const isIP = P.map((p) => /^[\d.]+$|:/.test(p));
    const local = (u, s) => A[u].toLowerCase().startsWith(P[s].toLowerCase() + '\\');      // an account that exists only on the machine it signs in from
    const net = (p) => (p.includes(':') ? p.split(':').slice(0, 4).join(':') : p.slice(0, p.lastIndexOf('.')));
    const M = new Array(nC);
    // Entra's log has its own history: thirty days of it doesn't make one day of Windows logs a baseline, or the other way
    const isCloud = (c) => log.svcType[log.convSvc[c]] === 5, K = (c) => (isCloud(c) ? 'c' : '');
    const mem = (c) => M[c] || (M[c] = {
      u: get(st.ent, K(c) + 'u|' + A[log.convUser[c]], newEnt), s: get(st.ent, K(c) + 's|' + P[log.convSrc[c]], newEnt), v: get(st.svc, P[log.convSvc[c]], () => ({ aes: 0, rc4: 0 })),
      su: get(st.pair, K(c) + 'su|' + P[log.convSrc[c]] + '|' + A[log.convUser[c]], newPair), uv: get(st.pair, K(c) + 'uv|' + A[log.convUser[c]] + '|' + P[log.convSvc[c]], newPair),
      un: isIP[log.convSrc[c]] ? get(st.pair, K(c) + 'un|' + A[log.convUser[c]] + '|' + net(P[log.convSrc[c]]), newPair) : null,
    });
    let w0 = 0; if (log.cloud) while (w0 < n && kind[w0] === KIND.CLOUD) w0++;
    const before = st.span, t0 = w0 < n ? t[w0] : n ? t[0] : 0, beforeC = st.cloudSpan || 0, c0 = log.cloud ? log.cloud.t0 : 0;
    const history = (i) => before + (t[i] - t0);
    const cloud = log.cloud ? Entra.watch({ log, tag, find, touch, get, st, findings, history: (i) => beforeC + (t[i] - c0) }) : null;

    // sliding windows, per source or account, made when first needed
    const fails = new Map(), roasts = new Map(), fans = new Map();
    const dcList = new Set(log.dcs), asrep = [], noTgt = [], roastBursts = [], fanBursts = [], sweepBursts = [], hopBursts = [], switched = [], hops = new Map(), guessBursts = [], guessHits = [], guesses = new Map();
    const both = new Map(), bothHits = [], placeBursts = [], surges = [], peak = new Map();
    const late = [], wakes = new Map(), byHand = new Map();
    const bareName = (x) => x.slice(x.lastIndexOf('\\') + 1).split('@')[0].toLowerCase();
    for (let v = 0; v < P.length; v++) if (log.svcType[v] === 2) st.spn.add(bareName(P[v]));
    // whose account: a service's for sure (2), if it has tickets of its own or is called one, or maybe (1), if Windows starts it and nobody ever did by hand
    const forService = (u, e) => { const x = bareName(A[u]); return SERVICE_NAME.test(x) || st.spn.has(x) ? 2 : (e.auto || 0) >= T.KNOWN_DAYS && !e.hand ? 1 : 0; };
    const tgtIP = new Map(), fwd = new Map(), checked = new Set(), missing = new Set();
    const ipKey = (i) => user[i] * log.ips.length + log.ip[i];

    function fanOut(ent, key, i, who) {
      let w = fans.get(key);
      if (!w) fans.set(key, w = { q: [], h: 0, in: new Map(), burst: null });
      const x = svc[i];
      w.q.push(i);
      w.in.set(x, (w.in.get(x) || 0) + 1);
      while (t[w.q[w.h]] < t[i] - T.FAN_WINDOW) { const o = svc[w.q[w.h++]], k = w.in.get(o) - 1; if (k) w.in.set(o, k); else w.in.delete(o); }
      if (w.h > 4096 && w.h * 2 > w.q.length) { w.q = w.q.slice(w.h); w.h = 0; }
      // ten in ten seconds: nobody clicks that fast
      if (who === 'account') {
        const quick = new Set(); for (let j = w.q.length - 1; j >= w.h && t[w.q[j]] >= t[i] - T.SWEEP_WINDOW; j--) quick.add(svc[w.q[j]]);
        if (w.sweep && t[i] - w.sweep.last > T.SWEEP_GAP) w.sweep = null;
        if (quick.size >= T.SWEEP) {
          const day = Math.floor(t[i] / DAY); if (ent.sweepDay !== day) { ent.sweepDay = day; ent.sweeps = (ent.sweeps || 0) + 1; }
          if (!w.sweep) sweepBursts.push(w.sweep = { ent, knows: history(i) >= T.HISTORY && ent.days > T.KNOWN_DAYS, last: t[i], i, rows: new Set() });
          for (let j = w.q.length - 1; j >= w.h && t[w.q[j]] >= t[i] - T.SWEEP_WINDOW && !(w.sweep.rows.has(w.q[j]) && j < w.q.length - 1); j--) w.sweep.rows.add(w.q[j]);
          w.sweep.last = t[i];
        }
      }
      const m = w.in.size;
      if (m > ent.today) ent.today = m;
      const knows = history(i) >= T.HISTORY && (ent.days > T.KNOWN_DAYS || !!ent.late);       // days counts today. An account that's new in an old log has no business being everywhere
      const need = knows ? Math.max(T.FAN, T.FAN_TIMES * ent.max) : T.FAN_NEW;
      if (w.burst && t[i] - w.burst.last > T.FAN_WINDOW) w.burst = null;
      if (m >= need && !w.burst) { w.burst = { who, ent, knows, young: knows && ent.days <= T.KNOWN_DAYS, last: t[i], servers: m, usual: ent.max, rows: w.q.slice(w.h), day: Math.floor(t[i] / DAY), i }; fanBursts.push(w.burst); if (knows && ent.burstDay !== w.burst.day) { ent.burstDay = w.burst.day; ent.fanDays++; } } else if (w.burst) { w.burst.last = t[i]; if (m > w.burst.servers) w.burst.servers = m; w.burst.rows.push(i); }
    }

    // ---- a new machine while the usual one is still busy. Whether it goes on there is only known afterwards, so it waits
    function twoPlaces(i, m, c) {
      const u = user[i], s = src[i], v = svc[i], at = t[i], e = m.u, today = Math.floor(at / DAY); if (P[s] === '(unknown)' || log.lt[i] === 4 || log.lt[i] === 5) return;
      let w = both.get(u); if (!w) both.set(u, w = { last: new Map(), to: new Map(), wait: [], on: new Map(), burst: null });
      if (s !== v && log.svcType[v] === 1) w.to.set(v + '|' + s, at);
      const came = (a, b) => { const x = w.to.get(a + '|' + b); return x !== undefined && at - x <= T.BOTH_HOP; };
      // how many places it's in right now, and how many is usual: what it has reached on three earlier days. Some accounts are always in four
      if (e.atDay !== today) { if (e.at) e.tops = (e.tops || []).concat(e.at).sort((a, b) => b - a).slice(0, T.REGULAR_DAYS); e.at = 0; e.atDay = today; }
      const usual = e.tops && e.tops.length >= T.REGULAR_DAYS ? e.tops[T.REGULAR_DAYS - 1] : 1, was = w.on.get(s), more = !was || at - was.t > T.BOTH_WINDOW; w.on.set(s, { t: at, c, i });
      if (more) {
        const on = []; for (const [a, x] of w.on) if (at - x.t <= T.BOTH_WINDOW) on.push(a); else w.on.delete(a);
        w.n = on.length > 50 ? on.length : on.filter((b) => !on.some((a) => a !== b && came(a, b))).length || 1; if (w.n > e.at) e.at = w.n;       // a server it went to from another machine isn't a second place
      }
      if (w.burst && at - w.burst.last > T.BOTH_WINDOW) w.burst = null;
      if (!w.burst && w.n >= T.PLACES && w.n >= T.PLACES_TIMES * usual && history(i) >= T.HISTORY && e.days > T.KNOWN_DAYS) {
        placeBursts.push(w.burst = { ent: e, i, usual, n: w.n, last: at, rows: Array.from(w.on.values(), (x) => x.i) }); if (e.placeDay !== today) { e.placeDay = today; e.placeDays = (e.placeDays || 0) + 1; }
      } else if (w.burst) { w.burst.last = at; w.burst.rows.push(i); if (w.n > w.burst.n) w.burst.n = w.n; }
      if (w.wait.length) w.wait = w.wait.filter((x) => at - x.t <= T.BOTH_WINDOW);
      if (at - m.su.fresh < DAY) {
        if (w.wait.length > 200) return;
        const near = []; for (const [a, x] of w.last) if (at - x <= T.BOTH_WINDOW && a !== s && !came(s, a) && !came(a, s)) near.push(a);
        if (near.length) w.wait.push({ c, i, s, t: at, near, usual, n: w.n });
      } else if (m.su.days >= T.BOTH_DAYS) {
        const first = m.openDay !== today; m.openDay = today;
        w.last.set(s, at);
        const hands = kind[i] === KIND.TGT || first || BY_HAND & WAYS[log.lt[i]] || log.lt[i] === 7;
        if (hands) w.wait = w.wait.filter((x) => { if (!x.near.includes(s) || at <= x.t || came(s, x.s) || came(x.s, s)) return true; bothHits.push({ c: x.c, i: x.i, home: s, ent: m.u, usual: x.usual, n: x.n }); const d = Math.floor(x.t / DAY); if (m.u.bothDay !== d) { m.u.bothDay = d; m.u.both = (m.u.both || 0) + 1; } return false; });
      }
    }
    // ---- an hour of the day it had never been seen at, or near. What it did today counts from tomorrow
    function oddHours(i, m, c, day) {
      if (log.lt[i] === 4 || log.lt[i] === 5) return;
      const h = Math.floor(t[i] / HOUR) % 24, e = m.u, su = m.su, arrived = !(t[i] - su.lastAt < T.ODD_GAP); su.lastAt = t[i]; if (arrived) su.began = t[i];
      if (t[i] - su.began > T.ODD_LONG) return;            // nobody has been away from it for hours: the computer was left on
      if (e.hourDay !== day) { e.hours = (e.hours || 0) | (e.hoursNow || 0); e.hoursNow = 0; e.hourDay = day; e.hourDays = (e.hourDays || 0) + 1; }
      e.hoursNow |= 1 << h;
      if (e.hourDays <= T.ODD_DAYS || history(i) < T.HISTORY) return;
      let far = 24; for (let x = 0; x < 24; x++) if (e.hours >> x & 1) far = Math.min(far, Math.abs(x - h), 24 - Math.abs(x - h));
      if (arrived) su.odd = far >= T.ODD_HOURS ? t[i] : -1e18;
      const fresh = t[i] - su.fresh < DAY && !isIP[src[i]] && src[i] !== svc[i] && knownHere(m, day);
      if (t[i] - su.odd <= T.ODD_GAP) tag(c, 'odd-hours', { far, fresh }, undefined, fresh ? 25 : undefined);
    }
    // ---- the same server over and over
    function surge(i, p, c, day) {
      const h = Math.floor(t[i] / HOUR);
      if (p.busyDay !== day) { if (!p.surged || p.surges >= T.REGULAR_DAYS) p.busyMax = Math.max(p.busyMax || 0, p.busyTop || 0); p.busyTop = 0; p.surged = false; p.busyDay = day; p.busyDays = (p.busyDays || 0) + 1; }
      if (p.busyHour !== h) { p.busyHour = h; p.busy = 0; }
      if (++p.busy > p.busyTop) p.busyTop = p.busy;
      if (p.busyDays <= T.KNOWN_DAYS || p.busy < T.SURGE || p.busy < T.SURGE_TIMES * p.busyMax) return;
      if (!p.surged) { p.surged = true; p.surges = (p.surges || 0) + 1; const b = { c, i, p, usual: p.busyMax, n: 0 }; surges.push(b); peak.set(p, b); }
      const b = peak.get(p); if (b && p.busy > b.n) b.n = p.busy;
    }
    const knownHere = (m, day) => m.uv.days - (m.uv.day === day ? 1 : 0) >= T.WAY_HERE;
    // ---- another way of signing in than the account, or the account on this server, ever used
    function ways(i, m, c, day) {
      const w = WAYS[log.lt[i]]; if (!w) return;
      for (const e of [m.u, m.uv]) if (e.wayDay !== day) { e.ways = (e.ways || 0) | (e.waysNow || 0); e.waysNow = 0; e.wayDay = day; e.wayDays = (e.wayDays || 0) + 1; }
      // on a server it had never been to, everything is new, and that's already been said once
      if (w & REMOTE && src[i] !== svc[i] && dcList.has(svc[i])) {
        const r = get(st.pair, 'dr|' + P[src[i]], () => ({ first: t[i], day: day }));
        if (r.day === day && history(i) >= T.HISTORY) tag(c, 'dc-remote', { t: r.first });
      }
      if (w & REMOTE && src[i] !== svc[i] && knownHere(m, day) && !(tags[c] && tags[c].has('service-by-hand'))) for (const [e, points] of [[m.u, undefined], [m.uv, 10]]) if (e.wayDays > T.KNOWN_DAYS && !(e.ways & w)) { tag(c, 'logon-type', { only: e === m.u }, undefined, points); break; }
      m.u.waysNow |= w; m.uv.waysNow |= w;
    }

    // ---- by hand, or by Windows
    function role(i, m, c, day) {
      const w = WAYS[log.lt[i]], e = m.u; if (!w) return;
      if (e.roleDay !== day) { e.roleDay = day; e.roleDays = (e.roleDays || 0) + 1; }
      const knows = history(i) >= T.HISTORY && e.days > T.KNOWN_DAYS;
      if (w & BY_HAND) {
        if (e.handDay !== day) { if (!e.hand) e.handNew = knows ? forService(user[i], e) : 0; e.handDay = day; e.hand = (e.hand || 0) + 1; }
        if (e.handNew && e.hand <= T.REGULAR_DAYS) {              // wherever it goes, it's one lead
          let f = byHand.get(e); if (f === undefined) byHand.set(e, f = find('service-by-hand', i, {})); touch(f, i);
          tag(c, 'service-by-hand', { remote: !!(w & REMOTE), sure: e.handNew > 1 }, f, e.handNew > 1 ? undefined : 20);
        }
      } else if (w & 4) {
        if (e.autoDay !== day) { if (!e.auto) e.autoNew = knows && (e.hand || 0) >= T.KNOWN_DAYS; e.autoDay = day; e.auto = (e.auto || 0) + 1; }
        if (e.autoNew && e.auto === 1) tag(c, 'automated', { task: log.lt[i] === 4 });
      }
    }
    // ---- away for weeks. Counted in time the log has something to say about, so a hole in the log isn't an account's silence
    const tick = (k, at) => { if (k.t && at > k.t) k.n += Math.min(at - k.t, 4 * DAY); if (at > k.t) k.t = at; return k.n; };
    function wake(i, m, c, at) {
      const e = m.u, gap = e.lastOk === undefined ? 0 : at - e.lastOk; e.lastOk = at;
      if (gap >= T.ASLEEP && gap >= T.NAPS * (e.nap || 0)) { e.woke = t[i]; e.slept = gap; }
      if (gap > (e.nap || 0)) e.nap = gap;
      if (t[i] - e.woke < DAY && !wakes.has(c)) wakes.set(c, { e, i, gap: e.slept });
    }

    const people0 = (c) => M[c] && !isCloud(c) && !log.isMachine[log.convUser[c]] && !log.isSystem[log.convUser[c]] && A[log.convUser[c]] !== '(no name)' && P[log.convSrc[c]] !== '(unknown)';
    // a day with a burst in it isn't what's normal, until it has happened a few times
    const learn = (e) => { if (e.today > e.max && !(e.burstDay === e.day && e.fanDays < T.REGULAR_DAYS)) e.max = e.today; };
    let steady = 0, last = 0, lastC = 0, lastW = w0 < n ? w0 : 0;
    for (let i = 0; i < n; i++) {
      if (t[i] >= until) break;
      last = i; now = t[i];
      const k = kind[i], token = k === KIND.CLOUD; if (token) lastC = t[i]; else lastW = i; const beat = tick(token ? st.clockC : st.clock, t[i]);
      const c = conv[i], u = user[i], s = src[i], v = svc[i], fl = flags[i];
      if (hide[i] === HIDE.NEVER && k !== KIND.RENEW) continue;
      const m = mem(c), day = Math.floor(t[i] / DAY), machine = log.isMachine[u] === 1, system = log.isSystem[u] === 1, named = A[u] !== '(no name)';
      for (const e of [m.u, m.s]) if (e.day !== day) { learn(e); e.today = 0; e.day = day; e.days++; }

      if (k === KIND.RENEW || k === KIND.TGT) { m.su.tgt = t[i]; if (ip[i]) tgtIP.set(ipKey(i), t[i]); }
      if (k === KIND.RENEW) continue;

      // ---- encryption: what this service's tickets, or this user's sign-ins, normally get
      if (k === KIND.TICKET && enc[i] !== NONE && v !== log.krbtgt) {
        const rc4 = isRC4(enc[i]), all = m.v.aes + m.v.rc4, g = st.g;
        if (rc4) {
          if (m.v.aes >= T.AES_BEFORE && m.v.rc4 <= T.RC4_SHARE * all) tag(c, 'rc4-change', { aes: m.v.aes, rc4: m.v.rc4, what: P[v] });
          else if (all < T.AES_BEFORE && m.v.rc4 < 3 && g.tickets >= T.RARE_TICKETS && g.rc4 <= T.RARE_SHARE * g.tickets) tag(c, 'rc4-rare', { share: g.rc4 / g.tickets, of: g.tickets });
          m.v.rc4++; g.rc4++;
        } else if (isAES(enc[i])) m.v.aes++;
        g.tickets++;
      }
      if (k === KIND.TGT && enc[i] !== NONE && !machine) {
        if (isRC4(enc[i])) { if (m.u.aes >= 5 && m.u.rc4 <= T.RC4_SHARE * (m.u.aes + m.u.rc4)) tag(c, 'rc4-change', { aes: m.u.aes, rc4: m.u.rc4, what: A[u] }); m.u.rc4++; } else if (isAES(enc[i])) m.u.aes++;
      }
      if (system) continue;

      // ---- no pre-authentication
      if (k === KIND.TGT && pre[i] === 0 && !machine) {
        if (m.su.preDay !== day) { m.su.preDay = day; m.su.pre++; }
        const plain = A[u].slice(A[u].lastIndexOf('\\') + 1).toLowerCase();
        if (!expected.has(plain) && !expected.has(A[u].toLowerCase())) asrep.push([c, i, m.su, isRC4(enc[i])]);
      }

      // ---- failures from one source, over many accounts
      const why = fl & FLAG.FAIL ? (token ? Entra.failure(status[i]) : failure(status[i])) : null, right = token && !!(fl & FLAG.FAIL) && Entra.codeClass(status[i]) === 'ask';
      if ((why || right || !(fl & FLAG.FAIL)) && !machine && named && (!token || log.id[i] <= 2) && k !== KIND.TICKETFAIL && k !== KIND.EXPLICIT) {
        const from = token ? -1 - s : s; let w = fails.get(from);
        if (!w) fails.set(from, w = { q: [], h: 0, burst: null, wrong: new Map(), none: new Map(), active: new Map() });
        const count = (x, d) => { for (const m2 of [w.active, x.why === 'nouser' ? w.none : x.why ? w.wrong : null]) if (m2) { const v2 = (m2.get(x.u) || 0) + d; if (v2) m2.set(x.u, v2); else m2.delete(x.u); } };
        const me = { i, u, why, fresh: !why && !m.su.seen, right };
        w.q.push(me); count(me, 1);
        while (t[w.q[w.h].i] < t[i] - T.SPRAY_WINDOW) count(w.q[w.h++], -1);
        if (w.h > 1024 && w.h * 2 > w.q.length) { w.q = w.q.slice(w.h); w.h = 0; }
        if (w.burst && t[i] - w.burst.last > T.SPRAY_WINDOW) w.burst = null;
        if (why || w.burst) {
          if (why && (w.wrong.size + w.none.size) / w.active.size >= T.SPRAY_SHARE) {
            // the last ten seconds on their own: a script gives itself away by its speed
            const quick = { spray: new Set(), 'user-enum': new Set() };
            for (let j = w.q.length - 1; j >= w.h && t[w.q[j].i] >= t[i] - T.FAST_WINDOW && w.q.length - j < 200; j--) { const x = w.q[j]; if (x.why) quick[x.why === 'nouser' ? 'user-enum' : 'spray'].add(x.u); }
            const fast = quick.spray.size + quick['user-enum'].size >= T.FAST;
            for (const [rule, set, key, test] of [['spray', w.wrong, 'spray', (x) => x.why && x.why !== 'nouser'], ['user-enum', w.none, 'enum', (x) => x.why === 'nouser']]) {
              if ((set.size < T.SPRAY && !(fast && quick[rule].size >= 2)) || (w.burst && w.burst[key])) continue;
              w.burst = w.burst || { last: t[i] };
              const f = w.burst[key] = { f: find(rule, i, { accounts: new Set() }), test };
              let began = false;                            // someone who signed in before the first wrong guess was there already
              for (let j = w.h; j < w.q.length; j++) {
                const x = w.q[j];
                if (test(x)) began = true;
                if (test(x)) { touch(f.f, x.i); findings[f.f].d.accounts.add(x.u); tag(conv[x.i], rule, null, f.f, undefined, t[x.i]); } else if (x.fresh && began) { tag(conv[x.i], 'spray-hit', { mfa: x.right }, f.f, undefined, t[x.i]); touch(f.f, x.i); }
              }
            }
          }
          if (w.burst) {
            for (const [rule, key] of [['spray', 'spray'], ['user-enum', 'enum']]) { const b = w.burst[key]; if (b && b.test(me)) { w.burst.last = t[i]; touch(b.f, i); findings[b.f].d.accounts.add(u); tag(c, rule, null, b.f); } }
            const b = w.burst.spray || w.burst.enum;
            if (me.fresh) { tag(c, 'spray-hit', { mfa: right }, b.f); touch(b.f, i); }
          }
        }
      }
      // ---- failures for one account, from anywhere: too many wrong passwords to be a slip
      if (!machine && named && !(fl & FLAG.ABSORBED) && k !== KIND.TICKETFAIL && k !== KIND.EXPLICIT && (!token || log.id[i] <= 2)) {
        const who = token ? -1 - u : u, w = guesses.get(who);
        if (why === 'password' || why === 'blocked') {
          const g = w || { q: [], burst: null }; if (!w) guesses.set(who, g);
          g.q.push([i, why]); while (t[g.q[0][0]] < t[i] - T.GUESS_WINDOW) g.q.shift();
          if (g.burst && t[i] - g.burst.last > T.GUESS_WINDOW) g.burst = null;
          if (g.burst) { g.burst.last = t[i]; g.burst.rows.push(i); g.burst.src.add(s); if (m.su.days < 2 && !local(u, s)) g.burst.own = false; } else if (g.q.length >= T.GUESS && g.q.reduce((a, x) => a + (x[1] === 'password'), 0) >= T.GUESS_WRONG) {
            if (m.u.guessDay !== day) { m.u.guessDay = day; m.u.guessed = (m.u.guessed || 0) + 1; }
            guessBursts.push(g.burst = { ent: m.u, last: t[i], i, rows: g.q.map((x) => x[0]), own: g.q.every((x) => { const p = mem(conv[x[0]]).su; return p.days >= 2 || local(user[x[0]], src[x[0]]); }), src: new Set(g.q.map((x) => src[x[0]])), hits: [] });
          }
        } else if (w && w.burst && (!(fl & FLAG.FAIL) || right) && t[i] - w.burst.last <= T.GUESS_HIT && !m.su.seen && w.burst.src.has(s)) w.burst.hits.push([c, i, right]);
      }
      if (token) { cloud.row(i, m, day); if (!(fl & FLAG.FAIL) && !machine && named && log.id[i] <= 2) wake(i, m, c, beat); continue; }
      if (fl & FLAG.ABSORBED) {                             // counted once, below, as the server's own record
        if (k === KIND.TICKET) kerberos(i, m, day);
        continue;
      }
      if (k === KIND.TICKET) kerberos(i, m, day);
      const ok = !(fl & FLAG.FAIL);

      // ---- context
      if (fl & FLAG.PRIV && !hide[i]) tag(c, 'privileged');
      if ((fl & FLAG.EXPLICIT || k === KIND.EXPLICIT) && !hide[i]) tag(c, 'explicit-creds', { by: log.extras[log.extra[i]] });
      if (fl & FLAG.DELEGATED) tag(c, 'delegation', { by: log.extras[log.extra[i]] });
      if (machine) { if (ok) { m.su.seen++; m.uv.seen++; } continue; }

      // ---- never before
      if (ok && named) {
        if (hide[i] !== HIDE.MACHINE) wake(i, m, c, beat); else m.u.lastOk = beat;
        if (k === KIND.LOGON) role(i, m, c, day);
        if (m.u.since === undefined) { m.u.since = t[i]; m.u.late = history(i) >= T.LATE && s !== v; }
        if (m.u.late && t[i] - m.u.since < DAY && s !== v) late.push([c, i]);
        if (history(i) >= T.HISTORY && m.u.days > T.KNOWN_DAYS) {
          if (!m.su.seen && s !== v && (!m.un || !m.un.seen)) {
            m.su.fresh = t[i]; if (m.u.newDay !== day) { m.u.newDay = day; m.u.newDays = (m.u.newDays || 0) + 1; }
            // ---- one machine, one account after another
            let h = hops.get(s); if (!h) hops.set(s, h = { q: [], burst: null, bad: new Set() });
            h.q.push([i, u, (m.s.accounts || 0) - h.bad.size]); while (t[h.q[0][0]] < t[i] - T.HOP_WINDOW) h.q.shift();   // who came in a big burst isn't one of its regulars
            if (h.burst && t[i] - h.burst.last > T.HOP_WINDOW) h.burst = null;
            const who = new Set(h.q.map((x) => x[1]));
            if (who.size >= T.HOP && who.size >= h.q[0][2]) { if (!h.burst) hopBursts.push(h.burst = { i, s, first: t[h.q[0][0]], who, knows: m.s.days > T.KNOWN_DAYS }); h.burst.last = t[i]; for (const x of who) h.burst.who.add(x);
              if (h.burst.who.size >= T.HOP_MANY && h.burst.who.size >= T.HOP_TIMES * h.q[0][2]) for (const x of h.burst.who) h.bad.add(x); }
          }
          if (!m.uv.seen && v !== log.krbtgt && !dcs.has(v) && log.svcType[v] <= 2 && s !== v) { tag(c, 'new-service', { t: t[i] }); if (m.u.svcDay !== day) { m.u.svcDay = day; m.u.svcDays = (m.u.svcDays || 0) + 1; } }
        }
        if (history(i) >= T.HISTORY && m.judged !== day) { m.judged = day; if (m.u.judgedDay !== day) { m.u.judgedDay = day; m.u.judged = (m.u.judged || 0) + 1; } }
        if (t[i] - m.su.fresh < DAY) tag(c, 'new-machine', { t: m.su.fresh });      // everything it did there on the first day
        if (!hide[i] || hide[i] === HIDE.TGT) { twoPlaces(i, m, c); oddHours(i, m, c, day); if (k === KIND.LOGON) ways(i, m, c, day); if (s !== v && log.svcType[v] <= 2 && !dcs.has(v)) surge(i, m.uv, c, day); }
        if (m.su.day !== day) { m.su.day = day; m.su.days++; }
        if (!m.su.seen) m.su.first = t[i];
        if (!m.uv.seen) m.uv.born = t[i];
        if (s !== v && m.uv.day !== day) { m.uv.day = day; m.uv.days++; }
        if (!m.su.seen) m.s.accounts = (m.s.accounts || 0) + 1;
        m.su.seen++; m.uv.seen++; if (m.un) m.un.seen++;
      }
      if (!dcs.has(v) && log.svcType[v] === 1 && s !== v) {
        fanOut(m.u, u, i, 'account');
        fanOut(m.s, -1 - s, i, 'machine');
      }

      // ---- NTLM or Kerberos
      if (ok && (auth[i] === 1 || auth[i] === 2) && s !== v) {
        const p = k === KIND.NTLM && log.svcType[v] === 4 ? m.su : m.uv;
        if (auth[i] === 2) {
          if (p.kerb >= T.NTLM_KERB && p.kerbDays >= T.NTLM_DAYS && p.ntlm <= T.NTLM_SHARE * p.kerb) { tag(c, 'ntlm-switch', { kerb: p.kerb, byServer: p === m.uv }); if (p === m.uv && !p.flip) { p.flip = true; switched.push(c); } }
          p.ntlm++;
        } else for (const q of [m.su, m.uv]) { q.kerb++; if (q.kerbDay !== day) { q.kerbDay = day; q.kerbDays++; if (q === m.uv && q.kerbDays === T.NTLM_DAYS) steady++; } }
      }
    }

    // ---- from one person's computer to another's. Whose computer it is shows in who signed in from it, on how many days
    function sideways() {
      const seats = new Map(), homes = new Map(), owner = new Map(), visits = new Map(), closed = new Set(Array.from(dcs, (x) => P[x]));
      for (const [k, p] of st.pair) {
        const [what, a, b] = k.split('|');
        if (what === 'su' && p.days) { let l = seats.get(a); if (!l) seats.set(a, l = []); l.push([b, p.days, p.first]); } else if (what === 'uv' && p.days >= T.SEAT_DAYS) visits.set(b, (visits.get(b) || 0) + 1);
      }
      for (const [s, l] of seats) {
        if (closed.has(s) || s === '(unknown)' || /^[\d.]+$|:/.test(s)) continue;
        const top = l.reduce((a, x) => (x[1] > a[1] ? x : a));
        if (top[1] < T.SEAT_DAYS || top[1] < T.SEAT_SHARE * l.reduce((a, x) => a + x[1], 0)) continue;
        top[3] = SERVICE_NAME.test(bareName(top[0])) || st.spn.has(bareName(top[0])); owner.set(s, top); let h = homes.get(top[0]); if (!h) homes.set(top[0], h = new Set()); h.add(s);
      }
      for (const [s, [u]] of owner) if (homes.get(u).size > T.SEATS) owner.delete(s);          // a service account, or an administrator with a dozen servers
      const theirs = (v) => { const o = log.svcType[v] === 1 && owner.get(P[v]); return o && (visits.get(P[v]) || 0) <= T.VISITORS ? o : null; };
      const steps = [], rounds = new Map();
      for (let c = 0; c < nC; c++) {
        const s = log.convSrc[c], v = log.convSvc[c], u = log.convUser[c];
        if (s === v || !people(c)) continue;
        const o = theirs(v); if (!o) continue;
        const at = firstOf(c); if (at < 0) continue;
        const mine = o[0] === A[u];
        if (!mine) { let d = rounds.get(M[c].u); if (!d) rounds.set(M[c].u, d = new Set()); for (let r = log.start[c]; r < log.start[c + 1]; r++) d.add(Math.floor(t[log.rows[r]] / DAY)); }
        if (before + (at - t0) < DAY) continue;
        const su = M[c].su, h = owner.get(P[s]), at2 = homes.get(A[u]);
        const peer = !mine && o[2] < at && M[c].uv.born === at;
        const lent = !!h && h[0] !== A[u] && h[2] < su.first && !!at2 && !at2.has(P[s]) && su.days <= T.KNOWN_DAYS && su.days < h[1];
        if (peer || lent) steps.push({ c, s, v, u, at, peer, lent, mine, owner: o[0], from: h ? h[0] : '' });
      }
      for (const [e, d] of rounds) e.rounds = (e.rounds || 0) + d.size;
      const moves = steps.filter((x) => (M[x.c].u.rounds || 0) < T.REGULAR_DAYS), many = new Map(), arrivals = new Map(), up = new Map();
      for (const x of moves) { const k = x.s * A.length + x.u; many.set(k, (many.get(k) || 0) + 1); }
      for (const x of moves) {
        x.big = many.get(x.s * A.length + x.u) > T.STEP_MANY;
        const g = tags[x.c]; if (!g || !(g.has('sweep') || g.has('fan-out'))) {        // a burst already says so
          if (g) g.delete('new-service'); if (x.peer) tag(x.c, 'sideways', { owner: x.owner }, undefined, undefined, x.at);
          if (x.lent) tag(x.c, 'borrowed', { owner: x.from, own: x.mine }, undefined, x.mine ? 20 : undefined, x.at);
        }
        if (!x.big) { let l = arrivals.get(x.v); if (!l) arrivals.set(x.v, l = []); l.push(x); }
      }
      const top = (x) => { while (up.has(x)) x = up.get(x); return x; }, chained = new Set();
      for (const y of moves) for (const x of arrivals.get(y.s) || []) if (!y.big && x.at < y.at && y.at - x.at <= T.STEP && y.v !== x.s) { chained.add(x); chained.add(y); const p = top(x), q = top(y); if (p !== q) up.set(q, p); }
      const found = new Map();
      for (const x of Array.from(chained).sort((a, b) => a.at - b.at)) {
        const r = top(x); let f = found.get(r); if (f === undefined) { findings.push({ rule: 'stepping-stone', t0: x.at, t1: x.at, src: x.s, user: x.u, convs: new Set(), d: { route: [], accounts: new Set() } }); found.set(r, f = findings.length - 1); }
        const y = findings[f]; y.t1 = Math.max(y.t1, x.at); y.convs.add(x.c); y.d.accounts.add(x.u); y.d.route.push([P[x.s], A[x.u], P[x.v]]); tag(x.c, 'stepping-stone', null, f, undefined, x.at);
      }
      const loud = new Set(), burst = (c) => !!tags[c] && (tags[c].has('fan-out') || tags[c].has('sweep')); for (let c = 0; c < nC; c++) if (burst(c)) loud.add(log.convSrc[c] * A.length + log.convUser[c]);
      for (let c = 0; c < nC; c++) {
        const s = log.convSrc[c], u = log.convUser[c], o = owner.get(P[s]); if (!o || o[0] === A[u] || s === log.convSvc[c] || !people(c) || (tags[c] && tags[c].has('borrowed'))) continue;
        const { su, u: e } = M[c], at = firstOf(c); if (at < 0 || !(su.first > o[2]) || at - su.first >= DAY || before + (su.first - t0) < T.HISTORY || e.days <= T.KNOWN_DAYS || su.days > T.KNOWN_DAYS || !forService(u, e)) continue;
        if (o[3] || (loud.has(s * A.length + u) && !burst(c))) continue;             // its burst says it for the rest
        tag(c, 'service-at-desk', { owner: o[0] }, undefined, undefined, at);
      }
      return Array.from(owner.keys()).filter((p) => (visits.get(p) || 0) <= T.VISITORS);
    }

    // ---- the quiet sign-ins from a machine that the loud ones came from
    function badCompany() {
      const on = new Map();
      for (let c = 0; c < nC; c++) { if (!people(c)) continue; const s = log.convSrc[c]; let x = on.get(s); if (!x) on.set(s, x = { all: new Set(), bad: new Map() }); const u = log.convUser[c]; x.all.add(u); if (score[c] >= MEDIUM) { let at = Infinity; for (const g of tags[c].values()) if (!RULES[g.id].context) at = Math.min(at, ...g.at); if (at < (x.bad.has(u) ? x.bad.get(u) : Infinity)) x.bad.set(u, at); } }
      for (const [s, x] of on) if (x.bad.size < T.BAD || x.bad.size < T.BAD_SHARE * x.all.size) on.delete(s); else { x.at = Array.from(x.bad.values()).sort((a, b) => a - b); x.f = -1; }
      if (!on.size) return;
      for (let c = 0; c < nC; c++) {
        const s = log.convSrc[c], x = on.get(s), u = log.convUser[c]; if (!x || score[c] >= MEDIUM || !people(c) || s === log.convSvc[c]) continue;
        if (x.bad.size - (x.bad.has(u) ? 1 : 0) < T.BAD || (tags[c] && (tags[c].has('spray-hit') || tags[c].has('guessing-hit')))) continue;      // a hit already says what the machine was up to
        const at = firstOf(c), since = x.at[0] - DAY; if (at < since || (M[c].su.first < since && M[c].uv.born < since)) continue;
        if (x.f < 0) { findings.push({ rule: 'bad-company', t0: at, t1: at, src: s, user: u, convs: new Set(), d: { bad: new Set(x.bad.keys()), accounts: new Set() } }); x.f = findings.length - 1; }
        const y = findings[x.f]; y.t0 = Math.min(y.t0, at); y.t1 = Math.max(y.t1, at); y.convs.add(c); y.d.accounts.add(u); tag(c, 'bad-company', null, x.f, undefined, at); add(c);
      }
    }

    // ---- several quiet signs of different kinds, from one account, within a day: none is much, together they are
    function pilingUp() {
      const by = new Map();
      for (let c = 0; c < nC; c++) {
        if (!tags[c] || !people(c)) continue; const k = T.PILE_MACHINE ? log.convSrc[c] * A.length + log.convUser[c] : log.convUser[c];
        for (const g of tags[c].values()) { const kind = SIGN[g.id]; if (!kind || g.d.common) continue; let l = by.get(k); if (!l) by.set(k, l = []); for (const at of g.at) l.push({ at, kind, c, id: g.id }); }
      }
      for (const l of by.values()) {
        if (new Set(l.map((x) => x.kind)).size < T.PILE) continue;
        l.sort((a, b) => a.at - b.at); const in_ = new Set(), n = new Map(); let h = 0;
        for (let q = 0; q < l.length; q++) {
          n.set(l[q].kind, (n.get(l[q].kind) || 0) + 1);
          while (l[h].at < l[q].at - T.PILE_WINDOW) { const v = n.get(l[h].kind) - 1; if (v) n.set(l[h].kind, v); else n.delete(l[h].kind); h++; }
          if (n.size >= T.PILE) for (let r = q; r >= h && !in_.has(l[r]); r--) in_.add(l[r]);
        }
        if (!in_.size || Array.from(in_).some((x) => score[x.c] >= MEDIUM)) continue;          // it's a lead already
        const first = Array.from(in_).reduce((a, x) => (x.at < a.at ? x : a)), f = findings.length; findings.push({ rule: 'piling-up', t0: first.at, t1: first.at, src: log.convSrc[first.c], user: log.convUser[first.c], convs: new Set(), d: { kinds: new Set() } });
        for (const x of in_) { const y = findings[f]; y.t1 = Math.max(y.t1, x.at); y.convs.add(x.c); y.d.kinds.add(SIGN_SAYS[x.id] || SIGN_NAMES[x.kind]); tag(x.c, 'piling-up', null, f, undefined, x.at); }
        for (const x of in_) add(x.c);
      }
    }

    // ---- a computer that calls itself something nobody in the domain is called, in a log where nearly every other one has a computer account
    function strangers() {
      const joined = st.joined || (st.joined = new Set()); for (const a of A) if (a.endsWith('$')) joined.add(a.slice(a.lastIndexOf('\\') + 1, -1).toUpperCase());
      const bare = (p) => P[p].split('.')[0].toUpperCase(), named = (p) => !isIP[p] && P[p] !== '(unknown)' && !/[\s()@]/.test(P[p]), all = new Set(), odd = new Map();
      for (let c = 0; c < nC; c++) { const p = log.convSrc[c]; if (named(p) && M[c]) all.add(p); }
      let has = 0; for (const p of all) if (joined.has(bare(p))) has++;
      if (has < T.JOINED_MIN || has < T.JOINED * all.size) return;
      for (let c = 0; c < nC; c++) { const p = log.convSrc[c]; if (!all.has(p) || joined.has(bare(p)) || dcs.has(p) || !people0(c)) continue; let l = odd.get(p); if (!l) odd.set(p, l = { c: [], days: new Set() }); l.c.push(c); for (let r = log.start[c]; r < log.start[c + 1]; r++) l.days.add(Math.floor(t[log.rows[r]] / DAY)); }
      for (const l of odd.values()) if (l.days.size < T.OFTEN_HERE) for (const c of l.c) for (let r = log.start[c]; r < log.start[c + 1]; r++) { const i = log.rows[r]; if (!(flags[i] & FLAG.FAIL) && t[i] < until) { tag(c, 'stranger', null, undefined, undefined, t[i]); break; } }
    }

    // a service ticket, whether or not the server logged its use as well
    function kerberos(i, m, day) {
      const u = user[i], s = src[i], v = svc[i], c = conv[i];
      if (log.isMachine[u] || log.isSystem[u]) return;
      if (v === log.krbtgt) { fwd.set(u, t[i]); return; }   // a ticket forwarded to a server, which then asks as this user
      // ---- roasting
      if (log.svcType[v] === 2 && P[v] !== '(not named)') {
        const key = s * A.length + u;
        let w = roasts.get(key);
        if (!w) roasts.set(key, w = { q: [], burst: null });
        w.q.push(i);
        while (t[w.q[0]] < t[i] - T.ROAST_WINDOW) w.q.shift();
        const any = new Set(), weak = new Set();
        for (const x of w.q) { any.add(svc[x]); if (isRC4(enc[x]) || enc[x] === 1 || enc[x] === 3) weak.add(svc[x]); }
        if (w.burst && t[i] - w.burst.last > T.ROAST_WINDOW) w.burst = null;
        if (weak.size >= T.ROAST_RC4 || any.size >= T.ROAST_ANY) {
          if (!w.burst) { w.burst = { rows: w.q.slice(), last: t[i], su: m.su, i }; roastBursts.push(w.burst); if (m.su.roastDay !== day) { m.su.roastDay = day; m.su.roast++; } } else { w.burst.rows.push(i); w.burst.last = t[i]; }
        } else if (w.burst) { w.burst.rows.push(i); w.burst.last = t[i]; }
      }
      // ---- a ticket that came from nowhere
      if (t[i] - t0 >= T.TICKET_LIFE) {
        const since = t[i] - T.TICKET_LIFE, key = s * A.length + u;
        checked.add(key);
        if (m.su.tgt < since && !(log.ip[i] && tgtIP.get(ipKey(i)) >= since) && !(fwd.get(u) >= since)) { missing.add(key); noTgt.push([c, i, m.u]); }
      }
    }

    // ---- what only makes sense once the whole log is read: a routine isn't a burst
    if (cloud) cloud.finish();
    for (const [c, i, su, weak] of asrep) {
      if (su.pre > T.REGULAR_DAYS) { tag(c, 'no-preauth', { days: su.pre }, undefined, undefined, t[i]); continue; }
      tag(c, 'asrep-roast', { days: su.pre }, undefined, undefined, t[i]);
      if (weak) { const m = tags[c]; if (!m.has('rc4-change')) tag(c, 'roast-rc4', null, undefined, undefined, t[i]); }
    }
    for (const b of roastBursts) {
      if (b.su.roast >= T.REGULAR_DAYS) continue;
      const services = new Set(b.rows.map((x) => svc[x])), weak = new Set(b.rows.filter((x) => isRC4(enc[x])).map((x) => svc[x]));
      const f = find('kerberoast', b.i, { services, rc4: weak.size, used: b.rows.filter((x) => flags[x] & FLAG.USED).length });
      for (const x of b.rows) { touch(f, x); tag(conv[x], 'kerberoast', null, f, undefined, t[x]); if (isRC4(enc[x]) && !(tags[conv[x]] && tags[conv[x]].has('rc4-change'))) tag(conv[x], 'roast-rc4', null, undefined, undefined, t[x]); }
    }
    // servers in a burst that the account doing it had never used before
    const fresh = (rows) => { const at = t[rows[0]], s = new Set(); for (const x of rows) { const p = mem(conv[x]).uv; if (!p.seen || p.born >= at) s.add(svc[x]); } return s.size; };
    const habit = (list) => { const by = new Map(); for (const b of list) for (const s of new Set(Array.from(b.rows, (x) => src[x]))) { let h = by.get(s); if (!h) by.set(s, h = { who: new Set(), days: new Set() }); h.who.add(user[b.i]); h.days.add(Math.floor(t[b.i] / DAY)); } return (s) => { const h = by.get(s); return !!h && h.who.size >= T.HABIT && h.days.size >= T.REGULAR_DAYS; }; };
    // accounts that weren't there before. Where many aren't, people just don't come every day, and being new says nothing
    const lateOnes = new Set(late.map(([c]) => log.convUser[c])).size, patchy = lateOnes >= Math.max(T.MANY, T.COMMON * new Set(log.convUser).size);
    for (const b of fanBursts) {
      if (b.last - t[b.rows[0]] >= T.REGULAR_DAYS * DAY) continue;           // days on end isn't sudden
      if (b.young && patchy) { b.knows = false; if (b.servers < T.FAN_NEW) continue; }
      if (!b.knows) {   // no history: a routine shows as the same entity doing about the same on other days
        const ent = b.ent; if (ent.today > ent.max) ent.max = ent.today;
        const other = fanBursts.filter((x) => x.ent === ent && x.day !== b.day && x.servers >= b.servers / 2);
        if (new Set(other.map((x) => x.day)).size >= T.REGULAR_DAYS - 1) continue;
      }
      const servers = new Set(b.rows.map((x) => svc[x]));
      if (b.who === 'machine') {                            // one account's burst already tells most of this machine's story
        const per = new Map(); for (const x of b.rows) { if (!per.has(user[x])) per.set(user[x], new Set()); per.get(user[x]).add(svc[x]); }
        const [top, reached] = Array.from(per).sort((p, q) => q[1].size - p[1].size)[0];
        if (reached.size >= servers.size * 0.7 && fanBursts.some((x) => x.who === 'account' && user[x.i] === top && Math.abs(t[x.i] - t[b.i]) < T.FAN_WINDOW)) continue;
      }
      const isNew = b.knows ? fresh(b.rows) : servers.size, points = !b.knows ? 20 : isNew >= servers.size * T.NEW_SHARE ? undefined : 15;
      const f = find('fan-out', b.i, { who: b.who, servers, peak: b.servers, usual: b.usual, knows: b.knows, fresh: isNew });
      let added = 0;
      for (const x of b.rows) { const m = tags[conv[x]]; const had = m && m.get('fan-out'); if (had && had.f !== f) continue; touch(f, x); tag(conv[x], 'fan-out', null, f, points, t[x]); added++; }
      if (!added) findings[f].gone = true;
      for (const x of b.rows) { const m = tags[conv[x]]; if (m) m.delete('new-service'); }        // new servers are what a fan-out is
    }
    const sweeper = habit(sweepBursts), front = habit(guessBursts);           // a logon script, a web portal: whoever comes through it does this
    const long = n > 0 && t[n - 1] - t[0] >= T.HISTORY, sweptAll = long && new Set(sweepBursts.map((b) => user[b.i])).size >= T.MANY;   // twenty people do it: it's how this place works
    for (const b of sweepBursts) {
      if (b.ent.sweeps >= T.REGULAR_DAYS) continue;
      b.rows = Array.from(b.rows).filter((x) => !sweeper(src[x])).sort((x, y) => x - y); const servers = new Set(b.rows.map((x) => svc[x]));
      if (servers.size < T.SWEEP) continue;
      if (b.knows && fresh(b.rows) < servers.size * T.NEW_SHARE) continue;      // the servers it always uses, only quickly
      const f = find('sweep', b.i, { servers });
      for (const x of b.rows) { touch(f, x); const m = tags[conv[x]]; if (m) { m.delete('new-service'); m.delete('fan-out'); } tag(conv[x], 'sweep', null, f, sweptAll && servers.size < T.SWEEP_BIG ? 15 : undefined, t[x]); }
    }
    const guessed = new Set(guessBursts.map((b) => user[b.i])).size, everyDay = long && guessed >= T.MANY;
    for (const b of guessBursts) {
      if (b.ent.guessed >= T.REGULAR_DAYS) continue;
      const mild = b.own || front(src[b.i]) || (everyDay && b.rows.length < T.GUESS_BIG);
      const f = find('guessing', b.i, { n: b.rows.length, from: b.src, own: b.own });
      for (const x of b.rows) { touch(f, x); if (!(tags[conv[x]] && tags[conv[x]].has('spray'))) tag(conv[x], 'guessing', null, f, mild ? 20 : undefined, t[x]); }
      for (const [c, i, mfa] of b.hits) { touch(f, i); tag(c, 'guessing-hit', { mfa }, f, front(src[i]) ? 15 : undefined, t[i]); }
    }
    if (!patchy) for (const [c, i] of late) tag(c, 'new-account', { t: M[c].u.since }, undefined, undefined, t[i]);
    // who came back when: after a holiday it's everybody, and then it says nothing
    const woken = new Map(); for (const w of wakes.values()) if (!woken.has(w.e)) woken.set(w.e, t[w.i]);
    const wokeAt = Float64Array.from(woken.values()).sort(), fewer = Math.max(T.WAKERS, T.COMMON * new Set(log.convUser).size), upTo = (x) => { let a = 0, b = wokeAt.length; while (a < b) { const q = (a + b) >> 1; if (wokeAt[q] <= x) a = q + 1; else b = q; } return a; };
    for (const [c, w] of wakes) {
      if (upTo(t[w.i] + T.WAKE_NEAR) - upTo(t[w.i] - T.WAKE_NEAR - 1) < fewer) tag(c, 'woke-up', { days: Math.floor(w.gap / DAY) }, undefined, w.gap >= T.ASLEEP_LONG ? 25 : undefined, t[w.i]);
    }
    strangers();
    // a second place: not for those who do it all the time
    const twos = bothHits.filter((b) => b.ent.both < T.REGULAR_DAYS && (mem(b.c).s.accounts || 0) < T.BOTH_SHARED);
    for (const b of twos) { const often = b.n < b.usual + Math.max(1, Math.ceil(b.usual / 2)); tag(b.c, 'two-places', { home: P[b.home], often, usual: b.usual }, undefined, undefined, t[b.i]); }
    for (const b of placeBursts) {
      if (b.ent.placeDays >= T.REGULAR_DAYS) continue;
      const f = find('many-places', b.i, { places: new Set(b.rows.map((x) => src[x])), n: b.n, usual: b.usual });
      for (const x of b.rows) { touch(f, x); tag(conv[x], 'many-places', null, f, undefined, t[x]); const g = tags[conv[x]]; g.delete('two-places'); g.delete('new-machine'); }     // new machines are what being in many places is
    }
    for (const b of surges) if (b.p.surges < T.REGULAR_DAYS) tag(b.c, 'surge', { usual: b.usual, n: b.n }, undefined, undefined, t[b.i]);
    // someone who's on another machine, or another server, every other day isn't news
    const often = (n, u) => n >= T.REGULAR_DAYS && n >= (u.judged || 0) * 0.5;
    for (let c = 0; c < nC; c++) { const g = tags[c], u = g && M[c] && M[c].u; if (!u || isCloud(c)) continue; if (often(u.newDays || 0, u)) { g.delete('new-machine'); g.delete('two-places'); } if (often(u.svcDays || 0, u) && !g.has('new-machine')) g.delete('new-service'); }
    const from = new Map(hopBursts.map((b) => [b.s, []])); if (from.size) for (let c = 0; c < nC; c++) { const l = from.get(log.convSrc[c]); if (l && !isCloud(c)) l.push(c); }
    for (const b of hopBursts) {
      const f = find('many-accounts', b.i, { accounts: b.who });
      // and whatever those accounts did from there afterwards: a week later it still isn't normal
      for (const c of from.get(b.s)) if (M[c] && (b.who.has(log.convUser[c]) || (M[c].su.first >= b.first && M[c].su.first <= b.last))) { const r = log.start[c], at = t[log.rows[r]]; if (at < b.first) continue; tag(c, 'many-accounts', null, f, b.knows || b.who.size >= T.HOP_MANY ? undefined : 10, at); const x = findings[f]; x.convs.add(c); if (at > x.t1) x.t1 = at; if (at < x.t0) x.t0 = at; }
    }
    // the same accounts failing from many machines at once: a service is down. Whoever sprays from many machines shares the accounts out
    const sprays = findings.map((x, f) => ({ x, f })).filter(({ x }) => x.rule === 'spray' && x.convs.size && !isCloud(x.convs.values().next().value)).sort((a, b) => a.x.t0 - b.x.t0);
    for (const { x } of sprays) {
      const near = sprays.filter((y) => Math.abs(y.x.t0 - x.t0) <= T.SPRAY_WINDOW), all = new Set(near.flatMap((y) => Array.from(y.x.d.accounts))), sum = near.reduce((a, y) => a + y.x.d.accounts.size, 0);
      if (new Set(near.map((y) => y.x.src)).size >= T.OUTAGE && all.size <= sum * T.OVERLAP) x.d.outage = near.length;
    }
    for (const { x, f } of sprays) if (x.d.outage) for (const c of x.convs) { const g = tags[c] && tags[c].get('spray'); if (g && g.f === f) g.points = 20; }
    // where many pairs go back and forth between NTLM and Kerberos, one more says little
    if (switched.length > T.COMMON * steady && steady >= 200) for (const g of tags) { const x = g && g.get('ntlm-switch'); if (x) { x.points = 10; x.d.common = switched.length / steady; } }
    const gaps = checked.size ? missing.size / checked.size : 0;
    const tgtLog = checked.size < 10 ? 'short' : gaps > T.TGT_MISSING && missing.size > 3 ? 'gaps' : 'ok';
    if (tgtLog === 'ok') for (const [c, i] of noTgt) tag(c, 'no-tgt', null, undefined, undefined, t[i]);

    const people = people0;
    const firstOf = (c) => { for (let r = log.start[c]; r < log.start[c + 1]; r++) { const i = log.rows[r]; if (!(flags[i] & FLAG.FAIL)) return t[i] < until ? t[i] : -1; } return -1; };
    const desks = sideways();

    // ---- scores
    const score = new Uint8Array(nC), out = new Array(nC);
    const add = (c) => { let a = 0; if (tags[c]) for (const x of tags[c].values()) a += x.points; score[c] = Math.min(100, a); };
    for (let c = 0; c < nC; c++) add(c);
    badCompany();
    pilingUp();
    for (let c = 0; c < nC; c++) out[c] = tags[c] ? Array.from(tags[c].values()).sort((a, b) => b.points - a.points) : [];
    for (const e of st.ent.values()) { learn(e); e.today = 0; }
    for (const f of findings) f.convs = Array.from(f.convs);
    st.span = before + (n && !(log.cloud && log.cloud.only) ? Math.min(t[lastW], until) - t0 : 0);
    if (cloud) st.cloudSpan = beforeC + Math.max(0, lastC - c0);
    if (!st.from) st.from = t0; st.to = n ? t[last] : st.to;
    const starts = t0 + Math.max(0, T.HISTORY - before);
    return { tags: out, score, findings, state: st, info: { desks, history: before, starts: n && starts <= t[n - 1] ? Math.max(t0, starts) : null, tgtLog, tgtGaps: gaps, tickets: st.g.tickets, rc4: st.g.rc4, cloud: log.cloud ? { history: beforeC, starts: c0 + Math.max(0, T.HISTORY - beforeC) <= log.cloud.t1 ? Math.max(c0, c0 + T.HISTORY - beforeC) : null } : null } };
  }

  const api = { RULES, POINTS, T, HIGH, MEDIUM, level, failure, judge, newState, isRC4, isAES };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StraylogonRules = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
