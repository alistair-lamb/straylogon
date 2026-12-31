# What was tested

[← README](../README.md)

**In short:** the reading is well checked. The rules fire on the attacks they were written for. On the one real network they were tried and tuned on, they give about 13 leads a day for 14,000 machines. How that carries over to another company is not known.

## Reading EVTX

`tools/compare_evtx.mjs` reads every file with this page's code and with the Rust [`evtx`](https://github.com/omerbenamram/evtx) crate 0.18.0, and compares them record by record.

| Files | Records | Result |
|---|---|---|
| 571 public logs ([EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack), [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)) | 50,176 | same records, same event IDs. In the 632 sign-in records, all 10,587 fields hold the same value |
| Cut off mid-chunk, two chunks blanked, or 20 chunk headers broken | 61,387 | the same records and values from both |
| 3,000 random bytes overwritten | 26,860 | each reader saves 24,000 to 25,000, not quite the same ones |

## The rules on public samples

Attack clips from the two sets above and [splunk/attack_data](https://github.com/splunk/attack_data). They're short, recorded in labs, and have almost no ordinary traffic, so they show that a rule fires and nothing about how often it would be wrong.

| Rule | Fired on | Didn't |
|---|---|---|
| AS-REP roasting | the AS-REP roasting, Kerbrute and PowerView samples | two Splunk clips in which the account signed in normally |
| Kerberoasting | Rubeus (30 services with RC4) | clips with a single RC4 ticket, and one where only computer accounts ask |
| Spraying, user enumeration | all 19 spraying and enumeration clips that log failures. The quickest, nine accounts in a few seconds, was missed at first, and the rule for five accounts in ten seconds was added because of it | the one clip that logs only 4648, which doesn't say whether the password was right |
| RC4 change, first time, NTLM switch, no ticket-granting ticket | nothing: they need days of history | every clip, golden, silver and diamond tickets included |
| Fan-out | 20 points on one clip | clips with fewer than 20 servers and no history |
| Ten servers in seconds | BloodHound (15 servers), SharpHound (10), and three of Splunk's clips of one account trying many machines | one clip with nine servers: the lab has only ten machines |
| Guessing | a brute force of 54 wrong passwords, and Splunk's local administrator password stuffing | two clips with 5 and 8 wrong passwords, which is what a person having a bad morning looks like |

The last two rules are new in rc.7. On the 12,353 paths below they changed 36, all of them in those four kinds of clip, and moved no other score. On made-up ordinary days the most servers any account reached in ten seconds was seven (monitoring), and the most wrong passwords in ten minutes was three.

**Stories** were checked on the same logs. The made-up intrusion is one story for every seed tried, five steps in the right order, and with Entra ID beside it the two intrusions stay two. Ordinary days give none. The public clips are too short to say much: several from one lab machine do become one story, correctly.

## Merging files

`test/merge.test.js` loads one controller's log with a second copy of itself, six ways: identical, in whole seconds, rounded, with a short machine name, with no record numbers, and with no record numbers or ports. Every time the sign-ins, paths, tags and scores are those of one copy. Files added one at a time in any order give what opening them together gives, and a saved file opened again gives what was saved. These are synthetic logs and one public one. Real exports from Splunk and Sentinel haven't been tried.

Zeek beside Windows was tried on a made-up company: one controller as EVTX, and Zeek logs of both. All 16,612 requests that were in both counted once, and the total was what one log from each controller gives. PicoDomain's Zeek logs have been read since, on their own.

Adding all this changed no score: 12,353 paths, from three made-up companies and the public EVTX samples that hold sign-ins, have the same score and tags as in 0.1.0-rc.2.

## The rules on a made-up company

`tools/score_demo.mjs` writes nine days of a 200-person company, with and without an intrusion, for several seeds. Every planted step was tagged for all five seeds tried. On the ordinary days nothing scored high. About 200 of 3,800 paths scored 10 to 39, mostly first times. In one seed, an admin patching 22 servers from a jump host they had never used reached 45 to 50, which is medium.

The same person wrote the company, the intrusion and the rules, so this checks tuning and nothing more.

## Entra ID

**Real logs:** two small ones. A lab tenant's own export from the portal (116 sign-ins by one person), and Splunk's [attack_data](https://github.com/splunk/attack_data), recorded in lab tenants:

| Sample | Sign-ins | Result |
|---|---|---|
| Spraying from one address | 29 | 45, spray |
| Spraying from 31 addresses | 31 | 45, spray-wide |
| Many wrong passwords for one account | 30 | 40, guessing |
| MFA prompts turned down, two samples | 2 each | 45, mfa-push (7 and 15 prompts) |
| Several apps after being stopped | 8 | 40 to 55, mfa-probe |
| Device code phishing | 16 | 40, device-code |
| One user from two addresses at once, two samples | 22 and 11 | **missed.** They're from 2023 and have no session IDs, and a phone beside a laptop looks the same |
| Service principals, consent prompts, role changes | 1 to 104 | nothing, as it should be |

**Made-up logs:** a month of ordinary days for 120 people, about 67,000 sign-ins, for five seeds. With no intrusion nothing reached 40. With one, all nine planted steps were tagged for all five seeds. The same person wrote the company, the attack and the rules.

The same sign-ins as portal JSON, Graph, diagnostic settings and Sentinel CSV give the same scores and reasons. Opening a month of Entra ID beside a controller's log changes no Windows score. The portal's CSV and Defender's tables were built from their published column names, not from a real export.

A 445 MB portal export (100,000 sign-ins on one line, the most it gives) opens in 7 seconds.

## Workstation or server

The map's guess was right for every one of about 235 machines in two made-up companies. Real networks are messier, so expect it to be wrong more often there. No score uses it. The rules about people's computers have their own, stricter test, and a machine that passes it is drawn as a workstation.

## A real network: Los Alamos

Los Alamos National Laboratory published 58 days of its own sign-ins, anonymised, with a list of what its red team did ([2015](https://csr.lanl.gov/data/cyber1/)). It has no ticket encryption, no reasons for failures and no event numbers, so it tests first times, bursts and NTLM, not roasting.

The first 16 days: 14,000 accounts, 14,000 machines and 35 million sign-ins, 7 million after leaving out repeats within the hour. The rules were tuned on **days 1 to 9**, and days 10 to 16 were kept to check with:

| | rc.8 | rc.10 |
|---|---|---|
| **Days 1 to 9:** leads of 40 or more | 1,332 | 72 |
| Red team paths at 40 or more, of 232 | 70% | 85% |
| Where the red team is in the list of leads | 6, 35, 36... | 1, 2, 3, 10 |
| **Days 10 to 16:** leads of 40 or more | 1,442 | 68 |
| Red team paths at 40 or more, of 221 | 14% | 78% |
| Where the red team is in the list of leads | 6, 159, 160... | 1 to 6, 15, 22 |
| Longest story, all 16 days | 1,768 leads | 18 |

**Two changes came after looking at days 10 to 16**, so the last column isn't a clean exam. On the first look those days gave 176 leads and 55%, with the red team already in places 1 to 5. Then:

- A scan with pauses in it became one lead. 111 of the 176 were one machine trying one account on thousands of others on day 15. It isn't on the red team's list, but it should be flagged.
- Accounts that came to a machine in one big burst no longer count as its regulars, so new ones a few days later still stand out. That took 55% to 78%, for one more lead.

**The clean exam: days 17 to 30.** Run once with rc.10, after the rules were finished, and nothing was changed because of it. 30 million sign-ins, starting from no history:

| | Days 17 to 30 |
|---|---|
| Leads of 40 or more | 85, about six a day |
| Red team paths at 40 or more | 25 of 45 (56%); 15 more scored 10 to 39, and 5 nothing |
| Where the red team is in the list of leads | 5 and 57 |
| Everyone else's paths at 40 or more | 770 of 247,903 (0.3%) |
| Longest story | 5 leads, and the red team is in none |

The noise held. Finding the red team was harder: it did far less in those two weeks, 60 sign-ins against 689 in the first 16 days, and quiet work is what these rules are weakest at. With only 45 paths, a few either way move the percentage a lot. rc.8 wasn't run on these days.

**What it still misses:** 28 red team paths score nothing. 15 of those are from days 2 and 3, when it's still learning what's usual, and the rest are mostly the red team going back to where it had been. Another 48 score 10 to 39, too little to be a lead of their own.

**What's left** is about seven leads a day, more than half of them someone or something failing many times on one account. Nobody but Los Alamos can say how many of those were worth a look.

The tables above are rc.10. rc.11 added four rules for quiet sign-ins, below.

What the real network taught, over rc.9 and rc.10:

- **What's new, not only what's a lot.** A burst over servers an account always uses counts for less, or not at all.
- **Many accounts, one machine** is a new rule. A machine that works through dozens of stolen accounts used to stay under 40, because each account did little.
- **A burst doesn't become normal by lasting.** After one busy day, the attacker's second round used to score nothing. And a burst that lasts three days isn't sudden.
- **Some machines are front doors.** Everybody who came through one gateway reached the same dozen servers in ten seconds, which is a logon script. That was 210 of 295 sweeps.
- **What many people do is worth less:** small sweeps, a dozen wrong passwords, NTLM where pairs go back and forth.
- **An outage isn't spraying.** The same accounts failing on ten servers in the same half hour means something was down.
- **Shared machines and accounts tie no story together.**

On the 12,353 paths of the earlier tests, 82 changed: administrators who are on a new server every other day lost the 10 points for it. No public attack sample changed.

To run it, and to pack those days into one small file for trying other thresholds:

```
node tools/lanl.mjs test auth.txt.gz redteam.txt.gz
node tools/lanl.mjs pack auth.txt.gz redteam.txt.gz lanl-days.bin.gz
```

## Quiet intruders

Los Alamos showed the weak spot: someone with a valid password, no failures and no hurry. So for rc.11 the question was what else bad sign-ins have in common, and four more datasets were read for it:

| | What it is | What it showed |
|---|---|---|
| [PicoDomain](https://github.com/iHeartGraph/PicoDomain) | Zeek logs of a six-machine domain over three days, taken over step by step, with the attacker's diary | every step used a valid password, and rc.10 gave the whole takeover **no points at all** |
| [OpTC](https://github.com/FiveDirections/OpTC-data) | the red team's diary from DARPA's exercise with about 1,000 machines. Only the diary and the published labels were read: the logs are about a terabyte | it went from one person's computer to the next until it got to a domain controller |
| [Security-Datasets](https://github.com/OTRF/Security-Datasets) | 29 lateral movement clips and the APT29 exercise | nearly all of it goes from one workstation to another |
| [Hopper](https://www.usenix.org/conference/usenixsecurity21/presentation/ho) | research on 780 million sign-ins at a real company | what gives an intruder away is a change of account together with getting somewhere new |

What they share isn't in any one sign-in. People sign in to servers; intruders go **from one person's computer to another's**, as **whoever's password was lying around on the last one**, and they do their quiet work **from the same machine as their loud work**. Those became four rules: `sideways`, `borrowed`, `stepping-stone` and `bad-company` ([what each looks for](scoring.md)).

**PicoDomain** is now one lead at the top of the list, 65 points, with 14 paths from the first computer to the last. Its first day, before the intruder moved, gives nothing. The rules were made with these logs in view, so that shows they work, not how well they'd do on logs they haven't seen.

**Los Alamos again**, the same 16 days:

| | rc.10 | rc.11 |
|---|---|---|
| **Days 1 to 9:** leads of 40 or more | 72 | 81 |
| Red team paths at 40 or more | 85% | 87% |
| **Days 10 to 16:** leads of 40 or more | 68 | 80 |
| Red team paths at 40 or more | 78% | 93% |
| The same week with no history before it | 63% | 90% |
| **All 16 days:** leads of 40 or more | 116 | 133, about eight a day |
| Everyone else's paths at 40 or more, of 289,000 | 10,244 | 10,293 |

All of that gain is `bad-company`, and nearly all of this red team's work came from a single machine. An intruder who moves around would gain less from it. The other three brought none of its other paths up to 40: only six were a first visit to somebody's computer.

**Days 17 to 30**, which none of the four rules were made with. Run once with rc.11, and nothing was changed because of it:

| | rc.10 | rc.11 |
|---|---|---|
| Red team paths at 40 or more, of 45 | 25 (56%) | 33 (73%) |
| Red team paths with no points | 5 | 5 |
| Leads of 40 or more | 85 | 97, about seven a day |
| Leads with the red team in them, and their places | 2: 5, 57 | 3: 5, 28, 66 |
| Everyone else's paths at 40 or more, of 247,903 | 770 | 808 |

`bad-company` is on ten of the red team's paths and 26 of everyone else's. The other three rules are on none of the red team's, and made nine of the 97 leads. So the gain holds on days it wasn't made with, but it's the same red team, and a rule about working from one machine suits it.

**So quiet intruders were planted** among the real sign-ins: made-up ones, with valid passwords and Kerberos, between machines and accounts drawn at random. Three draws, 40 of each kind in every one:

| Planted | rc.10 | rc.11 |
|---|---|---|
| Computer to computer, as whoever uses each one | 0% | 93 of 120 (78%) |
| One stolen account, on three other people's computers | 0% | 94 of 120 (78%) |
| Its own account, on one other computer | 0% | 3 of 120 |
| One stolen account, only back into its own computer | 0% | none |
| One stolen account, only to servers it always uses | 0% | none |

rc.10 was run on one of the draws. Routes drawn at random are easier to spot than ones an intruder picks with care, so take this as which kinds are found, not how often.

**The last two rows are the honest limit.** They score 10 to 39 and stay under the line. In this network it happens thousands of times in two weeks that somebody uses their account at another person's machine to get to a server, and nothing in a sign-in log tells that apart from a thief. Program starts or the server's own logs might.

**Nothing got worse elsewhere.** Of 20,609 paths in the public clips and made-up companies, these rules changed 13, and none reached 40 because of it: nine were quiet sign-ins from machines in the middle of a spraying clip (0 to 25), and four one administrator's first visits to two workstations (10 to 15), in a made-up company that's in there twice. Entra ID scores didn't change. 24 made-up ordinary companies gave no new lead.

**A labelled Windows log these rules hadn't seen** came next: LMDG, below.

### An account that only goes where its owner always goes

0.2.0 adds five rules about when, how, how often and from how many places an account signs in: `two-places`, `many-places`, `odd-hours`, `surge` and `logon-type`. Each compares an account with its own past, not with a fixed number. The table is rc.1's.

`tools/quiet_plant.mjs` planted 252 stolen accounts in 14 made-up companies of 200 people, two weeks each. Every one goes only to a file server its owner uses all the time, with a valid password and Kerberos:

| Planted, 42 of each | 0.1.0 at 40 or more | 0.2.0 at 40 or more | 0.2.0 at 10 to 39 |
|---|---|---|---|
| From another computer, over remote desktop, which the account never uses | 0 | 40 | 2 |
| From another computer, at night | 0 | 27 | 14 |
| From another computer, while its owner is at work | 0 | 0 | 42 |
| From its own computer, at night | 0 | 1 | 26 |
| From its own computer, 200 sign-ins in an hour | 0 | 1 | 41 |
| From its own computer, in working hours | 0 | 1 | 1 |

Ordinary leads went from 2 to 5 over the 14 companies.

**Then Los Alamos said no.** Its days 1 to 9, with the red team's paths at 40 or more staying at 202 of 232 throughout:

| | 0.1.0 | rc.1 | rc.2 | rc.4 |
|---|---|---|---|---|
| Leads of 40 or more | 81 | 750 | 221 | 169 |
| Other paths at 40 or more | 627 | 1,685 | 902 | 838 |

Nearly all of it was `logon-type`. rc.1 counted a new machine, a new server and a new way of signing in as three signs, when they're one. rc.2 fixed that, and it still took about 116 leads to find 74 of 120 planted sign-ins. So a first remote desktop is now a hint (20) and not a lead, and `piling-up` looks for three different *kinds* of hint from one account within a day.

In rc.4 the noise was newcomers: 1,575 accounts first turn up after five days, because people don't all come every day, and 57 of them got a fan-out lead for having no past. So in rc.5 being new says nothing where one account in fifty is.

**Then every new rule was switched off in turn,** on the break-ins below. Without `odd-hours`, BlackCat is never found. Without `piling-up`, half of Trigona goes. Without `surge` or `two-places` nothing is lost, and there are fewer ordinary leads, so they became notes with no points. `many-places` made no difference there either way. It stays, for the one thing no report here has: one account on many machines at once.

**The exam.** The rules were final, and what counts as a pass was written down, before these were run. Nothing was changed afterwards.

| | 0.1.0 | Pass | 0.2.0 |
|---|---|---|---|
| Los Alamos, days 1 to 9 (tuned on): leads | 81 | 110 or fewer | 100 |
| The same: red team paths at 40 or more | 202 of 232 | 202 or more | 202 |
| Los Alamos, days 17 to 30: leads | 97 | 130 or fewer | 130 |
| The same: red team paths at 40 or more | 33 of 45 | 33 or more | 34 |
| LMDG: the attackers' paths at 40 or more | 28 of 90 | 28 or more | 29 |
| LMDG: everyone else's | 0 of 103 | 3 or fewer | 0 |

It passed, once exactly on the line. Over days 1 to 16 it gives 200 leads, from 133, and finds 392 of the red team's 434 paths (90%, as before). So on these two networks 0.2.0 is noisier, about 9 to 13 leads a day from 7 to 8 for 14,000 machines, and finds hardly more of attackers who were already found. In days 17 to 30 the first lead with the red team in it is number 10, where it was number 5. What 0.2.0 is for is the kind of break-in in the next section, which neither network has much of. Days 17 to 30 had been run for earlier versions too, but never to tune these rules.

### Break-ins other people wrote about

Planted sign-ins and rules written by the same hand prove little. `tools/reported.mjs` replays the sign-ins of published intrusions in noisy made-up companies, eight of each, and asks one thing: was there a lead?

| | 0.1.0 | 0.2.0 |
|---|---|---|
| **Read before the rules were final** | | |
| [Lynx](https://thedfirreport.com/2025/12/17/cats-got-your-files-lynx-ransomware/), 9 days | 8 of 8, after 5 days | 8 of 8, in minutes |
| [Play, RansomHub and DragonForce](https://thedfirreport.com/2025/09/08/blurring-the-lines-intrusion-shows-connection-with-three-major-ransomware-gangs/), 6 days | 0 | 8 |
| [Trigona](https://thedfirreport.com/2024/01/29/buzzing-on-christmas-eve-trigona-ransomware-in-3-hours/), 3 hours | 0 | 6 |
| [BlackSuit](https://thedfirreport.com/2024/08/26/blacksuit-ransomware/) | 8 | 8 |
| [Akira](https://www.ic3.gov/CSA/2025/251113.pdf), 2 hours | 8 | 8 |
| [Devman](https://www.protect.airbus.com/blog/the-120-hour-threat-the-timeline-of-a-devman-2-0-intrusion-from-vpn-to-domain-admin/), 5 days | 0 | 8 |
| **Read only afterwards, and nothing changed because of them** | | |
| [LockBit](https://thedfirreport.com/?p=41604) | 7 | 8 |
| [BlackCat](https://thedfirreport.com/?p=38756), 6 days | 0 | 4 |
| [RansomHub](https://thedfirreport.com/?p=44656), 6 days | 5 | 8 |
| [BumbleBee to Akira](https://thedfirreport.com/?p=50310), 5 days | 0 | 8 |
| [REvil](https://thedfirreport.com/2021/03/29/sodinokibi-aka-revil-ransomware/), 4.5 hours | 8 | 8 |
| **Those five together** | **20 of 40** | **36 of 40** |
| One sign-in every other day, in working hours (not from a report) | 0 | 0 |

The five were read after rc.4 was frozen. rc.5 finds exactly the same ones.

Ordinary leads beside them went from 9 to 35, over 96 companies of 200 people for 16 days: about one every six weeks for each company.

**What did it:** three rules that came out of reading the first six. `dc-remote`: remote desktop onto a domain controller from a machine that never did that. `new-account`: an account with no past, which every other rule stayed silent about. `stranger`: a computer that isn't in the domain.

**Read these with care.** The reports say what happened, not every event, so gaps were filled with the plainest guess, and the logs are assumed to include the controllers' own sign-ins. The companies are made up. Los Alamos' logs name no controllers and leave out computer accounts, so they can't test `dc-remote` or `stranger`.

**Still missed:** half of BlackCat, where an administrator's account moves from one server to the next in office hours, and anyone patient enough to sign in once every other day. The public clips can't test the new rules, because no clip is long enough to have a usual. PicoDomain is still one lead at 65.

**Tried and dropped:** 25 points for `two-places`, which found 13 planted accounts and 13 ordinary people at a colleague's desk. Then 20, and then any points at all.

### Service accounts by hand, and accounts that were asleep

0.3.0 adds four rules: `service-by-hand`, `service-at-desk`, `woke-up` and `automated`. The ideas for the first and third came from two security people who commented on 0.2.0.

`tools/roles_plant.mjs` planted intruders in 24 made-up companies, 45 days each, that also have the ordinary version of all this: holidays, contractors who drop in now and then, a monthly job, people's own scripts, and an administrator who uses one service account by hand and another from their own desk.

| Planted, 48 of each | 0.2.0 at 40 or more | 0.3.0 at 40 or more | 0.3.0 at 10 to 39 |
|---|---|---|---|
| A service account, over remote desktop to a server it uses | 0 | 48 | 0 |
| A service account, from somebody's computer | 0 | 48 | 0 |
| An account asleep for a month, from somebody else's computer | 0 | 45 | 3 |
| The same, from its own computer | 0 | 1 | 46 |
| Somebody's account, as a scheduled task | 0 | 0 | 48 |

**What it costs:** ordinary leads went from 47 to 96, about one more every three weeks for each company. Nearly all of them are the administrator, who does it for the first time and looks exactly like an intruder. 8 of 288 people back from holiday reached 40, from 3. How often any of this really happens is a guess.

The 11 published break-ins come out as before: the same ones are found, as soon as before. No score changed on 571 public clips, which are too short to have a usual.

**The real logs.** What counts as a pass was written down before the first run. rc.1 failed twice, so it was changed and run again with the same marks. Los Alamos' days have been looked at many times by now, so this is a check on noise and not a clean exam.

| | 0.2.0 | Pass | rc.1 | 0.3.0 |
|---|---|---|---|---|
| Los Alamos, days 1 to 16: leads | 200 | 225 or fewer | 225 | 207 |
| The same: red team paths at 40 or more | 392 of 434 | 392 or more | 392 | 392 |
| Los Alamos, days 17 to 30: leads | 130 | 145 or fewer | **167** | 136 |
| The same: red team paths at 40 or more | 34 of 45 | 34 or more | 34 | 34 |
| Los Alamos, all 58 days, each path once a day: leads the four rules add | | 58 or fewer | **76** | 44 |
| LMDG: the attackers' paths at 40 or more | 29 of 90 | 29 or more | 34 | 34 |
| LMDG: everyone else's | 0 of 103 | 3 or fewer | 0 | 0 |

**What was wrong with rc.1:** Los Alamos hides account names, so a service account could only be told by Windows starting it while nobody used it by hand. A person with a scheduled task who's away for a few days looks the same, and 18 accounts made 36 leads. That clue alone is now a hint (20), and one account is one lead, wherever it goes.

**What it found:** nothing more of Los Alamos' red team, which had no use for service accounts or sleepers. In LMDG two stolen accounts with tickets of their own were used by hand, and `service-by-hand` is on both and on nobody else's lead. In the three quiet months after LMDG's attacks there's one false lead, where there were none: an administrator's account that came back after weeks, on a machine new to it.

**What it can't say:** how noisy the 40-point version is in a real company. Los Alamos has no names to test it with, and LMDG is small.

## LMDG: Windows logs the rules hadn't seen

[LMDG](https://doi.org/10.4224/40003589) comes from Canada's National Research Council: Windows logs from 22 machines in seven domains of one forest, 151 million records, with scripted staff and real attack tools. The rules were rc.11's and weren't touched before or during the test.

LMDG labels processes, not sign-ins. So an answer key was written first, from the labelled processes, their logon sessions and their command lines, and fixed before anything was scored. It counts everything done by hand from the jump server (nobody signed in there before the attackers did, on October 21), and what the stolen accounts did for the first time from the machines the attackers were on.

| October 10 to November 3 | rc.11, as tested | rc.12 |
|---|---|---|
| Leads of 40 or more | 17 | 14 |
| of them the attackers | **17** | **14** |
| The attackers' paths at 40 or more | 33 of 127 | 28 of 90 |
| Everyone else's paths at 40 or more | 0 of 179 | 0 of 103 |
| Highest score of anyone else | 30 | 30 |

Those 30s are four everyday paths of administrators, and the attackers used all four as well, with NTLM. The key counts them as everyone else's because the paths were there first. Nobody else in those weeks scores 15 or more.

The three months after the attacks add no lead either.

| What the attackers did | Found? |
|---|---|
| Got in from the jump server, to seven machines | all seven, 40 to 50 |
| Took over accounts by AS-REP roasting | five of five, 55 to 85 |
| A sixth account, taken another way | no |
| Passed a stolen hash to three domain controllers | under the line, 30 each |
| Read shares only administrators may open | under the line, 30 at most |
| Reached the forest's root controller | no, 0 |

So each attack shows where it begins, and most of what follows has to be found from there. The later steps use an administrator's account on a path it takes every day.

**What happened next,** new in rc.13, is there for that. It adds no lead and moves no score. It lists what the leads' accounts and machines did afterwards:

| LMDG, the attackers' 90 paths | |
|---|---|
| In a lead | 53 |
| In a lead, or listed under one | **87** |
| The stolen hash passed to three domain controllers | all three |
| The first eight rows under the one big story | eight of eight are the attackers |
| The 14 rows behind "show more" | 7 the attackers, 5 everyone else, 2 can't be told |

It was built while looking at this log, so this is what it does here and not a test of it. Los Alamos is the test it wasn't shaped for, and there it helps far less: of the 35 red team paths in no lead, it lists 4. Its limits were set there too, so that a big network's lists stay readable. Half the leads get nine steps or fewer.

**What this doesn't show.** It's a small network whose staff are scripts, so its quiet is quieter than a real one's. The attackers all came through one machine nobody else used. And the answer key is ours. The rules that did the work are the older ones, for first times, NTLM and roasting: rc.8 and rc.10 find almost the same leads. Of rc.11's four, only `bad-company` was on any of these paths, and it added paths to leads that were there already.

**A bug it found,** fixed in rc.12: in a forest, one computer could show up under three names, `SALES\WS08`, `WS08` and its address, and a name longer than 15 letters under two. That split its history, and is why rc.12 has fewer paths. One of rc.11's leads was there only because the second name made an everyday path look new.

**Tried and dropped:** 40 points instead of 25 for a switch to NTLM would show the three stolen hashes. It would also give 135 false alarms in 24 made-up companies.

To run it, with the two files from the dataset's page:

```
node --max-old-space-size=8000 tools/lmdg.mjs pack Hosts_Logs.7z Labeled_Malicious_Events.7z lmdg-signins.br
node tools/lmdg_exam.mjs lmdg-signins.br
```

## Browsers

All ten browser scripts pass in Chrome, in Firefox 136, and in WebKitGTK 2.52, which is Safari's engine on Linux. **Safari itself hasn't been tried.** It's the same engine with different file, window and download handling.

Up to 0.1.0-rc.7 the page didn't work in WebKit when it was opened from disk: a background worker there can't read any file the page hands it, not even the demo. Now the page finds that out when it starts and reads the logs itself. That costs smoothness, not results: a 250 MB log (138,000 sign-ins) opened in 13 seconds with one freeze of just under a second. In Firefox the worker does it, in 23 seconds.

Not covered outside Chrome: a list of every request the page makes. The policy that blocks them was tested in all three.

## Size

Chrome on Linux, 2 cores, 8 GB of memory, synthetic logs from `tools/make_evtx.mjs`:

| Log | Sign-in events | Opened in | Peak memory | Turn a page | Filter |
|---|---|---|---|---|---|
| 1 GB | 0.55 million | 28 s | 0.6 GB | 130 ms | 140 ms |
| and then another 1 GB added | 1.1 million | 31 s more | 0.8 GB | | |
| 10 GB | 5.5 million | 263 s | 1.6 GB | 370 ms | 270 ms |
| and then another 1 GB added | 5.5 million, all of the second file being duplicates | 46 s more | 2.7 GB | | |

Two thirds of the records in these are other events, as on a real controller. Files that are open stay parsed in memory, so adding one doesn't read the others again. An earlier version, which didn't keep them, opened 10 GB of nothing but sign-ins (14.9 million) with a peak of 2.5 GB; that hasn't been repeated.

10 GB is the largest tried, not the ceiling. Made-up logs have fewer different names than a big company's, so expect more memory on real ones.
