# What was tested

[← README](../README.md)

**In short:** the reading is well checked. The rules fire on the attacks they were written for. How often they fire on a real company's ordinary traffic is not known, and nothing here says otherwise.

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

Zeek beside Windows was tried on a made-up company: one controller as EVTX, and Zeek logs of both. All 16,612 requests that were in both counted once, and the total was what one log from each controller gives. No real Zeek log has been tried.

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

The map's guess was right for every one of about 235 machines in two made-up companies. Real networks are messier, so expect it to be wrong more often there. No score uses it.

## A real network: Los Alamos

Los Alamos National Laboratory published 58 days of its own sign-ins, anonymised, with a list of what its red team did ([2015](https://csr.lanl.gov/data/cyber1/)). It has no ticket encryption, no reasons for failures and no event numbers, so it tests first times, bursts and NTLM, not roasting.

**0.1.0-rc.8**, on days 3 to 9 (15 million sign-ins, 3 million after leaving out repeats within the hour):

| | High | Medium | Some | Nothing |
|---|---|---|---|---|
| The red team's 223 paths | 51 | 113 | 51 | 8 |
| Everyone else's 189,686 | 417 | 5,441 | 43,730 | 140,098 |

It found the red team: 164 of 223 paths scored 40 or more, and the first lead with them in it was number 4. It was also far too noisy: 1,321 leads in a week, and one story of 1,124 of them, because everybody meets on shared machines.

**0.1.0-rc.9** is the answer to that. It hasn't been run on the real days yet. It was tuned on a made-up network about as big and as messy, two seeds, sixteen days, with a red team on the same days:

| | rc.8 | rc.9 |
|---|---|---|
| Leads of 40 or more | 1,098 and 1,064 | 57 and 78 |
| Longest story | 363 and 341 | 4 and 3 |
| Red team paths at 40 or more, of about 620 | 199 and 204 | 359 and 356 |
| First lead with the red team in it | number 51 and 54 | number 1 |

The same person wrote that network and the rules, so only the real days can say whether it holds. What changed:

- **What's new, not only what's a lot.** A burst over servers an account always uses counts for less, or not at all.
- **Many accounts, one machine** is a new rule. A machine that works through dozens of stolen accounts used to stay under 40, because each account did little. It counts for less on a machine the log has hardly seen: with one controller's log missing, a terminal server looks like that.
- **A burst doesn't become normal by lasting.** After one busy day, the attacker's second round used to score nothing.
- **What half the network does is worth less:** NTLM where pairs go back and forth all the time, and first times for accounts that have them every other day.

On the 12,353 paths of the earlier tests, 82 changed: administrators who are on a new server every other day lost the 10 points for it. No public attack sample changed.

To run it, and to pack those days into one small file for trying other thresholds:

```
node tools/lanl.mjs test auth.txt.gz redteam.txt.gz
node tools/lanl.mjs pack auth.txt.gz redteam.txt.gz lanl-days.bin.gz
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
