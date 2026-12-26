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
| Fan-out | 20 points on one clip | BloodHound asking for 14 servers in a second: with no history it takes 20 |

Brute force against a single account isn't one of the rules, so those samples score nothing.

## The rules on a made-up company

`tools/score_demo.mjs` writes nine days of a 200-person company, with and without an intrusion, for several seeds. Every planted step was tagged for all five seeds tried. On the ordinary days nothing scored high. About 200 of 3,800 paths scored 10 to 39, mostly first times. In one seed, an admin patching 22 servers from a jump host they had never used reached 45 to 50, which is medium.

The same person wrote the company, the intrusion and the rules, so this checks tuning and nothing more.

## Real logs, still to do

Los Alamos National Laboratory has published real, anonymised sign-in logs ([2015](https://csr.lanl.gov/data/cyber1/), with a list of red team sign-ins, and [2017](https://csr.lanl.gov/data/2017/)). They haven't been tried yet, because downloading them takes a form. `tools/lanl.mjs` turns both into something the page reads, and scores the 2015 set against its red team list. So far it has only been run on made-up rows in their format.

## Size

Chrome on Linux, 2 cores, 8 GB of memory, synthetic logs from `tools/make_evtx.mjs`:

| Log | Sign-in events | Opened in | Peak memory | After | Turn a page | Filter |
|---|---|---|---|---|---|---|
| 1.2 GB, two thirds other events | 0.66 million | 23 s | 0.6 GB | 0.3 GB | 60 ms | 100 ms |
| 3 GB, all sign-ins | 4.5 million | 75 s | 1.0 GB | 0.6 GB | 150 ms | 130 ms |
| 10 GB, all sign-ins | 14.9 million | 250 s | 2.5 GB | 1.8 GB | 390 ms | 300 ms |

10 GB is the largest tried, not the ceiling. Made-up logs have fewer different names than a big company's, so expect more memory on real ones.

## Browsers

Chrome, with the scripts in `test/browser/`. Firefox and Safari haven't been tried.
