# How it works

[← README](../README.md)

```
Security.evtx ─► winevtx, one 64 KB chunk at a time ─┐
XML, JSON, CSV, Splunk text ─► fields.js ────────────┼─► session.js ─► collect.js ─► rules.js ─► viewer
Zeek kerberos.log, ntlm.log ─────────────────────────┘   (all of this in a Web Worker)
```

- **`readers.js`** opens files a piece at a time and keeps only the nine event IDs it uses.
- **`fields.js`** turns every export's names into the ones in Microsoft's event XML. Fields are read by name, and any may be missing.
- **`entra.js`** has everything particular to Entra ID: reading its exports, what its result codes mean, and the rules for tokens.
- **`session.js`** keeps each open file apart, so one can be added, removed or given another time zone without reading the rest again. It also writes the merged export.
- **`collect.js`** merges the files, stores events as columns of numbers, then works out who, from where and to what.
- **`rules.js`** reads the events once in time order, remembering what each account, machine and service normally does.
- **`interest.js`** picks what is shown first, and **`map.js`** decides what's on the map, what goes in a bubble and where it all sits.
- **`story.js`** puts the leads that look like one person's work together. It reads the scores and changes none.
- **`next.js`** follows a lead's accounts and machines forward in time. It changes no score either.
- **`src/app/`** is the viewer, built on strayflow's.

## Events

| Event | Used for |
|---|---|
| 4769 | service tickets: the main band on a domain controller |
| 4768 | ticket-granting tickets: rules and details, hidden by default |
| 4770 | renewals: details, and proof a ticket-granting ticket existed |
| 4771, 4625, failed 4768 | failures |
| 4776 | NTLM checked by a controller. It names the workstation, not the server, so its target is "NTLM, server not named" until the server's log is added |
| 4624 | sign-ins to the machine that logged them |
| 4648 | explicit credentials |
| 4672 | privileged sign-ins, joined to the 4624 with the same logon ID |

## One sign-in, one count

- 4769 and 4624 are joined on `LogonGuid`; the all-zero GUID joins nothing. The server's 4624 is the one counted, because it shows the ticket was used. One ticket is often used many times.
- An NTLM sign-in's 4776 and 4624, a failure's 4771 and 4625, and a 4648 and the sign-in it caused are matched on account and a few seconds.
- A record in two files counts once. It's found by machine, record number, event ID and account, with times within a second. If a copy has no record number: by machine, second, event, account, address, port and service, only between files and one for one, so two real sign-ins in the same second stay two.
- Zeek's copy of a request the controller logged itself is dropped: same account, address and port within five minutes, or within two seconds if there's no port. The Windows record is kept, because it says more.
- `DC01` and `DC01.corp.example` are one machine, unless two domains here each have a DC01.
- Files merge in an order that doesn't depend on which was opened first, so adding them one by one gives the same scores as opening them together.

- Entra ID's sign-ins are found by their request ID. The whole ID counts, because Entra's begin with the server that answered and many share their first half. Of the copies, the one that got furthest is kept, and how often MFA was turned down on the way is kept with it.
- A stop to ask for MFA is left out when the same sign-in goes through within 15 minutes, going by its correlation ID, or by account, address and app.

## Who is who

- `lgrove@CORP.EXAMPLE`, `CORP\lgrove` and `lgrove` are one account. Names of a domain are matched by the SIDs in the log, or by the first part of the DNS name when only one domain has it. Accounts in different domains, and local accounts, stay apart.
- A 4769 has an address, not a machine name. The name comes from the machine's own `HOST$` ticket requests from that address: before and after, or within ten hours on one side. Between two different machines it stays an address.

## Limits

- Largest log tried: 10 GB with 14.9 million sign-in events, in 250 seconds and about 2.5 GB of memory. Memory follows the number of sign-in events, not the file's size: roughly 170 bytes each at the peak, plus about 100 to keep the open files ready for the next one. The ceiling wasn't found.
- `winevtx` skips records it can't read without saying so. The page compares each chunk's own count with what came out and shows the difference.
- In the hour a clock repeats when daylight saving ends, a time with no zone is taken as the first of the two.
- Zeek doesn't record the pre-authentication type, so AS-REP roasting can't be seen in its logs.
- When a Zeek ticket names `HTTP/web01` and there is a machine called WEB01, it's counted as the computer's own service. If there's no such machine, it's counted as a service account. The controller's own log settles it.

## The demo

`demo/demo.csv.gz` is synthetic, written by `tools/make_demo.mjs`: nine days, about 200 people, service accounts, admins, backups, a scanner, monitoring and a printer, on Kerberos defaults as they are since Microsoft's 2026 updates. Every name is made up.
