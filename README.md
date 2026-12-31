# straylogon

**Drop in Windows Security or Entra ID sign-in logs and see who signed in to what, from where, and what let them in. The odd ones come first.**

One HTML file. Nothing to install, no server, and the page isn't allowed to use the network.

![DC01's log is open. Adding DC02's changes two leads. The five leads that look like one story open, the map shows who went where, and one machine is put in the middle](docs/demo.gif)

<sub>A made-up company with an intrusion hidden in it. The page opens on it.</sub>

## Use it

1. Open `dist/straylogon.html` in a browser.
2. Export a log: `wevtutil epl Security dc01.evtx`
3. Drop it on the page. Got another controller's log later? Drop that too.

It reads **`Security.evtx`**, **event XML, JSON lines and CSV** from Splunk or Sentinel, **Zeek**'s `kerberos.log` and `ntlm.log`, and **Entra ID** sign-ins from the portal, Graph, Sentinel or diagnostic settings. No domain controller needed. The rules that need to know what's usual want at least three days, or an older log as a baseline.

## What you get

| | |
|---|---|
| **Four columns** | source → account → domain controller → target. Width is sign-ins, colour is the score. A pale target is only what the controller was asked for; a solid one is confirmed by its own log. |
| **A map** | The attack in the middle, with a colour for each account in it, and what's ordinary small at the edge. Click a bubble to open it, drag anything, double-click a machine to see everything it dealt with. |
| **Interesting only** | On to begin with. The paths that score 40 or more and what happened around them, always with how many that is out of how many. |
| **One story, not five leads** | Leads that share a source, a stolen account, a cracked service account or a server just reached are put together in the order they happened, each with the reason it's there. Copy it out as text. |
| **What happened next** | Under every lead: where its accounts and machines turned up in the three days after, if it was odd or new, however low it scored. The quiet half of a break-in is usually there. |
| **Many logs as one** | Duplicates count once, even between Zeek and the controller's own log. Times line up in UTC, and each file you add says which leads it moved. Save it all as one file and carry on later. |
| **Reasons** | Every score shows what added up to it, and where the rule falls short. |

![The map: an unknown address sprays the domain and asks for 15 service accounts' tickets, then a workstation goes on to more than 20 servers](docs/map.png)

![Windows and Entra ID in one map: an outside network sprays and takes over cloud accounts on the left, Kerberoasting and lateral movement on the right](docs/entra.png)

<sub>Windows and Entra ID logs open together. Entra ID sits in the column where the domain controllers are.</sub>

## What it looks for

**Windows:** AS-REP roasting, Kerberoasting, RC4 where an account normally gets AES, password spraying and guessing, and whether either worked, user enumeration, first-time machines and services, quiet moves from one person's computer to the next with somebody else's account, one machine working through many accounts, one account reaching ten servers in seconds or far more in an hour than it ever does, NTLM where Kerberos is normal, an account in far more places at once than is usual for it, signing in at an hour or in a way it never does, remote desktop onto a domain controller from a machine that never did that, accounts nobody had seen, accounts that come back after weeks of quiet, service accounts used by hand or from somebody's computer, a person's account turned into a scheduled task or a service, computers that aren't in the domain, several quiet signs from one account in a day, and service tickets with no ticket-granting ticket.

**Entra ID:** spraying from one address or many, password guessing, MFA prompts turned down and then approved, device code sign-ins, one session in two places, trying other apps after being stopped, password-only protocols, accounts that come back after weeks of quiet, and first-time countries and networks.

Most compare an account with its own past. [Every rule, its points and its limits](docs/scoring.md).

It ranks leads. It doesn't give verdicts.

## What it can't tell you

- A domain controller logs that a ticket was asked for, never that it was used. Add the server's log, or the page says "use not visible in these logs". Entra ID is the same: it gives out a token, and what was done with it is in the app's own log.
- In a two-hour log everything is new, so nothing is called new.
- **A patient intruder can stay under the line.** One stolen account that only goes to servers its owner always uses looks like its owner on a borrowed desk. By itself that stays under the line. So does a first remote desktop. It takes an odd hour from a new machine, or three different kinds of sign within a day. Somebody who signs in once every other day, in office hours, isn't found.
- The rules were tuned on one real network, Los Alamos' published logs: about 10 to 13 leads a day for 14,000 machines, with 90% of its red team's paths among them. On two later weeks, when the red team did far less, it was 76%. In LMDG, a labelled Windows forest the rules had never seen, all of the leads during the attacks were the attackers, with one false one in the three quiet months after, but the network is small and its staff are scripts. Five published break-ins that no rule was written for, replayed in made-up companies, were found 36 times out of 40. Yours will differ. [What was tested, and what was missed](docs/test-results.md).

## On the command line

```sh
npx straylogon dc01.evtx dc02.evtx      # the leads, worst first, as text
```

The same rules as the page, for logs on a machine with no browser. Needs Node 20 or later.

## Privacy

Sign-in logs are full of real names. The page's content security policy blocks every request, and a test checks it. Links to a view carry no names unless you typed them into the filter, and the page tells you when that's the case.

It's the sign-in counterpart to [strayflow](https://github.com/alistair-lamb/strayflow), which does the same for packet captures.

[Using it](docs/using.md) · [How it works](docs/how-it-works.md) · Build: `npm run build`, test: `npm test` (Node 20 or later, nothing to install)

*Version 0.3.0.* MIT License. EVTX reading by [winevtx](vendor/winevtx/README.md) (MIT), diagrams by [d3](vendor/d3/LICENSE) (ISC) and [d3-sankey](vendor/d3-sankey/LICENSE) (BSD).
