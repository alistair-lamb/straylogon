# straylogon

**Drop in Windows Security logs and see who signed in to what, from where, through which domain controller. The odd ones come first.**

One HTML file. Nothing to install, no server, and the page isn't allowed to use the network.

![DC01's log is open. Adding DC02's changes two leads. The Kerberoasting lead opens, the map shows who went where, and one machine is put in the middle](docs/demo.gif)

<sub>A made-up company with an intrusion hidden in it. The page opens on it.</sub>

## Use it

1. Open `dist/straylogon.html` in a browser.
2. Export a log: `wevtutil epl Security dc01.evtx`
3. Drop it on the page. Got another controller's log later? Drop that too.

It reads **`Security.evtx`**, **event XML, JSON lines and CSV** from Splunk or Sentinel, and **Zeek**'s `kerberos.log` and `ntlm.log`. The rules that need to know what's usual want at least three days, or an older log as a baseline.

## What you get

| | |
|---|---|
| **Four columns** | source → account → domain controller → target. Width is sign-ins, colour is the score. A pale target is only what the controller was asked for; a solid one is confirmed by its own log. |
| **A map** | The attack in the middle, with a colour for each account in it, and what's ordinary small at the edge. Click a bubble to open it, drag anything, double-click a machine to see everything it dealt with. |
| **Interesting only** | On to begin with. The paths that score 40 or more and what happened around them, always with how many that is out of how many. |
| **Many logs as one** | Duplicates count once, even between Zeek and the controller's own log. Times line up in UTC, and each file you add says which leads it moved. Save it all as one file and carry on later. |
| **Reasons** | Every score shows what added up to it, and where the rule falls short. |

![The map: an unknown address sprays the domain and asks for 15 service accounts' tickets, then a workstation goes on to more than 20 servers](docs/map.png)

## What it looks for

AS-REP roasting, Kerberoasting, RC4 where an account normally gets AES, password spraying, user enumeration, first-time machines and services, one account suddenly reaching many servers, NTLM where Kerberos is normal, and service tickets with no ticket-granting ticket. Most compare an account with its own past. [Every rule, its points and its limits](docs/scoring.md).

It ranks leads. It doesn't give verdicts.

## What it can't tell you

- A domain controller logs that a ticket was asked for, never that it was used. Add the server's log, or the page says "use not visible in these logs".
- In a two-hour log everything is new, so nothing is called new.
- It hasn't been run on a real company's logs, so there is no false alarm rate here. [What was tested](docs/test-results.md).

## Privacy

Sign-in logs are full of real names. The page's content security policy blocks every request, and a test checks it. Links to a view carry no names unless you typed them into the filter, and the page tells you when that's the case.

It's the sign-in counterpart to [strayflow](https://github.com/alistair-lamb/strayflow), which does the same for packet captures.

[Using it](docs/using.md) · [How it works](docs/how-it-works.md) · Build: `npm run build`, test: `npm test` (Node 20 or later, nothing to install)

*Prototype, 0.1.0-rc.5.* MIT License. EVTX reading by [winevtx](vendor/winevtx/README.md) (MIT), diagrams by [d3](vendor/d3/LICENSE) (ISC) and [d3-sankey](vendor/d3-sankey/LICENSE) (BSD).
