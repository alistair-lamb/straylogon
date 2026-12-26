# straylogon

*Prototype, 0.1.0-rc.3.*

Drop in Windows Security logs and see who signed in to what, from where, as an animated flow map with the odd ones first. It's one HTML file. Nothing to install, no server, and the page isn't allowed to use the network.

![The demo: one address spraying passwords, then roasting service accounts](docs/screenshot.png)

It's the sign-in counterpart to [strayflow](https://github.com/alistair-lamb/strayflow), which does the same for packet captures.

## Use it

Open `dist/straylogon.html` in a browser. It starts on a made-up company with an intrusion hidden in the last two days. Then drop in your own:

- **`Security.evtx`** from domain controllers and member servers, one or many at once. Add more whenever you get them
- **Exports:** event XML, JSON lines, and CSV from Splunk or Sentinel (columns with their own names can be mapped under Settings)
- **Zeek** `kerberos.log` and `ntlm.log`

Export a log with `wevtutil epl Security dc01.evtx`. For the rules that need to know what's usual, give it at least three days, or add an older log as the baseline.

## What it shows

- **Four columns:** source machine → account → the domain controller that answered → target. Width is the number of sign-ins, colour is the score. A solid target is confirmed by its own log; a pale one is only what the controller was asked for.
- **Many logs as one:** duplicates are found and counted once, times line up in UTC (shown in UTC or local), and every file you add scores everything again and says which leads moved.
- **One file out:** save everything that's open, merged, and open it again later.
- **Page 1 is what stands out.** The rest of the pages hold everything.
- **Worth a look** ranks the leads and shows what added up to each score, why it matters, and where the rule falls short.
- **What these logs cover** says which controllers and servers you have, how much history there is, and what can't be known without more.
- **A graph** of any one account or machine, a timeline to drag or play, and a [filter](docs/using.md) that clicks write for you.

## What it looks for

AS-REP roasting, Kerberoasting, RC4 where an account normally gets AES, password spraying and user enumeration, first-time machines and services, one account suddenly reaching many servers, NTLM where Kerberos is normal, and service tickets with no ticket-granting ticket. Each compares an account with its own past. [Every rule, its points and its limits](docs/scoring.md).

It ranks leads. It doesn't give verdicts.

## What it can't tell you

- A domain controller logs that a ticket was asked for, never that it was used. Load the server's log as well, or the page says "use not visible in these logs".
- In a two-hour log everything is new, so nothing is called new.
- It hasn't been run on a real company's logs. The public samples are short attack clips with almost no ordinary traffic, so there is no false alarm rate here. [What was tested](docs/test-results.md).

## Privacy

Sign-in logs are full of real names. The page's content security policy blocks every request, and a test checks it. Links to a view carry no account or machine names unless you typed them into the filter, and the page tells you when that's the case. The accounts you list under Settings are never stored.

## Build and test

```sh
npm run build          # -> dist/straylogon.html, no npm install needed
npm test               # Node 20 or later
npm run test:browser   # needs Python, Playwright and Chrome
npm run demo           # write the demo log again
```

[How it works](docs/how-it-works.md) · MIT License · EVTX reading by [winevtx](vendor/winevtx/README.md) (MIT), diagrams by [d3](vendor/d3/LICENSE) (ISC) and [d3-sankey](vendor/d3-sankey/LICENSE) (BSD)
