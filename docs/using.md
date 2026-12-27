# Using it

[← README](../README.md)

## The filter

Different fields must all match. Repeating a field, or a comma between values, means either value. Put `!` in front to exclude. Clicking a source, account, controller or target writes it here; ↶ (or the browser's Back) undoes the last change.

| Field | Matches | Examples |
|---|---|---|
| `user` | an account, by any of its names | `user:lgrove` `user:CORP\lgrove` `user:lgrove@corp.example` `user:svc_*` |
| `src` | the machine or address it came from: exact, CIDR, glob, or a prefix ending in a dot | `src:WS-104` `src:10.20.0.0/16` |
| `dc` | the domain controller that answered, or `none` when its log isn't here | `dc:DC01` `!dc:DC02` `dc:none` |
| `svc` | the target: the service account or server asked for | `svc:FILE01,FILE02` `svc:krbtgt` |
| `event` | event ID | `event:4769` `event:4771,4625` |
| `enc` | ticket encryption | `enc:rc4` `enc:aes256` `enc:0x17` |
| `logon` | sign-in type | `logon:rdp` `logon:network` `logon:3` |
| `status` | `ok`, `fail`, why it failed (`password`, `nouser`, `blocked`, and for Entra ID `mfa`, `policy`), or a code | `status:fail` `status:0x18` |
| `auth` | `kerberos`, `ntlm` or `entra` | `auth:ntlm` |
| `app` | the app used, for Entra ID | `app:"Azure Portal"` |
| `country` | where the address is, for Entra ID | `country:US` |
| `log` | the machine whose log it came from | `log:DC01` |
| `tag` | what a rule said | `tag:kerberoast` `!tag:privileged` |
| `score` `signins` `failures` | tests on a whole path (one source, account and service) | `score>=60` `score:high` `signins>100` |
| `time` | the time window; dragging on the timeline writes it | `time:03:04:01Z-03:09:01Z` `time:19:04-19:09-08:00` |

A bare word searches every account, machine and service name. `user:lgrove` means the log's main domain's lgrove; an lgrove in another domain shows as `EU\lgrove`, and `user:*\lgrove` finds both.

## Several logs

Open or drop as many files as you like, together or one at a time. Dropping files on a log that's open **adds** them. **Start over**, in the list of files, goes back to the demo. Click the file name at the top left for that list.

Each time you add or remove one, everything is scored again, because "first time on this machine" may stop being true once another controller's log is in. **What changed** lists the leads that are new, higher, lower or gone. Your filter, time window and open lead stay.

- **Duplicates count once.** The same event in an EVTX file and a Splunk export is one sign-in, even if the export rounded the time, shortened the machine's name or dropped the record number.
- **Zeek beside a controller's own log** counts once too. Requests are matched on account, address and port, the controller goes by its name, and `MSSQLSvc/sql01` is counted as the account behind it once the two logs have shown which that is. If Zeek is all there is for one controller and Windows for the other, the page may not be able to tell. It lists the pairs that look alike under "What these logs cover", and **Count each pair as one** joins them.
- **Times with no zone.** The page asks which zone they were written in. If some of the records are also in a file whose times are known, it works the zone out and suggests it.
- **Clocks that disagree.** When a server and a controller both logged the same sign-ins, the gap between their clocks is shown under "What these logs cover". No time is changed.
- **Save as one file** (in the list of files, or under Export) writes everything that's open as JSON lines, in UTC, with Windows' own field names. Open it here again and carry on adding, or load it into Splunk. It holds real names. It isn't evidence: it has only the events and fields this page reads, so keep the originals.

## Entra ID

In the Entra admin center: **Monitoring & health**, **Sign-in logs**, set the dates, **Download**, **JSON**. Take all four: interactive, non-interactive, application and managed identity. Stolen tokens mostly show in the non-interactive one. Exports from Graph, Sentinel (JSON or CSV) and diagnostic settings work too.

- **It goes in the same picture.** Source, account, *Entra ID*, and the app or API asked for. With a controller's log open too, Entra ID sits beside DC01.
- **Rules follow the log.** The Kerberos rules never look at Entra's sign-ins, and the token rules never look at Windows'. Each has its own history, so a month of one doesn't make a day of the other look like a baseline.
- **People are joined when it's certain:** `ana@corp.example` and CORP's ana are one when the Windows domain is called exactly `corp.example`. Otherwise the page counts how many names match and offers to join them. You can also write `@corp.com=CORP` under Settings.
- **Machines are joined by device name.** Some exports blank those out, and then every source is an address. An outside address is never given an inside machine's name.
- **One sign-in, one count.** Entra writes a sign-in again each time it gets further. It's counted once, as it ended. One that stopped at MFA and went no further counts as failed: the password was right.
- **Managed identities** are hidden with the machinery.

## The controller column, and the target

The third column is the domain controller that answered: the one whose log has the ticket or the NTLM check. With only a server's log open it says "not in these logs".

The last column is what the controller was asked for. A **solid** block means the target's own log shows the sign-in too. A **pale** one means only the controller says so. A ticket for a service account always stays pale, because it doesn't name a machine.

The score belongs to the source, account and target, so splitting a path over two controllers doesn't change it.

## Interesting only

On to begin with, in the Sankey, the map and the timeline. It keeps every path that scores 40 or more, and whatever the same account or machine did in the ten minutes around what gave it that score, and the first steps of [what happened next](#what-happened-next), drawn faintly. The top line says how many sign-ins that is out of how many.

It steps aside when your filter asks for something by name, so `user:lgrove` shows all of lgrove. `!user:lgrove`, `dc:` and `log:` leave it on. When nothing in a log scores 40, everything is shown and the page says so.

## Stories

Under **Worth a look**, leads that look like one person's work are one card, in the order they happened. Click it to see every step, and why each one is in it. Two leads scoring 40 or more, at most seven days apart, go together when the later one:

- comes from **the same source**, unless five or more others use that machine as a matter of course
- is by **the same account**, unless it's one that's used from five or more machines; or by one that had just been got into or whose password had just been found
- is by **a service account whose ticket had just been taken**
- comes from **a server that had just been reached**, within two days and by an account that doesn't normally work from there (never a domain controller, which everyone reaches)
- comes from **the same network** (a /24 or /64), in Entra ID

It's a way to read the leads, not another finding. A story has the score of its worst lead and adds nothing to any of them. Two people behind one address can still end up in one story, which is why each step shows its reason. When a story passes 30 leads, only its stronger links are kept. An account that was only aimed at, and didn't open, ties nothing together.

**Show only these sources** writes them into the filter. **Copy as text** gives you the steps for a ticket, with the real names in it.

## What happened next

An intruder's first moves are loud and the later ones often aren't: an administrator's account on a path it takes every day scores next to nothing. So under every lead and story is a list of where its accounts and machines turned up in the three days after, if it was odd or hadn't been seen before.

- It starts from the lead's **source**, its **accounts** (after a password spray, only the ones that got in), any account **whose ticket was taken**, and the **machines it reached**, unless it reached more than five.
- It goes on from a step only if the step was odd as well as new, and at most three steps deep. A machine that many people share is followed only for the lead's own account.
- Each row says why it's there: *DC02 had been reached from WS08*. The eight oddest come first, in the order they happened, and the rest are behind a link.
- Click a row to open it, and **Back to the story** to carry on with the list. If your filter leaves that step out, the filter moves to it, and going back puts it back.

**It isn't a finding and it changes no score.** Some of it will be ordinary work by people who share a machine or an account with the lead, and the more people do, the more of it will be.

## The map

**Map** at the top draws machines and services, with an arrow from each to whatever was signed in to from it. It holds the 150 that matter most, worst first, and says how many are left out.

| Picture | What it is |
|---|---|
| Screen | workstation |
| Rack | server |
| Shield | domain controller |
| Cog | service account |
| Globe | an address with no known name |
| Cloud | an app or API behind Entra ID; with a tick, Entra ID itself |
| Triangle | the domain itself: ticket-granting requests |
| Question mark | an NTLM check that doesn't name the server |

No sign-in log says which machines are servers. A machine that four or more people sign in to is taken for one, so a quiet server can show up as a workstation. It's only the picture; no score uses it.

- **Colour is the account.** Up to six accounts that scored 40 or more have a colour each, the same in every picture, with the names at the top right. Everyone else shares a line. Thick means 40 or more, glowing means 60 or more.
- **The middle is what matters.** What only happened around it is small and grey, at the edge.
- **A bubble with a number** is five or more alike things reached from the same place by the same account. Click it to open it, **Fold groups** to put it back. Anything that also matters elsewhere stays out of the bubble.
- **Hover** to fade everything else. Click for details. **Drag** to move something; it stays there until you press **Reset**.
- **Double-click** a machine, or press a Graph button, to put it in the middle with everything it dealt with, ordinary or not: where people came from on the left, what was reached on the right. An account can go in the middle too. The path at the top left, and `Backspace`, go back.

It follows the same filter, switches and timeline. Nothing moves while the time window does, and the same log always gives the same map.

Every sign-in goes through a domain controller, so on the map they'd be the middle of everything. They're off until you press **Controllers**.

## What's hidden, and how to see it

- **Machinery:** computer accounts talking to domain controllers (or to servers most machines talk to), SYSTEM, DWM and UMFD sessions, and service sign-ins.
- **Ticket-granting tickets (4768):** drawn, every band would run to `krbtgt`. They count for the rules either way, and failed ones are always drawn.

The two buttons at the top show them. A path that scores 40 or more is never hidden, and naming something hidden in the filter shows it.

## A baseline

"First time" and "suddenly" need to know what's usual. The rules start judging that three days into a log. **Add a baseline** reads an older log first, learns from everything before the log on screen, and draws none of it. An added file is part of what you're looking at; a baseline only teaches the rules.

## Settings

- **Accounts expected to sign in without pre-authentication.** Kept until you close the page, never stored.
- **Two names for one thing.** One per line. `mssqlsvc/SQL01=svc_sql01`: a name Zeek uses, and the account it stands for. `@corp.com=CORP`: Entra ID's name for a domain, and Windows'. Kept until you close the page.
- **Your field names.** For exports with their own column names: `user=acct_name`, one per line. Remembered in this browser.

## Links

**Copy link** gives an address that opens this view on the same log. It holds the filter, the time window as seconds from the start, the page and the settings, all after the `#`, which browsers never send. A name you clicked is written as its number in this log's own list. A name you typed goes in as typed, and the page says so. Opened on another log, the link waits or asks first.

## Keys

`/` filter · `Esc` let go · `←` `→` turn pages · `Space` play · `Shift`-click pick several · `Backspace` back to what was in the middle before
