# Using it

[← README](../README.md)

## The filter

Different fields must all match. Repeating a field, or a comma between values, means either value. Put `!` in front to exclude. Clicking a source, account or service writes it here; ↶ (or the browser's Back) undoes the last change.

| Field | Matches | Examples |
|---|---|---|
| `user` | an account, by any of its names | `user:lgrove` `user:CORP\lgrove` `user:lgrove@corp.example` `user:svc_*` |
| `src` | the machine or address it came from: exact, CIDR, glob, or a prefix ending in a dot | `src:WS-104` `src:10.20.0.0/16` |
| `svc` | the service account or server asked for | `svc:FILE01,FILE02` `svc:krbtgt` |
| `event` | event ID | `event:4769` `event:4771,4625` |
| `enc` | ticket encryption | `enc:rc4` `enc:aes256` `enc:0x17` |
| `logon` | sign-in type | `logon:rdp` `logon:network` `logon:3` |
| `status` | `ok`, `fail`, why it failed (`password`, `nouser`, `blocked`), or a code | `status:fail` `status:0x18` |
| `auth` | `kerberos` or `ntlm` | `auth:ntlm` |
| `log` | the machine whose log it came from | `log:DC01` |
| `tag` | what a rule said | `tag:kerberoast` `!tag:privileged` |
| `score` `signins` `failures` | tests on a whole path (one source, account and service) | `score>=60` `score:high` `signins>100` |
| `time` | the time window; dragging on the timeline writes it | `time:03:04:01Z-03:09:01Z` `time:19:04-19:09-08:00` |

A bare word searches every account, machine and service name. `user:lgrove` means the log's main domain's lgrove; an lgrove in another domain shows as `EU\lgrove`, and `user:*\lgrove` finds both.

## What's hidden, and how to see it

- **Machinery:** computer accounts talking to domain controllers (or to servers most machines talk to), SYSTEM, DWM and UMFD sessions, and service sign-ins.
- **Ticket-granting tickets (4768):** drawn, every band would run to `krbtgt`. They count for the rules either way, and failed ones are always drawn.

The two buttons at the top show them. A path that scores 40 or more is never hidden, and naming something hidden in the filter shows it.

## A baseline

"First time" and "suddenly" need to know what's usual. The rules start judging that three days into a log. **Add a baseline** reads an older log first, learns from everything before the log on screen, and draws none of it.

## Settings

- **Accounts expected to sign in without pre-authentication.** Kept until you close the page, never stored.
- **Your field names.** For exports with their own column names: `user=acct_name`, one per line. Remembered in this browser.

## Links

**Copy link** gives an address that opens this view on the same log. It holds the filter, the time window as seconds from the start, the page and the settings, all after the `#`, which browsers never send. A name you clicked is written as its number in this log's own list. A name you typed goes in as typed, and the page says so. Opened on another log, the link waits or asks first.

## Keys

`/` filter · `Esc` let go · `←` `→` turn pages · `Space` play · `Shift`-click pick several · `Backspace` step back in the graph
