# How the score works

[← README](../README.md)

The score adds up the tags on one path (one source, one account, one service) and stops at 100. 60 and up is high, 40 and up is medium. No rule scores high on its own. Tags are worked out over the whole log, so filtering doesn't change them.

**It ranks leads. It doesn't give verdicts.**

| Tag | Points | What it means | Where it falls short |
|---|---|---|---|
| `asrep-roast` | 40 | The account signed in without proving it knows its password first (pre-authentication type 0). Anyone can ask for such an account's ticket and crack its password offline. | Accounts with pre-authentication switched off do this every time they sign in. List the ones you know under Settings. When the same account does it from the same place on four or more days, it only gets no-preauth. |
| `no-preauth` | 10 | Pre-authentication is switched off for this account, and it signs in this way from here regularly. It can still be AS-REP roasted, so it's worth fixing. | An attacker who asks from the same machine on four or more days would look the same. |
| `kerberoast` | 45 | One account asked for tickets to many service accounts in a few minutes. Each ticket can be cracked offline for that service account's password. | Needs 3 service accounts with RC4, or 6 with any encryption, within five minutes. Slow or picky roasting stays under that. A routine that does it on three or more days isn't tagged. Tickets for computer accounts don't count, because their passwords can't be cracked. |
| `roast-rc4` | 15 | The ticket came encrypted with RC4, which is much quicker to crack than AES. | Some old service accounts have no AES keys and always get RC4. |
| `rc4-change` | 30 | This account's tickets are normally AES, and this one was RC4. Roasting tools ask for RC4 on purpose. On domain controllers with Microsoft's 2026 updates, AES is the default, so RC4 means more. | Needs at least 10 earlier tickets for the service (5 sign-ins for a user), 95% of them AES. The event shows the ticket the service got, not why. |
| `rc4-rare` | 15 | Almost every ticket in this log is AES. There isn't enough history for this service to say what it normally gets. | An old service that's rarely used looks the same. |
| `spray` | 45 | One source failed to sign in to many different accounts that exist. Trying one password on everyone avoids locking anyone out. | Needs 10 accounts in half an hour, or 5 in ten seconds, and at least half of the accounts active from that source failing. Slower spraying, or spraying from many addresses, stays under that. A broken app or an expired password on a shared machine can look similar. |
| `user-enum` | 45 | One source tried many account names that don't exist. That's guessing at usernames. | Needs 10 names in half an hour, or 5 failures in ten seconds. A script with an old staff list looks the same. |
| `spray-hit` | 30 | An account that had never signed in from this source did so while it was spraying passwords or trying names. One of the guesses may have worked. | If the log starts just before the guessing, someone's ordinary sign-in from there can look new. |
| `guessing` | 40 | Many wrong passwords for one account in a few minutes. | Needs 10 failures in ten minutes, at least 3 of them wrong passwords and the rest lockouts. An old password saved in a service, a phone or a mail app looks the same, so it only adds 20 points when all of it comes from machines the account normally uses, and isn't tagged when it happens on three or more days. Slower guessing stays under that. |
| `guessing-hit` | 30 | The account signed in within an hour of those wrong passwords, from the same source, which it had never signed in from before. | In a short log, someone who forgot their password and then remembered it can look the same. |
| `new-machine` | 15 | The account had never signed in from here before. | People do get new laptops. Only judged after three days of history, for accounts seen on three earlier days. For an address with no machine name, only a new network counts, since addresses move: the /24, or in Entra ID's log the network's owner (its ASN). An account that's on a new machine every other day isn't tagged. |
| `many-accounts` | 30 | Five or more accounts that normally sign in elsewhere used this machine for the first time within a day. Someone working through stolen passwords does that from one place. | A new terminal server or a shared computer in a new office looks the same. Only judged after three days of history, and not when more accounts than that had used the machine before. It adds 10 when the log has hardly seen the machine, unless it's 20 accounts or more. |
| `new-service` | 10 | The account had never asked for this server or service before. | Only judged after three days of history, for accounts seen on three earlier days. A new project looks the same. An account that does it every other day isn't tagged, unless it's also new to the machine it came from. |
| `fan-out` | 30 | Many different servers in one hour, at least three times this account's or machine's busiest hour on earlier days. | Admins do this on patch day. Without three days of history it takes 20 servers and only adds 20 points. It adds 15 when the account had used most of those servers before. Domain controllers, and servers most machines talk to, don't count. |
| `sweep` | 40 | One account reached 10 or more servers in ten seconds. Tools that map a network, such as BloodHound, do that. People don't. | Scanners, monitoring and software deployment do it too, so it isn't tagged when the account does it on three or more days. With three days of history, at least half of the servers have to be new to the account. A short log can't tell. It replaces the fan-out tag, so the same burst doesn't count twice. |
| `ntlm-switch` | 25 | This pair normally signs in with Kerberos. A stolen password hash only works with NTLM (pass the hash). | Connecting by IP address instead of by name also falls back to NTLM. Where more than one in fifty pairs go back and forth, it only adds 10. A domain controller's 4776 names the workstation, not the server. |
| `no-tgt` | 15 | No ticket-granting ticket for this account from this machine in the ten hours before. A forged one (a golden ticket) never shows up in the log. | Another domain controller may have issued it. Not judged in the first ten hours of the log, with fewer than ten accounts to compare, or when more than one in ten sign-ins lack one, which means a controller's log is missing. |
| `privileged` | 5 | Signed in with administrator rights (4672). Context, not an alarm. | Only seen in the log of the server that was signed in to. |
| `explicit-creds` | 5 | Someone typed or stored this account's password to use it from another session (4648). Context, not an alarm. | Logged on the machine it was done from, so it needs that machine's log. |
| `delegation` | 5 | A service asked for this ticket on the user's behalf (constrained delegation). Context, not an alarm. | Unconstrained delegation leaves nothing in this field. |
| `spray-wide` | 45 | Many accounts failed through one network and one app in half an hour, each from a different address. Spraying tools rotate addresses so that no single one stands out. | Needs 10 accounts and 5 addresses in half an hour, half of the accounts seen there failing, and the network's number (ASN) in the export. A spray spread over several networks, or slower, stays under that. |
| `mfa-push` | 45 | The password was right and somebody kept asking for MFA. That's how an attacker with a stolen password wears someone down (MFA fatigue). | Needs 5 in half an hour. The portal's export has one record a sign-in, so prompts repeated inside one count once there. Someone mistyping a code looks the same. |
| `mfa-push-hit` | 30 | The account signed in within an hour of turning those prompts down. One may have been approved. | It can also be the person themselves, once they got it right. |
| `mfa-probe` | 40 | One source with the right password was stopped, then tried other apps. Attackers look for an app that policy forgot. | Needs 3 different apps in half an hour with none let in. A new phone or a new policy can do this to an ordinary person. |
| `device-code` | 40 | Someone typed a code to sign in another device. Attackers send people such a code, and the sign-in it gives them has already passed MFA. | Command line tools and meeting-room screens use this too. When the same account does it from the same place on four or more days, it only gets device-code-usual. |
| `device-code-usual` | 10 | This account signs in with a device code from here regularly. | An attacker who came back on four or more days would look the same. |
| `session-moved` | 45 | The same session was used from two networks. When the operating system changed as well, a stolen token or cookie is the likely reason. | Going back and forth between networks on one system scores only 20, because VPNs and phones do it, and nothing once the same person has done it on three days. Needs session IDs, which older exports don't have. |
| `password-only` | 15 | The app sent the password straight to Entra ID (ROPC) or used an old mail protocol. Neither can show an MFA prompt. | Old scanners, scripts and mail apps do this. Not tagged once the same account has done it from the same place on more than three days. |
| `new-country` | 20 | The account had never signed in from this country before. | People travel and VPNs move them. Only judged after three days of history, for accounts seen on three earlier days. |
| `entra-risk` | 40 | Microsoft's own risk score for this sign-in was high (40 points) or medium (20). | Only in the logs of tenants with a P2 licence. Low is ignored. |

## RC4 since 2026

Microsoft's April 2026 update made AES the default on domain controllers, and July's removed the way back ([KB5073381](https://support.microsoft.com/kb/5073381)). On a patched domain an RC4 ticket means someone allowed RC4 for that account. Older logs are full of it. So RC4 alone scores nothing here: it counts when a service that normally gets AES gets RC4, when nearly everything else in the log is AES, or when it comes with roasting.

## Failure codes

| Kind | Kerberos (4768, 4771) | Sign-in and NTLM (4625, 4776) |
|---|---|---|
| Wrong password | 0x18 | 0xC000006A, 0xC000006D |
| No such account | 0x6 | 0xC0000064 |
| Exists, but blocked | 0x12, 0x17 | 0xC0000072, 0xC0000234, 0xC0000071, 0xC0000193 and others |

Wrong passwords and blocked accounts count toward spraying, since those accounts exist. Unknown names count toward enumeration.
