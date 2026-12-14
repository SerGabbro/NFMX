# Security

## Reporting a problem

Please do not open a public issue for a vulnerability. Use GitHub's private vulnerability reporting on this repository and
include the steps to reproduce it. There is no bounty.

## What NFMX protects against

| Attacker | What stops them |
| --- | --- |
| Someone on the network | No listening port. SSH comes first, then a system password and the admin group. |
| A local user without admin rights | The page socket belongs to root and the admin group (0660). The daemon socket sits in a directory only the web process can enter. |
| Another website in the same browser | `Host` and `Origin` checks, the session token in a header and never in a cookie, a strict Content Security Policy with Trusted Types. |
| A hostile configuration file | Every field is parsed and written again from its parsed value. Free text, such as rule names, never reaches nftables. |
| A compromised web process | No network, no capabilities, its own user. Without a session the daemon refuses everything but signing in. |
| Guessing passwords | At least two seconds per failure, and growing pauses after every five failures. |
| A mistake by the administrator | Trials that undo themselves, SSH rescue, ready-made rules, warnings before a trial, 50 past versions. |

## The daemon

It must be root to change the firewall, so it is limited in every other way: two capabilities (`CAP_NET_ADMIN`, `CAP_AUDIT_WRITE`; where
nobody may read `/etc/shadow`, as on Fedora, also `CAP_DAC_READ_SEARCH`), a system call filter, no new privileges, a read-only system, no
access to home directories, devices or kernel settings. It does not have `CAP_SYS_PTRACE`: programs are named from their control group,
not by looking inside their processes. It runs no external commands, apart from `pamcheck.py` in a process of its own.

## Known limits

- **A password passes through the web process** when you sign in. Whoever controls that process can read it, and can use your session while it lasts.
- **The password is the system password**, usually valid for `sudo` too. There is no second factor in the page. Use SSH keys.
- **SSH rescue is there by default.** It lets every private address try SSH, on any interface that does not belong to containers, also when the
  admin zone is narrower. It never bypasses SSH authentication. Turn it off or delete it when you are sure of your admin zone.
- **Ready-made rules can be deleted**, Admin access and SSH rescue included. Analysis warns before a trial, and the trial undoes itself, but a
  rule you keep is kept: check from a new SSH session before you press Keep.
- **Reverse DNS sends the addresses in the log to your DNS server**, to ask their names. Turn it off in Settings, Names. A name from the DNS
  can be chosen by whoever controls that DNS answer: names only label packets, they never decide one.
- **Containers on the same bridge are not separated**, unless `br_netfilter` is loaded.
- **Forwarded and outgoing traffic is allowed when no rule matches.** Only traffic to the machine is dropped by default.
- **libnftables runs inside the daemon.** If it crashes, the rules stay in the kernel and systemd starts the daemon again.
- **At boot the network waits for the rules, at most 20 seconds.** After that it starts anyway, so that a fault cannot cut the machine off.
- **If both copies of the saved rules are damaged**, only the ready-made rules load. On a machine where no private network is found, the admin
  zone is then every address.
- **Another root program can change the table.** A removed table is loaded again within about 15 seconds; other changes are only reported.
- **Logged packets contain addresses** of the people who use your network. They are kept for 14 days at most, in a file only root can read.
- Not audited by an independent expert.
