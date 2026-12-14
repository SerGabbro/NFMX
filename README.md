# NFMX

**Next Firewall Management eXplorer.** A small web interface for nftables that shows the path packets take,
lets you change rules with a safety net, and explains what is being stopped and why.

- **Trials.** Changes are active for three minutes and undo themselves unless you keep them, also after a crash or a reboot.
- **No network port.** The page lives on a Unix socket, reached through an SSH tunnel.
- **See it happen.** A dot falls on the rule that decided, every rule has a counter, and **i** shows its nftables code with every word explained.
- **Tags.** Your own names for packets, by filter or put on any rule, so you need no rule to recognise traffic that is dropped anyway. Panels open one inside the other: tag, device, packets.
- **Names.** Devices shown by name, from reverse DNS or names you give, and filtered by name: `ip.host == printer`.
- **Monitor.** Logged packets with a filter in the style of Wireshark: `ip.src == 192.0.2.7 and not policy.drop`.
- **Lock-out protection.** SSH rescue, ready-made rules you can restore with one click, and warnings before dangerous changes.
- **Analysis.** Rules that never match, ports open to the internet, rules suggested from what is listening, a packet tester.
- **Works beside others.** Its own table, `inet nfmx`. It never flushes the ruleset and never touches Docker's rules.

## Is it for me?

It is for one Linux machine: a home server, a Raspberry Pi, a small VPS. It is not a router distribution, it has no NAT,
VPN or traffic shaping, and it does not separate containers that share a bridge (that traffic never reaches the firewall).
Try it first on a machine you can reach with a keyboard and a screen.

## Requirements

Linux with systemd, nftables (libnftables), PAM, glibc and Python 3.11 or newer. No Python packages.
Developed and used on Debian 13 (Raspberry Pi 5). Other distributions are untested.

## Install

    sudo ./install.sh              # install or update; on a first install the firewall stays off
    ssh -N -L 8899:/run/nfmx-web.sock user@machine

Open <http://localhost:8899> and sign in with an administrator account of that machine. The Help page documents everything.
Before an update, the installer checks your saved rules with the new version and stops if nftables refuses them.

    sudo nfmx-off                  # emergency switch: off, also after a restart
    sudo ./install.sh uninstall    # removes rules, services and data

## How it is built

| Part | Runs as | Does |
| --- | --- | --- |
| `daemon.py`, `firewall.py`, `auth.py`, `store.py`, `packetlog.py` | root with two capabilities and a system call filter | table, trials, sign-in, sessions, packet log |
| `pamcheck.py` | root, one process per sign-in | checks a password through PAM |
| `web.py` | own user, no network, no capabilities | static files and a relay on a Unix socket |
| `model.py`, `analysis.py`, `query.py` | no privileges needed | rules and nftables generation, tester and analysis, monitor filter |
| `system.py`, `machine.py` | | libnftables, netlink and the C library; no external commands |
| `static/` | the browser | plain JavaScript modules, no build step, nothing loaded from elsewhere |

`examples/` has starting points. Read a configuration before you try it. The design decisions and the known limits are in
[SECURITY.md](SECURITY.md).

## Tests

No root needed: everything runs in throwaway namespaces, with real nftables and PAM and the privileges of the real service.

    NFMX_FRESH_SECONDS=240 NFMX_IDLE_SECONDS=90 unshare -rnmpf --mount-proc bash tests/net.sh python3 -I tests/e2e.py
    unshare -rnmpf --mount-proc bash tests/net.sh bash tests/crash.sh
    node tests/page.mjs            # Node 22.7 or newer

## License

GNU General Public License, version 3 or later. See [LICENSE](LICENSE).

## Thanks

The look was reviewed with [unslop](https://github.com/heydamir/unslop) by Damir Sokolovsky.

The code has not been audited by an independent expert.
