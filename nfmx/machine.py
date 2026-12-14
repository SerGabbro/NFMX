# SPDX-License-Identifier: GPL-3.0-or-later
"""What this machine looks like: networks, listening programs, every rule in the kernel."""
import contextlib
import ipaddress
import re
import threading
import time

from . import model, system
from .analysis import in_group, in_ports
from .query import HOST


def starter():
    """A neutral first configuration: detected network card and network, no rules."""
    devs, local = system.default_devices(), []
    for dev, ip, prefix in system.addresses():
        net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
        if dev in devs and net.version == 4 and net.is_private and net.prefixlen != 32:
            local.append(str(net))
    ports = sorted({str(l["port"]) for l in listeners() if l["process"].startswith("ssh") and l["proto"] == "tcp"}) or ["22"]
    zones = {"admin": local or ["0.0.0.0/0", "::/0"]}     # a machine without a private network: no lock-out
    if local:
        zones["lan"] = local + ["fe80::/10", "fd00::/8"]
    zones["private"] = ["10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"]
    return model.normalize({"interfaces": {"uplink": devs or ["e*", "w*"], "containers": ["br-*", "docker0", "podman*", "cni*"]},
                            "zones": zones, "admin_ports": ports, "rules": model.starter_rules()})


_names, _names_lock = {}, threading.Lock()


def resolve(name):
    """Current addresses of a domain, through the system resolver, remembered for a minute."""
    if not HOST.fullmatch(name):
        return []
    with _names_lock:
        hit = _names.get(name)
        if hit and hit[0] > time.monotonic():
            return hit[1]
    found = system.lookup(name)
    with _names_lock:
        if len(_names) > 200:
            _names.clear()
        _names[name] = (time.monotonic() + 60, found)
    return found


def all_rules():
    """Every chain of every table in the kernel, read only (iptables-nft chains included)."""
    r = system.nft("list ruleset", system.NUMERIC_PRIO)
    if r.returncode:
        raise model.Invalid("Cannot read the rules: " + r.stderr.strip()[:200])
    chains, table, cur, depth = [], None, None, 0
    for line in r.stdout.splitlines():
        t = line.strip()
        if not t or t.startswith("#"):
            continue
        if table is None:
            m = re.fullmatch(r"table (\S+) (\S+) \{(?:\s*#.*)?", t)
            table = (m[1], m[2]) if m else None
        elif cur is None and depth == 0:
            m = re.fullmatch(r"chain (\S+) \{(?:\s*#.*)?", t)
            if m:
                cur = {"family": table[0], "table": table[1], "name": m[1], "hook": None, "prio": 0, "policy": "", "rules": []}
            elif t == "}":
                table = None
            elif t.endswith("{"):      # sets, maps, flowtables: skipped
                depth = 1
        elif cur is not None:
            m = re.match(r"type (\S+) hook (\S+)(?: devices? .*?)? priority (-?\d+);(?: policy (\w+);)?", t)
            if m:
                cur.update(type=m[1], hook=m[2], prio=int(m[3]), policy=m[4] or "")
            elif t == "}":
                chains.append(cur)
                cur = None
            else:
                cur["rules"].append(t)
        else:
            depth += t.endswith("{") - t.startswith("}")
    legacy = []
    for p in ("ip_tables_names", "ip6_tables_names"):   # old-style iptables, invisible to nft
        with contextlib.suppress(OSError):
            with open("/proc/net/" + p) as f:
                legacy += f.read().split()
    return {"chains": chains, "legacy": sorted(set(legacy))}


def listeners():
    found, published = {}, system.published()
    for proto, ip, port, both, name in system.listening():
        if ip.is_loopback or ip.is_link_local or (proto == "udp" and port >= 32768):
            continue
        mapped = getattr(ip, "ipv4_mapped", None)
        e = found.setdefault((proto, port), {"proto": proto, "port": port, "process": "?", "v4": False, "v6": False})
        e["v4"] |= ip.version == 4 or both or mapped is not None
        e["v6"] |= ip.version == 6 and mapped is None
        if name != "?":
            e["process"] = name
        target = published.get((proto, port))
        if target and target[0].version == 4:
            e["process"] = "container"
            e["container"] = {"ip": str(target[0]), "port": target[1], "dev": system.route_device(target[0])}
    for (proto, port), e in found.items():       # the kernel may name only TCP: the twin port is the same program
        twin = found.get(("tcp" if proto == "udp" else "udp", port))
        if e["process"] == "?" and twin:
            e["process"] = twin["process"]
    return sorted(found.values(), key=lambda x: (x["port"], x["proto"]))


def host_addrs(rs):
    """This machine's IPv4 and public IPv6 address on the uplink (placeholders if missing)."""
    v4, v6 = "192.0.2.1", "2001:db8::1"
    for dev, ip, _ in system.addresses():
        if in_group(rs, "uplink", dev):
            if ip.version == 4:
                v4 = str(ip)
            elif not str(ip).startswith("fd"):
                v6 = str(ip)
    return v4, v6


def admin_peers(ports):
    """[address, local port] of everyone connected to an admin port now."""
    return sorted({(str(ip), port) for port, ip in system.tcp_peers() if in_ports(port, ports) and not ip.is_loopback})
