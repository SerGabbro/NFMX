# SPDX-License-Identifier: GPL-3.0-or-later
"""What the rules do: packet tester, exposure, suggestions, problems."""
import ipaddress

from .model import (families, expand, admin_rule, rescue_ports, CHAINS, IF_RE, NAME_RE, PRESETS, PROTOS, RESCUE_NETS, RESCUE_NOT, SSH_PRESETS, Invalid, choice)


def in_ports(port, specs):
    if not specs:
        return True
    for s in specs:
        a, _, b = s.partition("-")
        if int(a) <= port <= int(b or a):
            return True
    return False


def in_group(rs, group, dev):
    """dev is a device name or a group name."""
    return dev == group or any(dev.startswith(p[:-1]) if p.endswith("*") else dev == p for p in rs["interfaces"][group])


def rescues(rs, p):
    """True if the rescue rule accepts this packet (see clean_packet)."""
    devs = [p["iif"], *rs["interfaces"].get(p["iif"], [])]
    src = ipaddress.ip_address(p["src"])
    return (p["proto"] == "tcp" and in_ports(p["dport"], rescue_ports(rs))
            and not any(d.startswith(n[:-1]) for d in devs for n in RESCUE_NOT)
            and any(src in ipaddress.ip_network(n) for n in RESCUE_NETS[src.version]))


def _why_not(rs, r, p):
    if r["iif"] != "any" and not in_group(rs, r["iif"], p["iif"]):
        return "arrives on another interface"
    if r["oif"] != "any" and not in_group(rs, r["oif"], p["oif"]):
        return "leaves through another interface"
    if r["published"] and not p["published"]:
        return "not a redirected port"
    if r["proto"] != "any" and p["proto"] not in PROTOS[r["proto"]]:
        return "different protocol"
    if not in_ports(p["dport"], r["dports"]):
        return "different port"
    if not in_ports(p["sport"], r["sports"]):
        return "different source port"
    src, dst = ipaddress.ip_address(p["src"]), ipaddress.ip_address(p["dst"])
    fams = families(rs, r)
    if src.version not in fams:
        return f"does not cover IPv{src.version}" + (" from this address" if r["family"] == "any" else "")
    s, d = fams[src.version]
    if s and not any(src in n for n in s):
        return "different source"
    if d and not any(dst in n for n in d):
        return "different destination"
    return None


def clean_packet(p):
    if not isinstance(p, dict):
        raise Invalid("The packet is not valid")
    try:
        src, dst = ipaddress.ip_address(str(p.get("src", "")).strip()), ipaddress.ip_address(str(p.get("dst", "")).strip())
    except ValueError:
        raise Invalid("Enter two valid IP addresses") from None
    if src.version != dst.version:
        raise Invalid("Source and destination must both be IPv4 or both be IPv6")
    try:
        sport, dport = int(p.get("sport") or 50000), int(p.get("dport") or 0)
    except (TypeError, ValueError):
        raise Invalid("Ports must be numbers") from None
    proto = choice(p, "proto", ("tcp", "udp", "icmp"), "tcp")
    if proto != "icmp" and not (1 <= dport <= 65535 and 1 <= sport <= 65535):
        raise Invalid("Enter a port between 1 and 65535")
    chain = choice(p, "chain", CHAINS, "input")
    dev = {}
    for k in ("iif", "oif"):
        dev[k] = str(p.get(k, ""))
        if dev[k] and not (IF_RE.fullmatch(dev[k]) or NAME_RE.fullmatch(dev[k])):
            raise Invalid("The interface is not valid")
    return {"chain": chain, "iif": dev["iif"] if chain != "output" else "", "oif": dev["oif"] if chain != "input" else "",
            "src": str(src), "dst": str(dst), "proto": proto, "sport": sport, "dport": dport, "published": bool(p.get("published", False))}


def _preset_why_not(rs, r, p):
    """Why a ready-made rule does not take the first packet of a new connection, or None if it does."""
    pid, src = r["id"], ipaddress.ip_address(p["src"])
    if pid in ("est", "fwdest", "outest"):
        return "only packets of connections already open"
    if pid == "invalid":
        return "only packets that belong to no connection"
    if pid in ("lo", "outlo"):
        return None if "lo" in (p["iif"], p["oif"]) else "only inside this machine"
    if pid == "ping":
        if p["proto"] != "icmp":
            return "only ping"
        return None if not r["src"] or any(src in n for n in expand(rs, r["src"], src.version)) else "different source"
    if pid in ("icmp", "outicmp"):
        return "only network messages, not ping" if p["proto"] == "icmp" else "only network messages"
    if pid == "igmp":
        return "only IGMP"
    if pid == "dhcp":
        up = p["iif"] and in_group(rs, "uplink", p["iif"])
        v4, v6 = (p["sport"], p["dport"]) == (67, 68) and src.version == 4, (p["sport"], p["dport"]) == (547, 546) and src.is_link_local
        return None if p["proto"] == "udp" and up and (v4 or v6) else "only answers of a DHCP server"
    if pid == "outdhcp":
        return None if p["proto"] == "udp" and (p["sport"], p["dport"]) == (68, 67) else "only requests for an address"
    if pid == "admin":
        return _why_not(rs, admin_rule(rs), p)
    if pid == "rescue":
        return None if rescues(rs, p) else "only SSH from private addresses, not from containers"
    return "never"


def simulate(rs, packet):
    """First packet of a new connection: which rule decides, and why the others did not."""
    p = clean_packet(packet)
    steps = []
    for r in rs["rules"]:
        if r["chain"] != p["chain"] or not r["enabled"]:
            continue
        why = _preset_why_not(rs, r, p) if "preset" in r else _why_not(rs, r, p)
        if why is None and r["action"] != "watch":
            return {"packet": p, "steps": steps, "rule": r["id"], "name": r["name"], "action": r["action"]}
        steps.append({"id": r["id"], "why": why or "watched, and goes on"})
    if p["chain"] == "input":
        return {"packet": p, "steps": steps, "rule": "default", "name": "No rule matched", "action": "drop"}
    return {"packet": p, "steps": steps, "rule": "fwdend" if p["chain"] == "forward" else "outend", "name": "No rule matched", "action": "accept"}


# ------------------------------------------------------------- analysis
def _nets_cover(a, b):
    return not a or (bool(b) and all(any(n.subnet_of(m) for m in a) for n in b))


def _ports_cover(a, b):
    if not a:
        return True
    if not b:
        return False
    rng = [tuple(int(x) for x in (s.split("-") * 2)[:2]) for s in a]
    for s in b:
        lo, hi = [int(x) for x in (s.split("-") * 2)[:2]]
        if not any(x <= lo and hi <= y for x, y in rng):
            return False
    return True


def covers(rs, a, b):
    """True if every packet matching b also matches a."""
    if a["iif"] not in ("any", b["iif"]) or a["oif"] not in ("any", b["oif"]):
        return False
    if a["published"] and not b["published"]:
        return False
    if a["proto"] != "any" and (b["proto"] == "any" or not set(PROTOS[b["proto"]]) <= set(PROTOS[a["proto"]])):
        return False
    if not (_ports_cover(a["dports"], b["dports"]) and _ports_cover(a["sports"], b["sports"])):
        return False
    fa, fb = families(rs, a), families(rs, b)
    return all(f in fa and _nets_cover(fa[f][0], fb[f][0]) and _nets_cover(fa[f][1], fb[f][1]) for f in fb)


def sample(rs):
    """An address of the local network, or None when the machine has no local network zone."""
    for z in rs["zones"].get("lan") or rs["zones"]["admin"]:
        n = ipaddress.ip_network(z)
        if n.version == 4 and n.prefixlen:
            return str(n.network_address + (50 if n.num_addresses > 60 else 0))
    return None


def _ask(rs, l, src, host):
    up = rs["interfaces"]["uplink"][0].rstrip("*") or "uplink"
    p = {"proto": l["proto"], "dport": l["port"], "sport": 50000, "iif": up, "src": src}
    if "." in src and l.get("container"):
        c = l["container"]
        return simulate(rs, {**p, "chain": "forward", "oif": c["dev"], "published": True, "dst": c["ip"], "dport": c["port"]})
    return simulate(rs, {**p, "chain": "input", "dst": host[0] if "." in src else host[1]})


OUTSIDE4, OUTSIDE6 = "198.51.100.7", "2001:db8:ffff::7"     # documentation addresses, stand for the internet


def exposure(rs, listeners, host):
    """Who can open a connection to each listening port, according to the rules."""
    local, rows = sample(rs), []
    for l in listeners:
        row = {"proto": l["proto"], "port": l["port"], "process": l["process"], "local": None, "inet4": None, "inet6": None}
        for key, src, on in (("local", local, l["v4"]), ("inet4", OUTSIDE4, l["v4"]), ("inet6", OUTSIDE6, l["v6"])):
            if src and on:
                v = _ask(rs, l, src, host)
                row[key] = {"action": v["action"], "rule": v["rule"], "name": v["name"]}
        rows.append(row)
    return rows


def suggest(rs, listeners, host):
    """Rules that would let the local network reach what is listening and is blocked now."""
    local, out = sample(rs), {}
    for l in listeners:
        if l["v4"]:
            blocked = _ask(rs, l, local or OUTSIDE4, host)["action"] != "accept"
        else:
            blocked = _ask(rs, l, "fe80::50", host)["action"] != "accept"
        if not blocked:
            continue
        c = l.get("container")
        key = (bool(c), l["port"])
        if key in out:
            if out[key]["proto"] != l["proto"]:
                out[key]["proto"] = "tcp+udp"
            continue
        groups = [g for g in rs["interfaces"] if c and g != "uplink" and in_group(rs, g, c["dev"])]
        out[key] = {"id": f"s{'c' if c else 'h'}{l['port']}", "enabled": True, "chain": "forward" if c else "input",
                    "name": (f"Container port {c['port']}" if c else l["process"][:60] if l["process"] != "?" else f"Port {l['port']}"),
                    "iif": "uplink", "oif": groups[0] if groups else "any", "family": "any", "src": ["lan"] if "lan" in rs["zones"] else [],
                    "dst": [], "proto": l["proto"], "sports": [], "dports": [str(c["port"] if c else l["port"])], "published": bool(c),
                    "action": "accept", "log": False}
    return list(out.values())


def analyze(rs, listeners, peers, host):
    found = []
    add = lambda level, rid, text: found.append({"level": level, "rule": rid, "text": text})
    own = [r for r in rs["rules"] if "preset" not in r]
    for i, b in enumerate(own):
        if not b["enabled"]:
            continue
        for a in own[:i]:
            if a["enabled"] and a["chain"] == b["chain"] and a["action"] != "watch" and covers(rs, a, b):
                if a["action"] == b["action"]:
                    add("info", b["id"], f"“{b['name']}” is already covered by “{a['name']}”, so you can delete it.")
                else:
                    add("error", b["id"], f"“{b['name']}” can never match: “{a['name']}” comes first and decides instead.")
                break
        wide = b["action"] in ("drop", "reject") and b["proto"] == "any" and b["family"] == "any" and not b["src"] and not b["dst"] and not b["published"]
        if wide and b["chain"] == "output":
            add("error", b["id"], f"“{b['name']}” stops every connection this machine opens: updates, DNS and the clock will not work.")
        elif wide and b["chain"] == "forward" and b["iif"] == b["oif"] == "any":
            add("error", b["id"], f"“{b['name']}” stops everything that crosses this machine: containers lose the network.")
        elif wide and b["chain"] == "input" and any(r["enabled"] and r["chain"] == "input" and r["action"] == "accept" for r in own[i + 1:]):
            add("error", b["id"], f"“{b['name']}” blocks everything, so the rules below it are useless. Move it to the end.")
        if b["chain"] == "input" and b["action"] == "accept":
            if not b["src"] and b["iif"] in ("any", "uplink"):
                extra = " This includes public IPv6." if 6 in families(rs, b) else ""
                add("warn", b["id"], f"“{b['name']}” allows any address. If the router lets traffic in, it is open to the internet.{extra}")
            if b["dports"] and not b["sports"] and not any(l["proto"] in PROTOS[b["proto"]] and in_ports(l["port"], b["dports"]) for l in listeners):
                add("info", b["id"], f"“{b['name']}” opens ports that nothing is listening on.")
    rows = exposure(rs, listeners, host)
    for r in rows:
        if any(r[k] and r[k]["action"] == "accept" for k in ("inet4", "inet6")):
            add("warn", None, f"Port {r['port']}/{r['proto']} ({r['process']}) would also answer the internet.")
    ideas = suggest(rs, listeners, host)
    admin = [ipaddress.ip_network(n) for n in rs["zones"]["admin"]]
    if ideas:
        add("warn", None, f"{len(ideas)} listening {'port' if len(ideas) == 1 else 'ports'} would not answer anyone. See the suggestions below.")
    on = {r["id"] for r in rs["rules"] if r["enabled"] and "preset" in r}
    for peer, port in peers:
        ip = ipaddress.ip_address(peer)
        dst = host[0] if ip.version == 4 else host[1]
        up = rs["interfaces"]["uplink"][0].rstrip("*") or "uplink"
        v = simulate(rs, {"chain": "input", "iif": up, "src": peer, "dst": dst, "proto": "tcp", "sport": 50000, "dport": port})
        if v["action"] != "accept":
            add("error", None, f"You are connected from {peer} to port {port}, and the rules would not let you in again: you would be locked out.")
        elif v["rule"] == "rescue":
            add("error", None, f"You are connected from {peer}, which Admin access does not cover: only SSH rescue keeps you in.")
    if not on & set(SSH_PRESETS):
        add("error", None, "Neither Admin access nor SSH rescue is on: nobody may be able to enter over SSH.")
    for pid in ("lo", "est", "icmp", "dhcp"):
        if pid not in on:
            add("error", pid, f"“{PRESETS[pid][1]}” is {'off' if any(r['id'] == pid for r in rs['rules']) else 'missing'}: {PRESETS[pid][4]}.")
    where = {"input": "", "forward": " (through this machine)", "output": " (from this machine)"}
    absent = [PRESETS[pid][1] + where[PRESETS[pid][0]] for pid in PRESETS if pid not in on and pid not in ("lo", "est", "icmp", "dhcp", *SSH_PRESETS)]
    if absent:
        add("info", None, "Ready-made rules that are off or missing: " + ", ".join(absent) + ". Restore them from the bottom of Rules if you need them.")
    if "rescue" in on and not all(any(ipaddress.ip_network(n).subnet_of(a) for a in admin if a.version == 4) for n in RESCUE_NETS[4]):
        add("info", None, "SSH rescue lets every private address try SSH, also those outside the admin zone. Use SSH keys, or turn it off when you are sure.")
    order = {"error": 0, "warn": 1, "info": 2}
    found.sort(key=lambda f: order[f["level"]])
    return {"findings": found, "exposure": rows, "suggestions": ideas}
