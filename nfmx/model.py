# SPDX-License-Identifier: GPL-3.0-or-later
"""Rule model: validation and nftables generation.

Nothing typed by the user reaches nft as free text: every field is parsed and
re-emitted from its parsed value, and rule names are never emitted at all.
"""
import ipaddress
import re

TABLE = "nfmx"
FORMAT, VERSION = "nfmx", 2
LOG_GROUP, LOG_RATE = 5, 60
CHAINS = ("input", "forward", "output")
ID_RE = re.compile(r"[a-z0-9]{3,12}")
REF_RE = re.compile(r"[a-z0-9]{2,12}")          # a rule as named elsewhere: presets have short ids
NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,23}")
IF_RE = re.compile(r"[A-Za-z0-9._@-]{1,15}\*?")
# Ready-made rules. They are ordinary rules: they can be moved, turned off and deleted, and their id is the key here.
# id: (direction, name, decision, can be logged, what happens without it, what it matches)
PRESETS = {
    "lo": ("input", "Traffic inside this machine", "accept", False, "programs on this machine stop talking to each other", "on the loopback interface"),
    "est": ("input", "Replies to open connections", "accept", False, "this machine stops receiving answers: updates, DNS and open sessions break", "packets of connections already open"),
    "invalid": ("input", "Broken packets", "drop", True, "packets that belong to no connection reach the rules below", "packets that belong to no connection"),
    "ping": ("input", "Ping", "accept", True, "nobody can ping this machine, which makes problems harder to find", "ping requests"),
    "icmp": ("input", "Network messages and IPv6 neighbours", "accept", True, "IPv6 stops working and large packets can get lost", "errors, IPv6 neighbours and multicast listeners"),
    "igmp": ("input", "Multicast membership (IGMP)", "accept", True, "device discovery can stop after a few minutes", "IGMP on the uplink"),
    "dhcp": ("input", "Address from the network (DHCP)", "accept", True, "this machine can lose its address hours later, long after the trial", "DHCP and DHCPv6 answers on the uplink"),
    "admin": ("input", "Admin access", "accept", True, "only SSH rescue still lets you in", "the admin ports, from the admin zone"),
    "rescue": ("input", "SSH rescue", "accept", True, "a wrong admin zone locks you out, and the only way back is a keyboard and a screen",
               "SSH from private addresses, never from containers"),
    "fwdest": ("forward", "Replies to open connections", "accept", False, "answers to containers meet your rules and can be dropped", "packets of connections already open"),
    "outlo": ("output", "Traffic inside this machine", "accept", False, "your rules for outgoing traffic also apply inside this machine", "on the loopback interface"),
    "outest": ("output", "Replies to open connections", "accept", False, "a Drop of yours can cut the answers of your own services, SSH included", "packets of connections already open"),
    "outicmp": ("output", "IPv6 neighbour discovery", "accept", True, "a Drop of yours can break IPv6", "IPv6 neighbour discovery"),
    "outdhcp": ("output", "Address from the network (DHCP)", "accept", True, "a Drop of yours can stop the address renewal", "DHCP requests"),
}
SSH_PRESETS = ("admin", "rescue")      # what a new installation starts with; the others are one click away
ENDS = ("default", "fwdend", "outend")
RESERVED = {*ENDS, *PRESETS}
# SSH rescue: private addresses on any interface that does not belong to containers or virtual machines
RESCUE_NETS = {4: ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"), 6: ("fe80::/10", "fc00::/7")}
RESCUE_NOT = ("br-*", "docker*", "veth*", "podman*", "cni*", "virbr*")
PROTOS = {"any": (), "tcp": ("tcp",), "udp": ("udp",), "tcp+udp": ("tcp", "udp")}


class Invalid(Exception):
    pass


def ports(value, what):
    if not isinstance(value, list) or len(value) > 40:
        raise Invalid(f"{what}: not a list of ports")
    out = []
    for p in value:
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", str(p).strip())
        if not m:
            raise Invalid(f"{what}: “{str(p)[:20]}” is not a port (try 443 or 8000-8010)")
        a, b = int(m[1]), int(m[2] or m[1])
        if not 1 <= a <= b <= 65535:
            raise Invalid(f"{what}: {a}-{b} is outside 1-65535")
        out.append((a, b))
    out.sort()
    merged = []
    for a, b in out:
        if merged and a <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(b, merged[-1][1]))
        else:
            merged.append((a, b))
    return [f"{a}-{b}" if a != b else str(a) for a, b in merged]


def _net(text):
    try:
        return ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        raise Invalid(f"“{str(text)[:40]}” is not an address, a network or a zone") from None


def _addrs(value, zones, what):
    if not isinstance(value, list) or len(value) > 40:
        raise Invalid(f"{what}: not a valid list")
    out = []
    for v in value:
        v = str(v).strip()
        out.append(v if v in zones else str(_net(v)))
    return list(dict.fromkeys(out))


def choice(r, key, allowed, default):
    v = r.get(key, default)
    if v not in allowed:
        raise Invalid(f"{key}: unexpected value “{str(v)[:20]}”")
    return v


def _groups(value, what):
    if not isinstance(value, dict) or len(value) > 30:
        raise Invalid(f"The {what} are not valid")
    for name, items in value.items():
        if not NAME_RE.fullmatch(str(name)) or name == "any":
            raise Invalid(f"“{str(name)[:30]}” cannot be a name: use lowercase letters, digits and _")
        if not isinstance(items, list) or not 1 <= len(items) <= 60:
            raise Invalid(f"“{name}” needs at least one entry")
    return value


def preset_rule(pid, enabled=True, log=None):
    """A ready-made rule as it is added: on, logged only if it is SSH rescue."""
    chain, name, action, loggable = PRESETS[pid][:4]
    return {"id": pid, "preset": pid, "name": name, "enabled": enabled, "chain": chain, "action": action,
            "log": loggable and (pid == "rescue" if log is None else bool(log)), "src": []}


def _migrate(rs):
    """Version 1 kept the ready-made rules apart, always first: they become rules at the top of each direction,
    in the same order, so that the generated table does not change."""
    base = rs.get("base", {})
    if not isinstance(base, dict) or any(k not in PRESETS or k == "rescue" or not isinstance(v, dict) for k, v in base.items()):
        raise Invalid("The essential rules are not valid")
    rules = []
    for pid in PRESETS:
        if pid == "rescue":
            rules.append(preset_rule(pid, rs.get("rescue", True) is not False, True))
            continue
        v = base.get(pid, {})
        rules.append({**preset_rule(pid, v.get("enabled", True) is not False, v.get("log") is True), "src": v.get("src", []) if pid == "ping" else []})
    return [*rules, *(rs.get("rules") or [])] if isinstance(rs.get("rules", []), list) else rs.get("rules")


def starter_rules():
    return [preset_rule(pid) for pid in SSH_PRESETS]


def safe(rs):
    """The same machine with only the ready-made rules, all of them on: what loads when yours cannot."""
    return normalize({**rs, "rules": [preset_rule(pid) for pid in PRESETS]})


def _clean_name(value, default):
    return "".join(ch if ch.isprintable() else " " for ch in str(value or "")).strip()[:60] or default


def normalize(rs):
    """Return a clean copy of a configuration or raise Invalid with a readable reason."""
    if not isinstance(rs, dict):
        raise Invalid("This is not a configuration file")
    if rs.get("format", FORMAT) != FORMAT or rs.get("version", VERSION) not in (1, VERSION):
        raise Invalid("This file is not a configuration for this version of NFMX")
    interfaces = {}
    for name, items in _groups(rs.get("interfaces"), "interfaces").items():
        pats = [str(i).strip() for i in items]
        for p in pats:
            if not IF_RE.fullmatch(p):
                raise Invalid(f"“{p[:20]}” is not a network interface (try eth0 or br-*)")
        # nft refuses overlapping entries: drop what a wildcard already covers
        wild = [p[:-1] for p in pats if p.endswith("*")]
        interfaces[name] = [p for p in dict.fromkeys(pats) if not any(p.rstrip("*").startswith(w) and p != w + "*" for w in wild)]
    if "uplink" not in interfaces:
        raise Invalid("The “uplink” interface group is required: it is the network card of this machine")
    zones = {n: list(dict.fromkeys(str(_net(i)) for i in items)) for n, items in _groups(rs.get("zones"), "zones").items()}
    if "admin" not in zones:
        raise Invalid("The “admin” zone is required: it decides who can administer this machine")
    admin_ports = ports(rs.get("admin_ports", ["22"]), "Admin ports")
    if not admin_ports:
        raise Invalid("At least one admin port is required, usually 22 for SSH")
    log_rate = rs.get("log_rate", LOG_RATE)
    if type(log_rate) is not int or not 10 <= log_rate <= 600:
        raise Invalid("Packets logged per minute: choose a number from 10 to 600")
    listed = rs.get("rules", [])
    presets = isinstance(listed, list) and any(isinstance(r, dict) and "preset" in r for r in listed)
    old = not presets and (rs.get("version") == 1 or "base" in rs or "rescue" in rs)
    rules_in = _migrate(rs) if old else rs.get("rules", [])
    if not isinstance(rules_in, list) or len(rules_in) > 200 + len(PRESETS):
        raise Invalid("Too many rules (the limit is 200)")
    rules, seen = [], set()
    for r in rules_in:
        if not isinstance(r, dict):
            raise Invalid("A rule is not valid")
        rid, pid = str(r.get("id", "")), r.get("preset")
        if pid is not None:
            if pid not in PRESETS or rid != pid or rid in seen:
                raise Invalid("A ready-made rule is not valid or appears twice")
            seen.add(rid)
            c = preset_rule(pid, bool(r.get("enabled", True)), r.get("log"))
            c["name"] = _clean_name(r.get("name"), c["name"])
            if pid == "ping":
                try:
                    c["src"] = _addrs(r.get("src", []), zones, "From")
                except Invalid as e:
                    raise Invalid(f"“{c['name']}”: {e}") from None
            rules.append(c)
            continue
        if not ID_RE.fullmatch(rid) or rid in seen or rid in RESERVED:
            raise Invalid("A rule identifier is missing or repeated")
        seen.add(rid)
        name = _clean_name(r.get("name"), "Unnamed rule")
        try:
            chain = choice(r, "chain", CHAINS, "input")
            proto = choice(r, "proto", tuple(PROTOS), "any")
            action = choice(r, "action", ("accept", "drop", "reject", "watch"), "drop")
            c = {
                "id": rid, "name": name, "enabled": bool(r.get("enabled", True)), "chain": chain,
                "iif": choice(r, "iif", ("any", *interfaces), "any") if chain != "output" else "any",
                "oif": choice(r, "oif", ("any", *interfaces), "any") if chain != "input" else "any",
                "family": choice(r, "family", ("any", "ipv4", "ipv6"), "any"),
                "src": _addrs(r.get("src", []), zones, "From"),
                "dst": _addrs(r.get("dst", []), zones, "To"),
                "proto": proto,
                "sports": ports(r.get("sports", []), "Source ports"),
                "dports": ports(r.get("dports", []), "Ports"),
                "published": bool(r.get("published", False)) and chain == "forward",
                "action": action,
                "log": bool(r.get("log", False)) or action == "watch",
            }
            if proto == "any" and (c["sports"] or c["dports"]):
                raise Invalid("choose TCP or UDP to use ports")
            if not families({"zones": zones}, c):
                raise Invalid("the addresses and the IP version do not fit together, so it would never match")
        except Invalid as e:
            raise Invalid(f"“{name}”: {e}") from None
        rules.append(c)
    if sum("preset" not in r for r in rules) > 200:
        raise Invalid("Too many rules (the limit is 200)")
    return {"format": FORMAT, "version": VERSION, "interfaces": interfaces, "zones": zones, "admin_ports": admin_ports, "log_rate": log_rate,
            "rules": rules}


def expand(rs, items, fam):
    nets = []
    for i in items:
        nets += [ipaddress.ip_network(n) for n in rs["zones"].get(i, [])] if i in rs["zones"] else [ipaddress.ip_network(i)]
    return list(ipaddress.collapse_addresses(n for n in nets if n.version == fam))


def families(rs, r):
    """{4: (src nets, dst nets), 6: ...} the rule can match; empty list = any address."""
    out = {}
    for fam in (4, 6):
        if r["family"] not in ("any", f"ipv{fam}"):
            continue
        s, d = expand(rs, r["src"], fam), expand(rs, r["dst"], fam)
        if (r["src"] and not s) or (r["dst"] and not d):
            continue
        out[fam] = (s, d)
    return out


# ------------------------------------------------------------- generation
def _set(items):
    return "{ " + ", ".join(str(i) for i in items) + " }"


def _if(group, rs):
    return _set(f'"{p}"' for p in rs["interfaces"][group])


def _matches(rs, r):
    fams = families(rs, r)
    both = len(fams) == 2 and not r["src"] and not r["dst"]
    for fam, (s, d) in ([(0, ([], []))] if both else fams.items()):
        m = []
        if r["iif"] != "any":
            m.append(f"iifname {_if(r['iif'], rs)}")
        if r["oif"] != "any":
            m.append(f"oifname {_if(r['oif'], rs)}")
        if r["published"]:
            m.append("ct status dnat")
        if fam:
            m.append(f"meta nfproto ipv{fam}")
        ip = "ip" if fam == 4 else "ip6"
        if s:
            m.append(f"{ip} saddr {_set(s)}")
        if d:
            m.append(f"{ip} daddr {_set(d)}")
        if r["proto"] != "any":
            m.append(f"meta l4proto {_set(PROTOS[r['proto']])}")
        if r["sports"]:
            m.append(f"th sport {_set(r['sports'])}")
        if r["dports"]:
            m.append(f"th dport {_set(r['dports'])}")
        yield " ".join(m)


def _log(rs, rid):
    return f'limit rate {rs["log_rate"]}/minute burst 30 packets log group {LOG_GROUP} snaplen 128 prefix "r:{rid}"'


def _emit(rs, r):
    tag = f'comment "r:{r["id"]}"'
    for m in _matches(rs, r):
        if r["log"]:
            yield f"{m} {_log(rs, r['id'])}".strip()
        if r["action"] == "watch":
            yield f"{m} counter {tag}".strip()
        elif r["action"] == "reject":
            if r["proto"] in ("any", "tcp", "tcp+udp"):
                yield f"{m} meta l4proto tcp counter reject with tcp reset {tag}".strip()
            if r["proto"] != "tcp":
                yield f"{m} counter reject with icmpx port-unreachable {tag}".strip()
        else:
            yield f"{m} counter {r['action']} {tag}".strip()


def admin_rule(rs, log=False):
    return {"id": "admin", "name": "Admin access", "enabled": True, "chain": "input", "iif": "any",
            "oif": "any", "family": "any", "src": ["admin"], "dst": [], "proto": "tcp", "sports": [],
            "dports": rs["admin_ports"], "published": False, "action": "accept", "log": log}


def rescue_ports(rs):
    return ports(["22", *rs["admin_ports"]], "Admin ports")


def _rescue(rs):
    for fam, nets in RESCUE_NETS.items():
        names = _set(f'"{p}"' for p in RESCUE_NOT)      # kept apart: nested quotes need Python 3.12
        yield f"iifname != {names} {'ip' if fam == 4 else 'ip6'} saddr {_set(nets)} tcp dport {_set(rescue_ports(rs))}"


def _pings(rs, src):
    for fam, ip, icmp in ((4, "ip", "icmp"), (6, "ip6", "icmpv6")):
        nets = expand(rs, src, fam)
        if nets or not src:
            yield (f"{ip} saddr {_set(nets)} " if nets else "") + f"{icmp} type echo-request"


def _preset_matches(rs, r):
    up = f'iifname {_if("uplink", rs)}'
    return {
        "lo": lambda: ['iifname "lo"'],
        "est": lambda: ["ct state established,related"],
        "invalid": lambda: ["ct state invalid"],
        "ping": lambda: list(_pings(rs, r["src"])),
        "icmp": lambda: ["icmp type { destination-unreachable, time-exceeded, parameter-problem }",
                         "icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem }",
                         "icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255",
                         "icmpv6 type { mld-listener-query, mld-listener-report, mld2-listener-report } ip6 saddr fe80::/10"],
        "igmp": lambda: [f"{up} ip protocol igmp"],
        "dhcp": lambda: [f"{up} udp sport 67 udp dport 68", f"{up} ip6 saddr fe80::/10 udp sport 547 udp dport 546"],
        "rescue": lambda: list(_rescue(rs)),
        "fwdest": lambda: ["ct state established,related"],
        "outlo": lambda: ['oifname "lo"'],
        "outest": lambda: ["ct state established,related"],
        "outicmp": lambda: ["icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld2-listener-report }"],
        "outdhcp": lambda: ["udp sport 68 udp dport 67"],
    }[r["id"]]()


def _preset(rs, r):
    if r["id"] == "admin":
        yield from _emit(rs, admin_rule(rs, r["log"]))
        return
    for m in _preset_matches(rs, r):
        if r["log"]:
            yield f"{m} {_log(rs, r['id'])}"
        yield f'{m} counter {r["action"]} comment "r:{r["id"]}"'


def generate(rs):
    lines = {c: [] for c in CHAINS}
    for r in rs["rules"]:
        if r["enabled"]:
            lines[r["chain"]].extend(_preset(rs, r) if "preset" in r else _emit(rs, r))
    inp, fwd, out = lines["input"], lines["forward"], lines["output"]
    inp += [_log(rs, "default"), 'counter drop comment "r:default"']
    fwd += ['counter accept comment "r:fwdend"']
    out += ['counter accept comment "r:outend"']
    body = lambda lines: "\n".join("\t\t" + l for l in lines)
    return (f"table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n"
            f"\tchain input {{\n\t\ttype filter hook input priority 10; policy drop;\n{body(inp)}\n\t}}\n"
            f"\tchain forward {{\n\t\ttype filter hook forward priority 10; policy accept;\n{body(fwd)}\n\t}}\n"
            f"\tchain output {{\n\t\ttype filter hook output priority 10; policy accept;\n{body(out)}\n\t}}\n}}\n")
