# SPDX-License-Identifier: GPL-3.0-or-later
"""The monitoring filter: turns what the user types into an SQL condition with bound parameters.

Expressions, in the style of Wireshark:
    ip.src == 192.0.2.7 and not policy.drop        tcp.dstport in {22, 80-90}
    ip.addr != 10.0.0.0/8                          (udp or icmp) && rule contains "dns"

Short words, which can be mixed with them:
    192.0.2.7   10.0.0.0/8   lan   example.com   443   8000-8100   udp   ipv6   dropped
    src: dst: ip: host: name: port: sport: proto: action: rule: tag: in: out: chain: since: until:

Names of devices (given in Settings, or found with reverse DNS): ip.host == printer, ip.src_host contains "cam", name:cam.

Words next to each other mean AND, values separated by commas OR, a leading - or ! negates.
"""
import functools
import ipaddress
import re
import time

from .model import CHAINS, Invalid

TOKEN = re.compile(r'\s*(-?[a-z0-9]+:"[^"]*"|-?"[^"]*"|&&|\|\||[=!<>]=|[!<>(){}]|-(?=\()|[^\s"(){}!=<>&|]+|.)', re.S)
WORD = re.compile(r'(-?)(?:([a-z0-9]+):)?("[^"]*"|.+)', re.S)
OPS = {"==": "==", "eq": "==", "!=": "!=", "ne": "!=", ">": ">", "gt": ">", "<": "<", "lt": "<", ">=": ">=", "ge": ">=", "<=": "<=", "le": "<=", "in": "in", "contains": "contains"}
FLAGS = {"policy." + k: v for k, v in {"accept": "accept", "allow": "accept", "drop": "drop", "reject": "reject", "watch": "watch"}.items()}
ADDR = {"ip.src": "src", "ip.dst": "dst", "ip.addr": "ip", "ipv6.src": "src", "ipv6.dst": "dst", "ipv6.addr": "ip"}
NAMED = {"ip.host": ("src", "dst"), "ip.src_host": ("src",), "ip.dst_host": ("dst",)}
PORT = {f"{p}.{n}": (p, c) for p in ("tcp", "udp") for n, c in (("port", ("sport", "dport")), ("srcport", ("sport",)), ("dstport", ("dport",)))}
PORT |= {"port": ("", ("sport", "dport")), "port.src": ("", ("sport",)), "port.dst": ("", ("dport",))}
OTHER = {"ip.proto": "proto", "ip.version": "version", "policy": "action", "rule": "rule", "if.in": "in", "if.out": "out", "chain": "chain", "age": "age", "tag": "tag"}
FIELDS = {**ADDR, **NAMED, **PORT, **OTHER}
DEPTH = 20
HOST = re.compile(r"(?=.{1,253}\.?$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]\.?", re.I)
KEYS = {"src", "dst", "ip", "host", "name", "port", "sport", "proto", "action", "rule", "in", "out", "chain", "since", "until", "tag"}
ACTIONS = {"accept": "accept", "allow": "accept", "allowed": "accept", "drop": "drop", "dropped": "drop", "reject": "reject",
           "rejected": "reject", "watch": "watch", "watched": "watch"}
PROTOS = {"tcp", "udp", "icmp", "igmp"}
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


@functools.lru_cache(4096)
def _ip(text):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


@functools.lru_cache(512)
def _network(text):
    return ipaddress.ip_network(text, strict=False)


def in_net(ip, net):
    a, n = _ip(ip), _network(net)
    return int(a is not None and a.version == n.version and a in n)


def _is_net(v):
    try:
        _network(v)
        return True
    except ValueError:
        return False


def _is_port(v):
    return re.fullmatch(r"\d{1,5}(-\d{1,5})?", v)


class Query:
    def __init__(self, text, zones=None, rules=None, resolve=None, now=None, tags=None, named=None):
        self.zones, self.rules, self.resolve, self.tags, self.named = zones or {}, rules or {}, resolve, tags, named
        self.now, self.hosts = now or time.time(), {}
        self.timed, self.depth, self.pos = False, 0, 0
        text = str(text or "")
        if len(text) > 500:
            raise Invalid("The filter is too long.")
        self.toks = [m[1] for m in TOKEN.finditer(text) if m[1].strip()]
        self.sql, self.args = self._or() if self.toks else ("1", [])
        if self.pos < len(self.toks):
            raise Invalid(f"“{self.toks[self.pos][:20]}” is not expected here")
        if len(self.args) > 400:
            raise Invalid("The filter is too long.")

    # ------------------------------------------------------- grammar
    def _peek(self, ahead=0):
        i = self.pos + ahead
        return self.toks[i].lower() if i < len(self.toks) else ""

    def _next(self):
        if self.pos >= len(self.toks):
            raise Invalid("The filter is not complete")
        self.pos += 1
        return self.toks[self.pos - 1]

    @staticmethod
    def _join(parts, word):
        return ("(" + f" {word} ".join(p[0] for p in parts) + ")", [a for p in parts for a in p[1]]) if len(parts) > 1 else parts[0]

    def _or(self):
        parts = [self._and()]
        while self._peek() in ("or", "||"):
            self.pos += 1
            parts.append(self._and())
        return self._join(parts, "OR")

    def _and(self):
        parts = [self._not()]
        while self._peek() not in ("", ")", "or", "||"):
            if self._peek() in ("and", "&&"):
                self.pos += 1
            parts.append(self._not())
        return self._join(parts, "AND")

    def _not(self):
        negate = False
        while self._peek() in ("not", "!", "-"):
            self.pos, negate = self.pos + 1, not negate
        sql, args = self._primary()
        return (f"(NOT {sql})" if negate else sql), args

    def _primary(self):
        tok = self._next()
        low = tok.lower()
        if tok == "(":
            self.depth += 1
            if self.depth > DEPTH:
                raise Invalid("The filter has too many parentheses.")
            out = self._or()
            if self._peek() != ")":
                raise Invalid("A “)” is missing")
            self.pos, self.depth = self.pos + 1, self.depth - 1
            return out
        if low in FLAGS:
            return "(action = ?)", [FLAGS[low]]
        if self._peek() in OPS and (low in FIELDS or not self._peek().isalpha()):
            if low not in FIELDS:
                raise Invalid(f"“{tok[:20]}” is not a field. Use one of: {', '.join(FIELDS)}")
            return self._compare(low)
        if low.startswith("policy."):
            raise Invalid("policy can be policy.accept, policy.drop, policy.reject or policy.watch")
        if low in FIELDS:           # otherwise ip.src would be looked up as a domain
            raise Invalid(f"“{low}” needs a comparison, for example {low} == {'15m' if low == 'age' else '443' if low in PORT else '…'}")
        if tok in OPS or tok in ("&&", "||", "&", "|", "=", ")", "{", "}", '"') or low in ("and", "or", "not"):
            raise Invalid(f"“{tok[:20]}” is not expected here" + (". To compare, write ==" if tok == "=" else ""))
        return self._word(tok)

    def _values(self, op):
        if op != "in":
            v = self._next()
            if v in OPS or v in ("(", ")", "{", "}", "!", "&&", "||"):
                raise Invalid(f"A value is expected instead of “{v[:20]}”")
            return [v.strip('"')]
        if self._next() != "{":
            raise Invalid("“in” needs a list, for example {22, 80, 443}")
        out = []
        while (t := self._next()) != "}":
            if t in OPS or t in ("(", ")", "{", "!", "&&", "||"):
                raise Invalid("The list after “in” is not valid")
            out += [t.strip('"')] if t.startswith('"') else [x for x in t.split(",") if x]
        if not out:
            raise Invalid("The list after “in” is empty")
        return out

    def _compare(self, field):
        op = OPS[self._next().lower()]
        ordered = field in PORT or field == "age"
        if op in ("<", ">", "<=", ">=") and not ordered or op == "contains" and field not in ("rule", "tag", *NAMED):
            raise Invalid(f"{field} cannot be used with {op}")
        sql, args = self._join([self._field(field, op, v) for v in self._values(op)], "OR")
        return (f"(NOT {sql})" if op == "!=" else sql), args

    def _field(self, field, op, v):
        low = v.lower()
        if field in NAMED:
            return self._named(NAMED[field], low, op == "contains")
        if field in ADDR:
            return self._address(ADDR[field], v)
        if field in PORT:
            proto, cols = PORT[field]
            if not _is_port(v) or ("-" in v and op in ("<", ">", "<=", ">=")):
                raise Invalid(f"“{v[:20]}” is not a port (try 443 or 8000-8100)")
            a, _, b = v.partition("-")
            one = (lambda c: (f"COALESCE({c} {op} ?, 0)", [int(a)])) if op in ("<", ">", "<=", ">=") else (lambda c: (f"COALESCE({c} BETWEEN ? AND ?, 0)", [int(a), int(b or a)]))
            sql, args = self._join([one(c) for c in cols], "OR")
            return (f"(proto = ? AND {sql})", [proto, *args]) if proto else (sql, args)
        if field == "age":
            m = re.fullmatch(r"(\d{1,5})([smhd])", low)
            if not m or op not in ("<", ">", "<=", ">="):
                raise Invalid("age is used like this: age < 15m, or age > 2h")
            self.timed |= op[0] == "<"
            return f"ts {'>=' if op[0] == '<' else '<='} ?", [self.now - int(m[1]) * UNITS[m[2]]]
        if field == "ip.version":
            if low not in ("4", "6"):
                raise Invalid("ip.version can be 4 or 6")
            return "fam = ?", [int(low)]
        if field == "rule" and op != "contains":
            ids = [i for i, n in self.rules.items() if low in (n.lower(), i)] or [low]
            return "rule IN (" + ",".join("?" * len(ids)) + ")", ids
        if field == "tag":
            return self._tag(low, op == "contains")
        return self._one(OTHER[field], v)

    def _tag(self, low, part):
        if self.tags is None:
            raise Invalid("a tag cannot use other tags")
        if low == "none":
            return "(tag IS NULL)", []
        ids = [i for i, n in self.tags.items() if low in (n.lower(), i) or part and low in n.lower()]
        if not ids:
            raise Invalid(f"There is no tag “{low[:30]}”")
        return "COALESCE(tag IN (" + ",".join("?" * len(ids)) + "), 0)", ids

    # --------------------------------------------------- short words
    def _word(self, tok):
        neg, key, value = WORD.fullmatch(tok).groups()
        if key and key not in KEYS:
            if _is_net(f"{key}:{value}"):        # an IPv6 address also contains colons
                key, value = "ip", f"{key}:{value}"
            else:
                raise Invalid(f"“{key}:” is not a filter. Use one of: {', '.join(sorted(KEYS))}")
        # a bare IPv6 address such as 2001:db8::1 or ::1 is one value, not key:value
        values = [value.strip('"')] if value.startswith('"') else [v for v in value.split(",") if v]
        if not values:
            return "1", []
        sql, args = self._join([self._one(key, v) for v in values], "OR")
        return (f"(NOT {sql})" if neg else sql), args

    def _one(self, key, v):
        low = v.lower()
        if not key:
            key = ("ip" if low in self.zones or _is_net(v) and not v.isdigit() else "port" if _is_port(v) else "proto" if low in PROTOS
                   else "action" if low in ACTIONS else "family" if low in ("ipv4", "ipv6") else "host" if HOST.fullmatch(v) else "rule")
        if key in ("ip", "src", "dst", "host"):
            return self._address(key, v)
        if key == "name":
            return self._named(("src", "dst"), low, True)
        if key in ("port", "sport"):
            if not _is_port(v):
                raise Invalid(f"“{v[:20]}” is not a port (try 443 or 8000-8100)")
            a, _, b = v.partition("-")
            col = "dport" if key == "port" else "sport"
            return f"COALESCE({col} BETWEEN ? AND ?, 0)", [int(a), int(b or a)]
        if key == "proto":
            return "proto = ?", [low]
        if key == "action":
            if low not in ACTIONS:
                raise Invalid("action: can be allow, drop, reject or watch")
            return "action = ?", [ACTIONS[low]]
        if key == "tag":
            return self._tag(low, True)
        if key == "family":
            return "fam = ?", [int(low[-1])]
        if key in ("in", "out"):
            return f"{key[0]}if GLOB ?", [re.sub(r"[^A-Za-z0-9._@*-]", "", v)]
        if key == "chain":
            if low not in CHAINS:
                raise Invalid("chain: can be input, forward or output")
            return "hook = ?", [low]
        if key in ("since", "until"):
            m = re.fullmatch(r"(\d{1,5})([smhd])", low)
            if not m:
                raise Invalid(f"{key}: needs a time such as 15m, 2h or 3d")
            self.timed |= key == "since"
            return f"ts {'>=' if key == 'since' else '<='} ?", [self.now - int(m[1]) * UNITS[m[2]]]
        ids = [i for i, n in self.rules.items() if low in n.lower() or low == i]
        return ("rule IN (" + ",".join("?" * len(ids)) + ")", ids) if ids else ("rule = ?", [low])

    def _named(self, cols, text, part):
        """Addresses by name: those given in Settings and those reverse DNS has already found."""
        if self.named is None:
            raise Invalid("names of devices cannot be used here, because they can change")
        ips = self.named(text.strip('"'), part)
        if not ips:
            return "0", []
        marks = ",".join("?" * len(ips))
        return "(" + " OR ".join(f"{c} IN ({marks})" for c in cols) + ")", [ip for _ in cols for ip in ips]

    def _address(self, key, v):
        low = v.lower()
        if key != "host" and low in self.zones:
            nets = self.zones[low]
        elif key != "host" and _is_net(v):
            nets = [str(_network(v))]
        elif HOST.fullmatch(v):
            if low not in self.hosts:
                if len(self.hosts) >= 5:
                    raise Invalid("A filter can contain up to five domains.")
                found = self.resolve(low.rstrip(".")) if self.resolve else []
                # a device known by its name, even when the DNS has no forward answer for it
                self.hosts[low] = sorted(set(found) | set(self.named(low) if self.named else []))[:40]
            nets = self.hosts[low]
            if not nets:
                return "0", []
        else:
            raise Invalid(f"“{v[:40]}” is not an address, a network, a zone or a domain")
        cols = ("src",) if key == "src" else ("dst",) if key == "dst" else ("src", "dst")
        sql, args = [], []
        for c in cols:
            for n in nets:
                sql.append(f"in_net({c}, ?)")
                args.append(n)
        return "(" + " OR ".join(sql) + ")", args
