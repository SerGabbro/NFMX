# SPDX-License-Identifier: GPL-3.0-or-later
"""Settings of the service, the tags that name packets and the names of addresses. None of them changes a rule.

A tag is a name, a colour, a filter (see query.py) and, if you want, the rules it belongs to. A tag of a rule
divides the packets of that rule only: by protocol, port, address. Every logged packet takes the first tag of its
rule that matches; if there is none, the first general tag that matches. Tags are applied when the log is read,
so old packets follow changes too."""
import ipaddress
import json
import os
import re

from . import common
from .common import STATE, warn
from .model import ID_RE, REF_RE, Invalid
from .query import Query

# name: (default, lowest, highest)
LIMITS = {
    "try_seconds": (common.TRY_SECONDS, 60, 900),
    "idle_seconds": (common.IDLE_SECONDS, 300, 3600),
    "keep_days": (14, 1, 90),
    "keep_events": (50000, 1000, 200000),
}
COLORS = ("blue", "teal", "amber", "violet", "orange", "pink", "olive", "slate")
MAX_TAGS = 40
MAX_NAMES = 500


def parse(text, zones, names):
    """The condition of one tag. It must give the same answer whenever it is asked: no domains, no time."""
    q = Query(text, zones, names)
    if not q.toks:
        raise Invalid("the filter is empty: write one, or put the tag on a rule")
    if q.hosts:
        raise Invalid("domains cannot be used in a tag, because their addresses change")
    if re.search(r"\bts\b", q.sql):
        raise Invalid("time cannot be used in a tag")
    return q.sql, q.args


def printable(value, limit, quotes=True):
    return "".join(ch if ch.isprintable() and (quotes or ch != '"') else " " for ch in str(value or "")).strip()[:limit]


def clean_tags(value, zones, names):
    if not isinstance(value, list) or len(value) > MAX_TAGS:
        raise Invalid(f"Too many tags (the limit is {MAX_TAGS})")
    out, ids, seen = [], set(), set()
    for t in value:
        if not isinstance(t, dict):
            raise Invalid("A tag is not valid")
        name = printable(t.get("name"), 30, quotes=False)
        tid, color, text = str(t.get("id", "")), t.get("color"), " ".join(str(t.get("filter", "")).split())
        rules = t.get("rules", [])
        if not name:
            raise Invalid("A tag needs a name")
        if not ID_RE.fullmatch(tid) or tid in ids or tid == "none":
            raise Invalid(f"“{name}”: the identifier is missing or repeated")
        # the same name may come back in other rules: “UDP” under two rules is two tags
        scope = (name.lower(), tuple(sorted(rules)) if isinstance(rules, list) and all(isinstance(r, str) for r in rules) else ())
        if scope in seen or name.lower() == "none":
            raise Invalid(f"“{name}” is used twice" if scope in seen else "“none” cannot be the name of a tag")
        if color not in COLORS:
            raise Invalid(f"“{name}”: unknown colour")
        if not isinstance(rules, list) or len(rules) > 60 or not all(isinstance(r, str) and REF_RE.fullmatch(r) for r in rules):
            raise Invalid(f"“{name}”: the rules it is put on are not valid")
        if text or not rules:
            try:
                parse(text, zones, names)
            except Invalid as e:
                raise Invalid(f"“{name}”: {e}") from None
        ids.add(tid)
        seen.add(scope)
        out.append({"id": tid, "name": name, "color": color, "filter": text, "rules": list(dict.fromkeys(rules))})
    return out


def clean_names(value):
    """{address: name} given by hand. They win over the names from the DNS."""
    if not isinstance(value, dict) or len(value) > MAX_NAMES:
        raise Invalid(f"Too many names (the limit is {MAX_NAMES})")
    out = {}
    for ip, name in value.items():
        try:
            key = str(ipaddress.ip_address(str(ip).strip()))
        except ValueError:
            raise Invalid(f"“{str(ip)[:40]}” is not an address: names are given to one address at a time") from None
        text = printable(name, 60)
        if not text:
            raise Invalid(f"{key} needs a name")
        out[key] = text
    return dict(sorted(out.items(), key=lambda kv: ipaddress.ip_address(kv[0]).packed.rjust(16, b"\0")))


class Settings:
    def __init__(self):
        self.path = os.path.join(STATE, "settings.json")
        self.values, self.tags, self.cache = {k: v[0] for k, v in LIMITS.items()}, [], None
        self.reverse, self.names = True, {}
        try:
            with open(self.path) as f:
                saved = json.load(f)
            self.values |= self.check(saved.get("values", {}))
            # only the shape is checked here: a tag may use a zone that does not exist any more, see compiled()
            self.tags = [{**{k: str(t[k]) for k in ("id", "name", "color", "filter")}, "rules": [str(r) for r in t.get("rules", []) if REF_RE.fullmatch(str(r))]}
                         for t in saved["tags"]][:MAX_TAGS]
            self.reverse = saved.get("reverse", True) is not False
            self.names = clean_names(saved.get("names", {}))
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError, AttributeError, Invalid) as e:
            warn("settings unreadable, using the defaults:", e)

    def __getattr__(self, name):
        if name in LIMITS:
            return self.values[name]
        raise AttributeError(name)

    @staticmethod
    def check(values):
        if not isinstance(values, dict):
            raise Invalid("The settings are not valid")
        for k, v in values.items():
            if k not in LIMITS or type(v) is not int or not LIMITS[k][1] <= v <= LIMITS[k][2]:
                raise Invalid(f"{str(k)[:20].replace('_', ' ')}: unexpected value")
        return values

    def save(self, values=None, tags=None, reverse=None, names=None):
        new = {"values": self.values if values is None else {**self.values, **values}, "tags": self.tags if tags is None else tags,
               "reverse": self.reverse if reverse is None else reverse, "names": self.names if names is None else names}
        try:
            with open(self.path + ".tmp", "w") as f:
                # defaults are not written: they may come from the environment, outside the limits
                json.dump({**new, "values": {k: v for k, v in new["values"].items() if v != LIMITS[k][0]}}, f, indent=1)
                f.flush()
                os.fsync(f.fileno())
            os.replace(self.path + ".tmp", self.path)
        except OSError as e:
            raise Invalid(f"The settings could not be saved ({e.strerror})") from None
        self.values, self.tags, self.reverse, self.names, self.cache = new["values"], new["tags"], new["reverse"], new["names"], None

    def compiled(self, zones, names):
        """(SQL of the tag of a packet, its arguments, tags that cannot be used and why)."""
        key = json.dumps((zones, names, self.tags))
        if self.cache is None or self.cache[0] != key:
            parts, args, errors = [], [], {}
            # the tags of a rule first: they are more precise than the general ones
            for t in sorted(self.tags, key=lambda t: not t["rules"]):
                try:
                    sql, a = parse(t["filter"], zones, names) if t["filter"] else ("1", [])
                except Invalid as e:
                    errors[t["id"]] = str(e)
                    continue
                if t["rules"]:
                    sql, a = f"rule IN ({','.join('?' * len(t['rules']))}) AND ({sql})", [*t["rules"], *a]
                parts.append(f"WHEN {sql} THEN ?")
                args += [*a, t["id"]]
            self.cache = key, ("CASE " + " ".join(parts) + " END" if parts else "NULL", args, errors)
        return self.cache[1]
