# SPDX-License-Identifier: GPL-3.0-or-later
"""The table in the kernel: confirmed rules, trials, rollback, counters."""
import hashlib
import json
import os
import threading
import time

from . import machine, model, system
from .common import STATE, warn

nft, TABLE = system.nft, f"table inet {model.TABLE}"


def difference(a, b):
    A, B, out = {r["id"]: r for r in a["rules"]}, {r["id"]: r for r in b["rules"]}, []
    out += [f"added “{r['name']}”" for i, r in B.items() if i not in A]
    out += [f"changed “{r['name']}”" for i, r in B.items() if i in A and A[i] != r]
    out += [f"deleted “{r['name']}”" for i, r in A.items() if i not in B]
    if [i for i in A if i in B] != [i for i in B if i in A]:
        out.append("reordered rules")
    out += [f"changed {k.replace('_', ' ')}" for k in ("zones", "interfaces", "admin_ports", "log_rate") if a[k] != b[k]]
    return ", ".join(out) or "no changes"


STARTS = {"early": "rules loaded before the network, no gap", "kept": "rules were already in the kernel, no gap", "late": "the network was already up when the rules were loaded",
          "failed": "the rules could not be loaded", "off": "the firewall was off"}


class Firewall:
    """The confirmed ruleset, the trial and its rollback timer."""

    def __init__(self, store, settings):
        self.store, self.settings, self.lock = store, settings, threading.RLock()
        self.counted, self.counted_one = None, {}       # since when the counters count, and the rules reset after that
        self.path = os.path.join(STATE, "state.json")
        self.pending, self.deadline, self.notice, self.digest = None, 0.0, None, None
        self.load()
        # was the machine ever reachable without rules? Measured before loading them
        kept, network = self._live() is not None, bool(system.addresses())
        # a trial interrupted by a crash or a reboot never survives: only confirmed rules load
        self.restore()
        self.start = "off" if not self.active else "failed" if self.digest is None or "could not be loaded" in (self.notice or "") else "kept" if kept else "late" if network else "early"

    def load(self):
        found = False
        for path in (self.path, self.path + ".bak"):
            try:
                with open(path) as f:
                    s = json.load(f)
                self.rules, self.active, self.rev = model.normalize(s["ruleset"]), bool(s["active"]), int(s["rev"])
                if found:
                    self.notice = "The saved rules were damaged, so the backup copy was loaded."
                return
            except FileNotFoundError:
                continue
            except (ValueError, KeyError, TypeError, model.Invalid, OSError) as e:
                found = True
                warn("cannot read", path, e)
        # nothing saved: first start, stay off. Saved but unreadable: fail closed with the ready-made rules, admin access included.
        self.rules, self.active, self.rev = machine.starter(), found, 1
        if found:
            self.rules = model.safe(self.rules)
            self.notice = "The saved rules were damaged, so only the ready-made rules are active now, admin access included."

    def save(self):
        # two identical copies, written one after the other: damage to one never loses the rules
        for path in (self.path, self.path + ".bak"):
            with open(path + ".tmp", "w") as f:
                json.dump({"ruleset": self.rules, "active": self.active, "rev": self.rev}, f, indent=1)
                f.flush()
                os.fsync(f.fileno())
            os.replace(path + ".tmp", path)
        fd = os.open(STATE, os.O_RDONLY)         # the new names must reach the disk too
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _live(self):
        r = nft(f"list {TABLE}", system.STATELESS)
        return hashlib.sha256(r.stdout.encode()).hexdigest() if r.returncode == 0 else None

    def _apply(self, text):
        r = nft(text)
        if r.returncode == 0:                    # a new table starts from zero
            self.counted, self.counted_one = time.time(), {}
        return r

    def restore(self):
        with self.lock:
            self.pending, self.deadline = None, 0.0
            if not self.active:
                nft(f"delete {TABLE}")
                self.digest = None
                return
            r = self._apply(model.generate(self.rules))
            if r.returncode:
                self.notice = "The rules could not be loaded. Check: sudo journalctl -u nfmx"
                warn("cannot load the confirmed rules:", r.stderr)
                if self._live() is None:     # nothing protects the machine: close it, keeping SSH
                    if self._apply(model.generate(model.safe(self.rules))).returncode == 0:
                        self.notice = "Your rules could not be loaded. Only the ready-made rules and SSH are active now. Check: sudo journalctl -u nfmx"
            self.digest = self._live()

    def tick(self, n):
        with self.lock:
            if self.pending is not None and time.monotonic() >= self.deadline:
                self.restore()
                self.notice = "The trial ended without confirmation, so the previous rules are back."
                self.store.audit("system", "trial expired")
            elif n % 15 == 0 and self.pending is not None:
                if self._live() is None:
                    self._apply(model.generate(self.pending))
                    self.store.audit("system", "trial rules reloaded", "the table had disappeared")
            elif n % 15 == 0 and self.active:
                live = self._live()
                if live is None:      # e.g. another tool ran "flush ruleset"
                    self.restore()
                    self.notice = "Another program removed the firewall rules. They have been loaded again."
                    self.store.audit("system", "rules reloaded", "the table had disappeared")
                elif live != self.digest:
                    self.digest = live
                    self.notice = "Another program changed the firewall rules. Run a trial to apply yours again."
                    self.store.audit("system", "external change detected")

    def check(self, rs):
        clean = model.normalize(rs)
        text = model.generate(clean)
        r = nft(text, check=True)
        if r.returncode:
            raise model.Invalid("nftables refused the rules: " + r.stderr.strip()[:400])
        return clean, text

    def summary(self):
        with self.lock:
            n = sum(r["enabled"] for r in (self.pending or self.rules)["rules"])
            if self.pending is not None:
                return f"Trial running, {n} rules of yours"
            if not self.active:
                return "Firewall off"
            return f"Firewall on, {n} rules of yours. Last start: {STARTS[self.start]}" if self.digest else "The rules are NOT loaded"

    def try_(self, rs, rev, who):
        with self.lock:
            if rev != self.rev:
                raise model.Invalid("The rules changed in another window. Reload the page.")
            if self.pending is not None:
                raise model.Invalid("A trial is already running. Keep it or go back first.")
            clean, text = self.check(rs)
            self.pending, self.deadline, self.notice = clean, time.monotonic() + self.settings.try_seconds, None
            r = self._apply(text)
            if r.returncode:
                self.restore()
                raise model.Invalid("nftables could not apply the rules: " + r.stderr.strip()[:400])
            self.store.audit(who, "trial started", difference(self.rules, clean))

    def keep(self, who):
        with self.lock:
            if self.pending is None:
                raise model.Invalid("No trial is running: the time ran out.")
            old = (self.rules, self.active, self.rev)
            self.rules, self.active, self.rev = self.pending, True, self.rev + 1
            try:
                self.save()
            except OSError as e:
                self.rules, self.active, self.rev = old
                raise model.Invalid(f"The rules could not be saved ({e.strerror}). The trial is still running.") from None
            self.pending, self.deadline, self.digest = None, 0.0, self._live()
            self.store.revision(self.rev, who, self.rules)
            self.store.audit(who, "rules kept", difference(old[0], self.rules))

    def revert(self, who):
        with self.lock:
            if self.pending is not None:
                self.restore()
                self.store.audit(who, "trial cancelled")

    def off(self, who, force=False):
        """Off, and stays off after a restart. force (the emergency switch) turns it off even if that cannot be saved."""
        with self.lock:
            old = (self.active, self.rev)
            self.active, self.rev = False, self.rev + 1
            try:
                self.save()
            except OSError as e:
                if not force:
                    self.active, self.rev = old
                    raise model.Invalid(f"The firewall could not be turned off: its state could not be saved ({e.strerror}).") from None
                warn("cannot save the state, the rules come back at the next start:", e)
            self.notice = None
            self.restore()
            self.store.audit(who, "firewall turned off")

    def counters(self):
        r, out = nft(f"list {TABLE}", system.JSON), {}
        if r.returncode == 0:
            for item in json.loads(r.stdout).get("nftables", []):
                rule = item.get("rule")
                if rule and str(rule.get("comment", "")).startswith("r:"):
                    for e in rule["expr"]:
                        if "counter" in e:
                            out[rule["comment"][2:]] = out.get(rule["comment"][2:], 0) + e["counter"]["packets"]
        return r.returncode == 0, out

    def reset(self, rid, who):
        """Counters back to zero: all of them, or those of one rule. The rules are not touched."""
        with self.lock:
            listed = nft(f"list {TABLE}", system.JSON)
            if listed.returncode:
                raise model.Invalid("The rules are not loaded, so there is nothing to reset.")
            if rid is None:
                text = f"reset rules {TABLE}"
            else:
                found = [i["rule"] for i in json.loads(listed.stdout).get("nftables", []) if i.get("rule", {}).get("comment") == f"r:{rid}"]
                if not found:
                    raise model.Invalid("This rule is not loaded, so there is nothing to reset.")
                text = "\n".join(f"reset rule inet {model.TABLE} {r['chain']} handle {int(r['handle'])}" for r in found)
            r = nft(text)
            if r.returncode:
                warn("cannot reset the counters:", r.stderr)
                raise model.Invalid("The counters could not be reset. This needs Linux 6.2 and nftables 1.0.7 or newer.")
            if rid is None:
                self.counted, self.counted_one = time.time(), {}
            else:
                self.counted_one = {**self.counted_one, rid: time.time()}
            self.store.audit(who, "counters reset", "all" if rid is None else f"of “{self.names().get(rid, rid)}”")

    def names(self):
        return {"default": "No rule matched", "fwdend": "No rule matched", "outend": "No rule matched", **{k: v[1] for k, v in model.PRESETS.items()},
                **{r["id"]: r["name"] for r in (self.pending or self.rules)["rules"]}}

    def state(self):
        with self.lock:
            loaded, counters = self.counters()
            left = max(0, int(self.deadline - time.monotonic())) if self.pending is not None else None
            return {"rev": self.rev, "active": self.active, "loaded": loaded, "ruleset": self.rules, "pending": self.pending,
                    "left": left, "counters": counters, "notice": self.notice, "try_seconds": self.settings.try_seconds, "start": self.start,
                    "counted": self.counted, "counted_one": self.counted_one,
                    "presets": [[k, *v] for k, v in model.PRESETS.items()], "ssh_presets": model.SSH_PRESETS}

    def action_of(self, rid):
        if rid == "default":
            return "drop"
        if rid in ("fwdend", "outend"):
            return "accept"
        found = next((r["action"] for r in (self.pending or self.rules)["rules"] if r["id"] == rid), None)
        return found or (model.PRESETS[rid][2] if rid in model.PRESETS else "?")
