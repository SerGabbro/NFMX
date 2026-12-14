# SPDX-License-Identifier: GPL-3.0-or-later
"""Root side: owns the nftables table, the rollback timer, the packet log and the sessions.
Talks JSON over a Unix socket and accepts only structured rules. The web process is a relay:
without a valid session it can do nothing."""
import contextlib
import json
import os
import socket
import sys
import threading
import time

from . import analysis, machine, model, system
from .auth import Auth
from .common import RUN, STATE, Denied, warn
from .firewall import STARTS, Firewall
from .names import Names
from .packetlog import nflog_loop
from .query import Query
from .settings import COLORS, LIMITS, Settings, clean_names, clean_tags
from .store import Store

BACKGROUND = {"state", "events", "labels"}      # requests the page makes by itself do not keep a session alive


def full_state(fw, store, settings, user, after=None):
    """Everything the page shows. One more reason a tag may not work: the zone it used is gone."""
    s, rs = fw.state(), fw.pending or fw.rules
    errors = settings.compiled(rs["zones"], fw.names())[2]
    return {**s, "user": user, "host": socket.gethostname(), "events": [] if after is None else store.after(after),
            "tags": settings.tags, "tag_errors": errors, "tag_colors": COLORS, "settings": settings.values, "limits": LIMITS,
            "names": {"reverse": settings.reverse, "custom": settings.names}}


def named(found, names):
    """The names of the addresses in an answer, and how many are still being looked up."""
    ips = {ip for e in found["events"] for ip in (e["src"], e["dst"])}
    ips |= {row[0] for key in ("sources", "targets") for row in found.get("stats", {}).get(key, [])}
    found["names"], found["names_pending"] = names.of(ips)
    return found


def handle(fw, store, auth, settings, req, names):
    op, token = req.get("op"), req.get("token", "")
    if op == "login":
        token = auth.login(str(req.get("user", "")).strip(), str(req.get("password", "")))
        return {"token": token}
    s = auth.session(token, fresh=op in ("try", "off", "clear", "settings"), touch=op not in BACKGROUND)
    if op == "logout":
        auth.logout(token)
        return {}
    if op == "touch":
        return {}
    if op == "reauth":
        auth.refresh(s, str(req.get("password", "")))
        return {}
    if op == "state":
        return full_state(fw, store, settings, s["user"], int(req.get("after", 0)))
    if op in ("events", "labels", "tags"):
        zones, rules = (fw.pending or fw.rules)["zones"], fw.names()
    if op == "events":
        q = Query(req.get("query"), zones, rules, machine.resolve, tags={t["id"]: t["name"] for t in settings.tags}, named=names.find)
        return named(store.search(q, int(req.get("before") or 0), tags=settings.compiled(zones, rules), stats=req.get("stats") is not False), names)
    if op == "labels":
        return {"rules": store.labels(settings.compiled(zones, rules))}
    if op == "clear":
        n = store.clear()
        store.audit(s["user"], "packet log cleared", f"{n} packets")
        return {"removed": n}
    if op == "history":
        return store.history()
    if op == "revision":
        return {"ruleset": model.normalize({**store.ruleset(int(req.get("rev", 0))), "format": model.FORMAT})}
    if op == "all":
        return machine.all_rules()
    if op == "check":
        clean, text = fw.check(req.get("ruleset"))
        return {"nft": text, "ruleset": clean}
    if op == "analyze":
        rs = model.normalize(req.get("ruleset"))
        return analysis.analyze(rs, machine.listeners(), machine.admin_peers(rs["admin_ports"] + ["22"]), machine.host_addrs(rs))
    if op == "simulate":
        return analysis.simulate(model.normalize(req.get("ruleset")), req.get("packet"))
    if op == "tags":
        tags = clean_tags(req.get("tags"), zones, rules)
        if tags != settings.tags:
            settings.save(tags=tags)
            store.audit(s["user"], "tags changed", ", ".join(t["name"] for t in tags))
    elif op == "names":
        reverse, custom = req.get("reverse", settings.reverse), clean_names(req.get("custom", settings.names))
        if not isinstance(reverse, bool):
            raise model.Invalid("Reverse DNS can only be on or off")
        if (reverse, custom) != (settings.reverse, settings.names):
            settings.save(reverse=reverse, names=custom)
            store.audit(s["user"], "names changed", f"reverse DNS {'on' if reverse else 'off'}, {len(custom)} given by hand")
    elif op == "settings":
        values = settings.check(req.get("values"))
        settings.save(values=values)
        store.audit(s["user"], "settings changed", ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in values.items()))
        store.prune()
    elif op == "reset":
        rid = req.get("rule")
        if rid is not None and not model.ID_RE.fullmatch(str(rid)):
            raise model.Invalid("The rule is not valid")
        fw.reset(rid, s["user"])
    elif op == "try":
        fw.try_(req.get("ruleset"), req.get("rev"), s["user"])
    elif op == "keep":
        fw.keep(s["user"])
    elif op == "revert":
        fw.revert(s["user"])
    elif op == "off":
        fw.off(s["user"])
    else:
        raise model.Invalid("Unknown request.")
    return full_state(fw, store, settings, s["user"])


def serve(fw, store, auth, settings, names, conn, slots):
    with conn:
        conn.settimeout(30)
        try:
            buf = bytearray()
            while not buf.endswith(b"\n"):
                part = conn.recv(65536)
                if not part or len(buf) > 512 * 1024:
                    return
                buf += part
            try:
                req = json.loads(buf)
                if not isinstance(req, dict):
                    raise ValueError("not an object")
                out = {"ok": True, "data": handle(fw, store, auth, settings, req, names)}
            except model.Invalid as e:
                out = {"ok": False, "code": "invalid", "error": str(e)}
            except Denied as e:
                out = {"ok": False, "code": e.code, "error": str(e)}
            except Exception as e:
                warn("request failed:", type(e).__name__, e)
                out = {"ok": False, "code": "internal", "error": "Internal error. Check: sudo journalctl -u nfmx"}
            conn.sendall(json.dumps(out).encode() + b"\n")
        except OSError:
            pass
        finally:
            slots.release()


def main():
    os.umask(0o077)
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    settings = Settings()
    store = Store(settings)
    if sys.argv[1:] == ["off"]:              # emergency switch, see nfmx-off
        fw = Firewall(store, settings)
        fw.off("console", force=True)
        print("The firewall is off.")
        return
    fw, auth, names = Firewall(store, settings), Auth(store, settings), Names(settings)
    # only now may the network start: the rules are in the kernel
    system.notify(f"READY=1\nSTATUS={fw.summary()}")
    store.audit("system", "service started", STARTS[fw.start])
    threading.Thread(target=nflog_loop, args=(fw, store), daemon=True).start()

    def clock():
        n, said = 0, [""]

        def status():
            now = fw.summary()
            if now != said[0]:
                said[0] = now
                system.notify(f"STATUS={now}")
        while True:
            time.sleep(1)
            n += 1
            for job in ([lambda: fw.tick(n), status] + ([store.prune] if n % 3600 == 60 else [])):
                try:
                    job()
                except Exception as e:       # the rollback timer must survive anything
                    warn("timer:", type(e).__name__, e)
    threading.Thread(target=clock, daemon=True).start()

    os.makedirs(RUN, exist_ok=True)
    path = os.path.join(RUN, "nfmx.sock")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(path)
    os.chmod(path, 0o660)                    # the service runs with the group of the web process
    srv.listen(32)
    slots = threading.Semaphore(32)
    while True:
        conn, _ = srv.accept()
        slots.acquire()
        threading.Thread(target=serve, args=(fw, store, auth, settings, names, conn, slots), daemon=True).start()


if __name__ == "__main__":
    main()
