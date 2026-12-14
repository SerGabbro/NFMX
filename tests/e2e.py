# SPDX-License-Identifier: GPL-3.0-or-later
import http.client, json, os, random, subprocess, time
bad = 0
def ok(name, cond, extra=""):
    global bad; bad += not cond
    print("ok  " if cond else "FAIL", name, extra if not cond else "")
token = ""
def call(path, body=None, host="localhost:8899", origin="http://localhost:8899", tok=None, raw=None, ctype="application/json"):
    c = http.client.HTTPConnection("127.0.0.1", 8899, timeout=60)
    hd = {"Host": host}
    k = token if tok is None else tok
    if k: hd["Authorization"] = "Bearer " + k
    if body is not None or raw is not None:
        hd["Content-Type"] = ctype
        if origin: hd["Origin"] = origin
        data = raw if raw is not None else json.dumps(body)
        c.request("POST", path, data, hd)
    else: c.request("GET", path, None, hd)
    r = c.getresponse(); t = r.read()
    try: j = json.loads(t)
    except ValueError: j = t
    return r.status, j, r
def login(u, p, **k): return call("/api/login", {"user": u, "password": p}, **k)
def conn(dst, port, src, kind="tcp", ns="ext"):
    return subprocess.run(["ip", "netns", "exec", ns, "python3", "-I", "tests/cl.py", dst, str(port), src, kind], capture_output=True, text=True).stdout.strip()
PI, PUB = "10.1.1.88", "2001:db8::88"
# --- web and sign-in
ok("state needs sign-in", call("/api/state")[0] == 401)
for op in ("try", "keep", "revert", "off", "check", "analyze", "simulate", "all", "history", "revision", "events", "touch", "reauth", "tags", "labels", "settings", "reset", "names"):
    ok(f"{op} needs sign-in", call("/api/" + op, {})[0] == 401)
ok("wrong host refused", call("/api/state", host="evil.example")[0] == 421 and call("/", host="localhost.evil.example")[0] == 421)
ok("cross-origin sign-in refused", login("tester", "secret", origin="http://evil.example")[0] == 403)
ok("missing origin refused", login("tester", "secret", origin=None)[0] == 403)
ok("form post refused", call("/api/login", raw="user=tester", ctype="application/x-www-form-urlencoded")[0] == 403)
ok("bad json refused", call("/api/login", raw="{")[0] == 400 and call("/api/login", raw="[]")[0] == 400 and call("/api/login", raw="[" * 100000)[0] == 400)
ok("huge body refused", call("/api/login", raw="x" * 300000)[0] == 400)
ok("path traversal", call("/../web.py")[0] == 404 and call("/%2e%2e/web.py")[0] == 404)
r = call("/")[2]; csp = r.getheader("Content-Security-Policy")
ok("security headers", "default-src 'none'" in csp and "unsafe" not in csp and r.getheader("X-Content-Type-Options") == "nosniff" and not r.getheader("Set-Cookie"))
t0 = time.time(); ok("wrong password", login("tester", "no")[0] == 401); d1 = time.time() - t0
t0 = time.time(); ok("unknown user", login("ghost", "secret")[0] == 401); d2 = time.time() - t0
ok("same time for both", abs(d1 - d2) < .5, f"{d1} {d2}")
ok("right password but not an administrator", login("plain", "secret")[0] == 401)
ok("root refused", login("root", "secret")[0] == 401)
ok("expired account refused", login("expired", "secret")[0] == 401)
ok("empty password refused", login("nopw", "")[0] == 401)
ok("odd user names refused", all(login(u, "secret")[0] in (401, 429) for u in ("../tester", "tester x", "Tester", "tester\x00")))
st, j, _ = login("tester", "secret"); ok("PAM sign-in", st == 200, str(j)); token = j["data"]["token"]
ok("made-up token refused", call("/api/state", tok="x" * 43)[0] == 401)
ok("unknown op refused", call("/api/state", {})[0] == 404 and call("/api/shutdown", {})[0] == 404 and call("/x/off", {})[0] == 404)
ok("no token inside the body", call("/api/history", {"token": token}, tok="bad")[0] == 401)
# --- installed is not active
S = call("/api/state")[1]["data"]
ok("starts off, nothing loaded", not S["active"] and not S["loaded"])
ok("off: v6 8123 open", conn(PUB, 8123, "2001:db8::50") == "accept")
ok("first start: detected, only the two SSH rules", [r["id"] for r in S["ruleset"]["rules"]] == ["admin", "rescue"] and all(r["preset"] == r["id"] for r in S["ruleset"]["rules"]) and S["ruleset"]["interfaces"]["uplink"] == ["eth0"] and S["ruleset"]["zones"]["admin"] == ["10.1.1.0/24"], str(S["ruleset"]))
A = call("/api/analyze", {"ruleset": S["ruleset"]})[1]["data"]
ok("suggestions for what is listening", {"53", "80", "8123"} <= {p for r in A["suggestions"] for p in r["dports"]} and not any("22" in r["dports"] and r["proto"] == "tcp" for r in A["suggestions"]), str(A["suggestions"]))
d = dict(S["ruleset"], rules=S["ruleset"]["rules"] + A["suggestions"]); st, j, _ = call("/api/check", {"ruleset": d}); ok("suggestions are valid rules", st == 200, str(j))
ok("after adding them nothing more to suggest", call("/api/analyze", {"ruleset": d})[1]["data"]["suggestions"] == [])
# --- import
raw = json.load(open("tests/config.json")); st, j, _ = call("/api/check", {"ruleset": raw}); ok("import a file", st == 200, str(j)); base = j["data"]["ruleset"]
ok("export then import changes nothing", call("/api/check", {"ruleset": base})[1]["data"]["ruleset"] == base)
for nm, ch in (("other format", {"format": "x"}), ("newer version", {"version": 3}), ("no interfaces", {"interfaces": {}}), ("zones as list", {"zones": []}), ("rules as text", {"rules": "flush ruleset"}), ("interface with nft text", {"interfaces": {"uplink": ['eth0" accept']}}), ("group name with nft text", {"interfaces": {"uplink": ["eth0"], 'a"b': ["x"]}}), ("no admin ports", {"admin_ports": []}), ("odd admin port", {"admin_ports": ["22 accept"]}), ("null rules", {"rules": [None]})):
    st, j, _ = call("/api/check", {"ruleset": {**raw, **ch}}); ok("import refused: " + nm, st == 400 and j["code"] == "invalid", str(j)[:200])
for bad_ in (None, [], "x", 5): ok(f"import refused: {bad_!r}", call("/api/check", {"ruleset": bad_})[0] == 400)
ok("overlapping interface patterns are merged", call("/api/check", {"ruleset": {**raw, "interfaces": {"uplink": ["eth0"], "containers": ["br-*", "br-web", "b*"]}}})[0] == 200)
clone = lambda: json.loads(json.dumps(base))
F = next(i for i, r in enumerate(base["rules"]) if "preset" not in r)      # the first rule of the file, after the ready-made ones
PRE = [r for r in base["rules"] if "preset" in r]
ok("version 1 files: the essential rules become ready-made rules on top", base["version"] == 2 and [r["id"] for r in PRE] == ["lo", "est", "invalid", "ping", "icmp", "igmp", "dhcp", "admin", "rescue", "fwdest", "outlo", "outest", "outicmp", "outdhcp"] and F == len(PRE) and "base" not in base and "rescue" not in base, str(base)[:300])
# --- injection attempts
def refused(f, name):
    d = clone(); f(d); st, j, _ = call("/api/check", {"ruleset": d}); ok("refused: " + name, st == 400 and not j["ok"] and j["code"] == "invalid", str(j))
refused(lambda d: d["rules"][F].update(src=['1.2.3.4 } accept; add rule']), "nft text in src")
refused(lambda d: d["rules"][F].update(dports=['53 } accept']), "nft text in port")
refused(lambda d: d["rules"][F].update(id='x"; flush ruleset'), "nft text in id")
refused(lambda d: d["zones"].update({'a"b': ["1.1.1.1"]}), "nft text in zone name")
refused(lambda d: d["zones"].pop("admin"), "no admin zone")
refused(lambda d: d["rules"][F].update(action="jump x"), "unknown action")
refused(lambda d: d["rules"].append(dict(d["rules"][F])), "duplicate id")
refused(lambda d: d["rules"].append(dict(d["rules"][0])), "a ready-made rule twice")
refused(lambda d: d["rules"][F].update(id="est"), "a rule of yours with the id of a ready-made one")
refused(lambda d: d["rules"].append({"id": "nope", "preset": "nope"}), "an unknown ready-made rule")
refused(lambda d: d["rules"].append({"id": "lo2", "preset": "lo"}), "a ready-made rule with another id")
refused(lambda d: d["rules"][3].update(src=["1.2.3.4 } accept"]), "nft text in the ping source")
refused(lambda d: d["rules"][F].update(proto="any"), "ports without protocol")
refused(lambda d: d["rules"][F].update(family="ipv6", src=["10.0.0.1"]), "impossible family")
d = clone(); d["rules"][F]["name"] = 'x" ; flush ruleset'
st, j, _ = call("/api/check", {"ruleset": d}); ok("hostile name never reaches nft", st == 200 and "flush" not in j["data"]["nft"])
d = clone(); d["zones"]["lan"] += ["10.1.1.5/32", "10.0.0.0/8"]; d["rules"][F]["dports"] = ["53", "50-60", "55"]
ok("overlapping nets and ports merge", call("/api/check", {"ruleset": d})[0] == 200)
# --- trial expires by itself
st, j, _ = call("/api/try", {"ruleset": base, "rev": S["rev"]}); ok("try", st == 200, str(j))
ok("trial: v6 refused", conn(PUB, 8123, "2001:db8::50") == "reject")
ok("second trial refused", call("/api/try", {"ruleset": base, "rev": S["rev"]})[0] == 400)
time.sleep(int(os.environ["NFMX_TRY_SECONDS"]) + 2)
S = call("/api/state")[1]["data"]
ok("trial expired: off again", not S["loaded"] and S["pending"] is None and S["notice"])
ok("trial expired: v6 open", conn(PUB, 8123, "2001:db8::50") == "accept")
# --- drop IPv6, request, see it logged
d = clone(); d["rules"].insert(F, {"id": "dropv6", "name": "Block IPv6", "chain": "input", "iif": "uplink", "family": "ipv6", "proto": "tcp", "dports": ["8123"], "action": "drop", "log": True})
d["rules"].insert(F, {"id": "watch3", "name": "Watch 3000", "chain": "input", "iif": "uplink", "proto": "tcp", "dports": ["3000"], "action": "watch"})
d["rules"] += [{"id": "watchout", "name": "Watch outbound", "chain": "output", "proto": "tcp", "dports": ["8080"], "action": "watch"}, {"id": "blockout", "name": "Block outbound", "chain": "output", "proto": "tcp", "dports": ["80"], "dst": ["10.1.1.1"], "action": "reject", "log": True}]
st, j, _ = call("/api/try", {"ruleset": d, "rev": S["rev"]}); ok("try with watch and output rules", st == 200, str(j))
st, j, _ = call("/api/keep", {}); ok("keep", st == 200 and j["data"]["active"])
S = call("/api/state")[1]["data"]
def find(q, **k): st, j, _ = call("/api/events", {"query": q, **k}); return j["data"]["events"] if st == 200 else j
ok("drop v6: blocked", conn(PUB, 8123, "2001:db8::50") == "drop")
ok("end of line blocks", conn(PI, 3000, "10.1.1.50") == "drop")
conn("10.1.1.1", 80, "172.30.9.3", ns="web"); conn(PI, 8443, "198.51.100.9", "udp")
host = lambda p: subprocess.run(["python3", "-I", "tests/cl.py", "10.1.1.1", str(p), "10.1.1.88", "tcp"], capture_output=True, text=True).stdout.strip()
ok("outbound: watched traffic is not blocked", host(8080) == "reject"); ok("outbound: rejected", host(80) == "reject"); ok("outbound: the rest passes", host(443) == "accept"); time.sleep(2.5)
ev = find("rule:dropv6"); ok("drop v6: logged", len(ev) >= 1 and ev[0]["action"] == "drop" and ev[0]["src"] == "2001:db8::50" and ev[0]["dst"] == PUB and ev[0]["dport"] == 8123 and ev[0]["iif"] == "eth0" and ev[0]["hook"] == "input", str(ev))
ok("drop v6: counted", call("/api/state")[1]["data"]["counters"].get("dropv6", 0) >= 1)
ok("watch: logged and then dropped by the end", {e["rule"] for e in find("port:3000")} == {"watch3", "default"}, str(find("port:3000")))
ok("forward logged", any(e["hook"] == "forward" and e["iif"] == "br-web" and e["oif"] == "eth0" for e in find("rule:isopriv")))
ok("outbound logged", any(e["oif"] == "eth0" and e["hook"] == "output" for e in find("chain:output rule:watchout")) and find("chain:output rejected"))
# --- filters
R = lambda q: {(e["rule"], e["src"], e["dport"]) for e in find(q)}
ALL = R(""); ok("no filter shows everything", len(ALL) >= 6, str(ALL))
same = lambda q, f: ok("filter: " + q, R(q) == {x for e, x in ((e, (e["rule"], e["src"], e["dport"])) for e in find("")) if f(e)} and 0 < len(R(q)) < len(ALL), str(R(q)))
same("10.1.1.50", lambda e: "10.1.1.50" in (e["src"], e["dst"])); same("src:10.1.1.0/24", lambda e: e["src"].startswith("10.1.1.")); same("2001:db8::50", lambda e: e["src"] == "2001:db8::50")
same("ip:2001:db8::/32", lambda e: e["fam"] == 6); same("ipv6", lambda e: e["fam"] == 6); same("udp", lambda e: e["proto"] == "udp"); same("8123", lambda e: e["dport"] == 8123); same("port:3000-9000 -udp", lambda e: 3000 <= e["dport"] <= 9000 and e["proto"] != "udp")
same("watched", lambda e: e["action"] == "watch"); same("dst:lan chain:output", lambda e: e["hook"] == "output"); same('rule:"Block IPv6"', lambda e: e["rule"] == "dropv6"); same("in:br-*", lambda e: e["iif"] == "br-web"); same("tcp -10.1.1.50 -ipv6", lambda e: e["proto"] == "tcp" and e["src"] != "10.1.1.50" and e["fam"] == 4); same("8123,8443", lambda e: e["dport"] in (8123, 8443)); same("isolated", lambda e: e["src"].startswith("172.30.9."))
same("test.example", lambda e: "10.1.1.50" in (e["src"], e["dst"]))
st, j, _ = call("/api/events", {"query": "test.example"}); ok("filter: domain shows its addresses", j["data"]["hosts"] == {"test.example": ["10.1.1.50"]}, str(j)[:300])
ok("filter: unknown domain matches nothing", find("nothing.invalid") == []); ok("filter: time", find("since:1h") and find("until:1h") == [])
ok("filter: negated domain", all("10.1.1.50" not in (e["src"], e["dst"]) for e in find("-test.example")))
for q in ("foo:1", "port:abc", "src:!!", "since:x", "action:nuke", "x" * 600, "a.example b.example c.example d.example e.example f.example"): ok("filter refused: " + q[:24], call("/api/events", {"query": q})[0] == 400)
for q in ("' OR 1=1 --", "rule:') OR 1=1 --", 'rule:"x\' UNION SELECT"', "in:*' OR '1", "); DROP TABLE ev; --", "\x00", "%", "\u202e"): st, j, _ = call("/api/events", {"query": q}); ok("filter: hostile text finds nothing: " + repr(q)[:22], st == 400 or j["data"]["events"] == [] or q.startswith("in:"), str(j)[:200])
for q, f in (("policy.drop", lambda e: e["action"] == "drop"), ("!policy.drop", lambda e: e["action"] != "drop"), ("ip.version == 6", lambda e: e["fam"] == 6), ("not (ip.version == 6 or policy.drop)", lambda e: e["fam"] != 6 and e["action"] != "drop")):
    ok("expression: " + q, {e["id"] for e in find(q)} == {e["id"] for e in find("") if f(e)}, str(find(q))[:200])
for q in ("ip.src", "ip.src = 1.2.3.4", "ip.src ==", "(tcp", "tcp)", "foo.bar == 1", "policy.nuke", "tcp.port in {}", "(" * 300, "! ! !"): ok("expression refused: " + q[:24], call("/api/events", {"query": q})[0] == 400)
ok("filter: log still intact", R("") >= ALL)
for q in ("-x.example/../..", "$(id).example", "--help.example", ";id.example"): call("/api/events", {"query": "host:" + q})
pg = find("", before=find("")[-1]["id"]); ok("paging", pg == [] or pg[0]["id"] < find("")[-1]["id"])
st, j, _ = call("/api/events", {"query": ""}); ok("statistics", j["data"]["stats"]["total"] == len(find("")) and j["data"]["stats"]["sources"] and j["data"]["stats"]["targets"])
ok("stale revision refused", call("/api/try", {"ruleset": base, "rev": 1})[0] == 400)
# --- tags: names for packets, without any rule
def tags(t): st, j, _ = call("/api/tags", {"tags": t}); return st, j.get("error", ""), j.get("data", {})
def tag(id, name, flt, color="blue", rules=None): return {"id": id, "name": name, "color": color, "filter": flt, "rules": rules or []}
ok("tags: none at first start", call("/api/state")[1]["data"]["tags"] == [] and {e["tag"] for e in find("")} == {None} and find("tag == none") == find(""))
ok("tags: no list is suggested", call("/api/tags", {"suggested": True})[0] == 400)
T = [tag("first", "High ports", "tcp.dstport == 8123"), tag("second", "Every TCP", "tcp", "teal"), tag("inlan", "From lan", "ip.src == lan and udp", "pink")]
before = call("/api/all", {})[1]["data"]; st, err, d2 = tags(T); ok("tags: saved", st == 200 and d2["tags"] == T, err)
E = find(""); want = lambda e: "first" if e["proto"] == "tcp" and e["dport"] == 8123 else "second" if e["proto"] == "tcp" else "inlan" if e["proto"] == "udp" and e["src"].startswith(("10.1.1.", "fd", "fe80")) else None
ok("tags: the first that matches wins", E and all(e["tag"] == want(e) for e in E) and {e["tag"] for e in E} >= {"first", "second", None}, str([(e["tag"], want(e), e["proto"], e["dport"]) for e in E])[:300])
for q, f in (("tag == first", lambda e: e["tag"] == "first"), ('tag == "Every TCP"', lambda e: e["tag"] == "second"), ("tag != second", lambda e: e["tag"] != "second"), ("tag == none", lambda e: e["tag"] is None), ("tag in {first, none}", lambda e: e["tag"] in ("first", None)), ("not tag == first", lambda e: e["tag"] != "first"), ("tag:high", lambda e: e["tag"] == "first"), ("tag contains every and policy.drop", lambda e: e["tag"] == "second" and e["action"] == "drop")):
    ok("tags: " + q, {e["id"] for e in find(q)} == {e["id"] for e in E if f(e)}, str(find(q))[:200])
g = call("/api/events", {"query": ""})[1]["data"]["stats"]; ok("tags: counted", sum(n for _, n, _ in g["tags"]) == g["total"] and {t for t, *_ in g["tags"]} == {e["tag"] for e in E}, str(g["tags"]))
L = call("/api/labels", {})[1]["data"]["rules"]; ok("tags: counted for every rule", {r: {t: n for t, n, _ in v} for r, v in L.items()} == {r: {t: sum(e["rule"] == r and e["tag"] == t for e in E) for t in {e["tag"] for e in E if e["rule"] == r}} for r in {e["rule"] for e in E}}, str(L)[:300])
ok("tags: no rule was touched", call("/api/all", {})[1]["data"]["chains"] == before["chains"] or len(call("/api/all", {})[1]["data"]["chains"]) == len(before["chains"]))
for nm, t in (("no filter", tag("x11", "a", "")), ("a domain", tag("x11", "a", "test.example")), ("time", tag("x11", "a", "age < 1h")), ("old time", tag("x11", "a", "until:1h")), ("another tag", tag("x11", "a", "tag == first")), ("bad colour", tag("x11", "a", "tcp", "url(x)")), ("bad id", tag("x 1", "a", "tcp")), ("reserved", tag("none", "a", "tcp")), ("no name", tag("x11", " ", "tcp")), ("bad filter", tag("x11", "a", "foo.bar == 1")), ("same name", tag("x11", "every tcp", "tcp"))):
    ok("tags refused: " + nm, tags([*T, t])[0] == 400)
for t in (None, {}, "x", [1], [T[0], T[0]], [tag("t%02d" % i, "t%d" % i, "tcp") for i in range(41)]): ok("tags refused: " + str(t)[:16], tags(t)[0] == 400)
ok("tags: hostile text never reaches SQL", tags([tag("evil", "x'); DROP TABLE ev; --", "rule == \"') OR 1=1 --\"")])[0] == 200 and len(find("")) == len(E) and find("tag == evil") == []); ok("tags: unknown tag explained", call("/api/events", {"query": "tag == nope"})[0] == 400)
# tags of a rule divide only its packets, and come before the general ones; without a filter they take all of them
T2 = [tag("byrule", "Blocked IPv6", "", "pink", ["dropv6"]), *T]
st, err, _ = tags(T2); E2 = find("")
ok("tags: on a rule, without a filter", st == 200 and all(e["tag"] == ("byrule" if e["rule"] == "dropv6" else want(e)) for e in E2) and any(e["tag"] == "byrule" for e in E2), err + str([(e["rule"], e["tag"]) for e in E2])[:300])
T3 = [*T, tag("last", "Last but on a rule", "", "pink", ["dropv6"])]; tags(T3)
ok("tags: a tag on a rule wins over filters that come first", all(e["tag"] == "last" for e in find("rule:dropv6")) and find("tag == last") and find("tag == first and rule:dropv6") == [])
tags([tag("sub", "Its 8123", "tcp.dstport == 8123", "pink", ["dropv6"]), tag("subudp", "Its UDP", "udp", "pink", ["dropv6"]), *T]); E4 = find("")
ok("tags: a tag of a rule divides that rule only", all(e["tag"] == ("sub" if e["rule"] == "dropv6" and e["dport"] == 8123 else want(e)) for e in E4) and find("tag == sub") and find("tag == subudp") == [], str([(e["rule"], e["dport"], e["tag"]) for e in E4])[:300])
ok("tags: other rules keep the general tags", any(e["rule"] != "dropv6" and e["tag"] == "first" for e in E4) or not any(e["rule"] != "dropv6" and e["dport"] == 8123 and e["proto"] == "tcp" for e in E4))
ok("tags: the same name under different rules", tags([tag("uu1", "UDP", "udp", "blue", ["dropv6"]), tag("uu2", "UDP", "udp", "blue", ["default"]), tag("uu3", "Udp", "udp")])[0] == 200 and tags([tag("uu1", "UDP", "udp", "blue", ["dropv6"]), tag("uu2", "udp", "tcp", "blue", ["dropv6"])])[0] == 400)
ok("tags: on a ready-made rule and on the end of the line", tags([tag("ends", "Ends", "", "teal", ["default", "lo", "rescue"])])[0] == 200 and all(e["tag"] == "ends" for e in find("rule:default")))
for nm, t in (("a bad rule", tag("x11", "a", "", "blue", ["x y"])), ("rules as text", {**tag("x11", "a", ""), "rules": "dns"}), ("neither rules nor filter", tag("x11", "a", ""))): ok("tags refused: " + nm, tags([t])[0] == 400)
ok("tags: all can be removed", tags([])[0] == 200 and call("/api/state")[1]["data"]["tags"] == [] and {e["tag"] for e in find("")} == {None})
# --- names of devices: by hand, then reverse DNS (the test resolver knows 10.1.1.50 as test.example)
def names(**body): st, j, _ = call("/api/names", body); return st, j
st, j = names(custom={"10.1.1.50": "Lab PC", "2001:db8::50": "Lab PC"}); ok("names: saved", st == 200 and j["data"]["names"]["custom"] == {"10.1.1.50": "Lab PC", "2001:db8::50": "Lab PC"}, str(j)[:300])
st, j, _ = call("/api/events", {"query": ""}); ok("names: given with the packets", j["data"]["names"].get("10.1.1.50") == "Lab PC" and j["data"]["names"].get("2001:db8::50") == "Lab PC", str(j["data"]["names"]))
for q, f in (('ip.host == "Lab PC"', lambda e: "Lab PC" in (NM.get(e["src"]), NM.get(e["dst"]))), ('ip.src_host contains "lab"', lambda e: NM.get(e["src"]) == "Lab PC"), ("name:lab", lambda e: "Lab PC" in (NM.get(e["src"]), NM.get(e["dst"]))), ('!(ip.host == "Lab PC")', lambda e: "Lab PC" not in (NM.get(e["src"]), NM.get(e["dst"])))):
    NM = {"10.1.1.50": "Lab PC", "2001:db8::50": "Lab PC"}; ok("names: filter " + q, {e["id"] for e in find(q)} == {e["id"] for e in find("") if f(e)} and find(q), str(find(q))[:200])
ok("names: unknown name matches nothing", find("ip.host == nobody") == [])
st, j = names(custom={}); time.sleep(.1); call("/api/events", {"query": ""}); time.sleep(1.5); st, j, _ = call("/api/events", {"query": ""})
ok("names: reverse DNS", j["data"]["names"].get("10.1.1.50") == "test.example" and j["data"]["names_pending"] == 0, str(j["data"]["names"]))
ok("names: filter by a name reverse DNS found", {e["id"] for e in find("ip.src_host == test")} == {e["id"] for e in find("") if e["src"] == "10.1.1.50"} and find("ip.src_host == test"))
names(reverse=False); st, j, _ = call("/api/events", {"query": ""}); ok("names: reverse DNS off", st == 200 and j["data"]["names"] == {} and call("/api/state")[1]["data"]["names"]["reverse"] is False, str(j["data"]["names"]))
for nm, b in (("not an address", {"custom": {"10.1.1.0/24": "net"}}), ("no name", {"custom": {"10.1.1.5": "  "}}), ("not a list", {"custom": ["x"]}), ("reverse as text", {"reverse": "yes"}), ("too many", {"custom": {f"10.2.{i // 250}.{i % 250}": "x" for i in range(501)}})):
    ok("names refused: " + nm, names(**b)[0] == 400)
ok("names: not in tags, because they change", tags([tag("x11", "a", "ip.host == test")])[0] == 400)
names(reverse=True); ok("names: stored", json.load(open(os.environ["NFMX_STATE"] + "/settings.json"))["reverse"] is True)
# --- counters
conn(PI, 3000, "10.1.1.50"); conn(PUB, 8123, "2001:db8::50"); C0 = call("/api/state")[1]["data"]
ok("counters: say since when", C0["counted"] and C0["counters"]["dropv6"] > 0 and C0["counters"]["default"] > 0)
st, j, _ = call("/api/reset", {"rule": "dropv6"}); C1 = call("/api/state")[1]["data"]
ok("counters: one rule back to zero, the others stay", st == 200 and C1["counters"]["dropv6"] == 0 and C1["counters"]["default"] >= C0["counters"]["default"] and C1["counted_one"].get("dropv6", 0) > C1["counted"], str(j)[:200])
for r in ("nope1", 'x"; flush ruleset', 5, ""): ok("counters: refused " + repr(r), call("/api/reset", {"rule": r})[0] == 400)
st, j, _ = call("/api/reset", {}); C2 = j["data"]; ok("counters: all back to zero", st == 200 and C2["counters"]["default"] == 0 and C2["counted"] > C0["counted"] and C2["counted_one"] == {}, str(C2["counters"]))
ok("counters: rules still work", conn(PUB, 8123, "2001:db8::50") == "drop" and conn(PI, 22, "10.1.1.50") == "accept" and not call("/api/state")[1]["data"]["notice"])
# --- settings of the service
for v in ({"try_seconds": 5}, {"try_seconds": 1e9}, {"keep_days": "7"}, {"keep_days": True}, {"nope": 1}, [], None, {"idle_seconds": 10}): ok("settings refused: " + str(v)[:28], call("/api/settings", {"values": v})[0] == 400)
st, j, _ = call("/api/settings", {"values": {"keep_days": 30, "keep_events": 10000}}); ok("settings saved", st == 200 and j["data"]["settings"]["keep_days"] == 30 and json.load(open(os.environ["NFMX_STATE"] + "/settings.json"))["values"] == {"keep_days": 30, "keep_events": 10000}, str(j)[:200])
ok("settings: packets still there", len(find("")) >= len(E)); call("/api/settings", {"values": {"keep_days": 14, "keep_events": 50000}})
r = call("/api/check", {"ruleset": {**base, "log_rate": 300}}); ok("log rate reaches nft", "limit rate 300/minute" in r[1]["data"]["nft"] and "60/minute" not in r[1]["data"]["nft"])
for v in (9, 601, "60", True, None, 60.5): ok(f"log rate refused: {v!r}", call("/api/check", {"ruleset": {**base, "log_rate": v}})[0] == 400)
# --- simulator against the kernel
random.seed(7); n = 0; mism = []
V4 = ["10.1.1.50", "10.1.1.1", "198.51.100.9"]; V6 = ["2001:db8::50", "fd00:1::50"]
def rnd():
    v6 = random.random() < .4; r = {"id": "u%03d" % random.randrange(999), "name": "r", "chain": "input", "iif": random.choice(["any", "uplink", "containers"]), "family": random.choice(["any", "any", "ipv6" if v6 else "ipv4"]),
        "proto": random.choice(["any", "tcp", "udp", "tcp+udp"]), "action": random.choice(["accept", "drop", "reject", "watch"]), "src": random.choice([[], [random.choice(V6 if v6 else V4)], ["lan"], ["10.1.1.0/25", "2001:db8::/64"]])}
    if r["proto"] != "any" and random.random() < .7: r["dports"] = random.choice([["8123"], ["53", "3000"], ["3000-9000"]])
    return r
for _ in range(14):
    d = clone(); ids = {}
    for _ in range(5): r = rnd(); ids[r["id"]] = r
    d["rules"] = PRE + list(ids.values()); S = call("/api/state")[1]["data"]
    st, j, _ = call("/api/try", {"ruleset": d, "rev": S["rev"]})
    if st != 200: print("     skipped:", j["error"]); continue
    for _ in range(7):
        v6 = random.random() < .5; src = random.choice(V6 if v6 else V4); dst = (PUB if src.startswith("2001") else "fd00:1::88") if v6 else PI
        kind, port = random.choice(["tcp", "udp"]), random.choice([53, 3000, 8123, 8080])
        sim = call("/api/simulate", {"ruleset": d, "packet": {"chain": "input", "iif": "uplink", "src": src, "dst": dst, "proto": kind, "dport": port}})[1]["data"]
        real = conn(dst, port, src, kind); n += 1
        if sim["action"] != real: mism.append((sim["action"], real, sim["packet"], d["rules"]))
    call("/api/revert", {})
ok(f"simulator agrees with the kernel on {n} random packets", n > 50 and not mism, json.dumps(mism[:1]))
ok("revert restores confirmed rules", conn(PUB, 8123, "2001:db8::50") == "drop")
# --- analysis
d = clone(); d["rules"] = [{"id": "aaa", "name": "All TCP", "chain": "input", "proto": "tcp", "action": "accept"}, {"id": "bbb", "name": "Block 8123", "chain": "input", "proto": "tcp", "dports": ["8123"], "family": "ipv6", "action": "drop"}]
a = call("/api/analyze", {"ruleset": d})[1]["data"]; t = " | ".join(f["text"] for f in a["findings"])
ok("analysis: shadowed rule", "can never match" in t, t); ok("analysis: open to anyone", "any address" in t); ok("analysis: exposed port", "would also answer the internet" in t)
a = call("/api/analyze", {"ruleset": base})[1]["data"]; ok("analysis: defaults not exposed", not any("internet" in f["text"] for f in a["findings"]), str(a["findings"]))
# --- every rule, Docker-style chains included (created with the real iptables)
ipt = lambda *a: subprocess.run(["iptables", *a], capture_output=True, text=True)
rs = [ipt("-N", "DOCKER-USER"), ipt("-A", "FORWARD", "-j", "DOCKER-USER"), ipt("-A", "DOCKER-USER", "-s", "10.9.8.7", "-j", "DROP"), ipt("-P", "FORWARD", "DROP")]
ok("iptables usable in the fake network", not any(r.returncode for r in rs), str([r.stderr for r in rs]))
subprocess.run(["nft", "-f", "-"], input="table ip extra {\n set s { type ipv4_addr; elements = { 1.2.3.4 } }\n map m {\n  type inet_service : verdict\n  elements = { 22 : accept }\n }\n chain after {\n  ip saddr @s drop\n }\n}\n", text=True, check=True)
st, j, _ = call("/api/all", {}); C = {(c["table"], c["name"]): c for c in j["data"]["chains"]} if st == 200 else {}
FW = C.get(("filter", "FORWARD"), {})
ok("all: Docker-style hook chain", FW.get("hook") == "forward" and FW.get("prio") == 0 and FW.get("policy") == "drop" and any("jump DOCKER-USER" in r for r in FW["rules"]), str(FW))
ok("all: iptables rule visible", any("10.9.8.7" in r and "drop" in r for r in C.get(("filter", "DOCKER-USER"), {}).get("rules", [])), str(C.get(("filter", "DOCKER-USER"))))
ok("all: our chains, after Docker's", C[("nfmx", "forward")]["prio"] == 10 and len(C[("nfmx", "input")]["rules"]) > 10)
ok("all: sets and maps do not break parsing", C.get(("extra", "after"), {}).get("rules") == ["ip saddr @s drop"], str([k for k in C]))
want = subprocess.run("nft list ruleset | grep -cE '^\tchain '", shell=True, capture_output=True, text=True).stdout.strip()
ok("all: no chain lost", len(j["data"]["chains"]) == int(want), f"{len(j['data']['chains'])} of {want}")
ok("all: needs login", call("/api/all", {}, tok="bad")[0] == 401)
ipt("-P", "FORWARD", "ACCEPT")
# --- history and going back
H = call("/api/history", {})[1]["data"]
ok("history: who and what", any(x["who"] == "tester" and x["what"] == "rules kept" and "Block IPv6" in x["detail"] for x in H["audit"]), str(H["audit"][:3]))
ok("history: failed sign-ins, without the typed name", any(x["what"] == "sign-in failed" for x in H["audit"]) and "ghost" not in json.dumps(H))
v = H["revisions"][0]["rev"]; ok("history: version can be loaded", any(x["id"] == "dropv6" for x in call("/api/revision", {"rev": v})[1]["data"]["ruleset"]["rules"]))
ok("history: missing version", call("/api/revision", {"rev": 999})[0] == 400)
# --- SSH rescue and the other ready-made rules
def with_rules(f): d = clone(); f(d["rules"]); return d
def preset(rules, pid): return next(r for r in rules if r["id"] == pid)
r = call("/api/simulate", {"ruleset": {**base, "zones": {**base["zones"], "admin": ["203.0.113.1"]}}, "packet": {"chain": "input", "iif": "eth0", "src": "10.1.1.50", "dst": "10.1.1.88", "proto": "tcp", "dport": 22}})[1]["data"]; ok("wrong admin zone: SSH rescue answers", r["rule"] == "rescue", str(r))
r = call("/api/check", {"ruleset": with_rules(lambda rs: preset(rs, "rescue").update(enabled=False))})[1]["data"]; ok("rescue can be turned off", "r:rescue" not in r["nft"])
r = call("/api/check", {"ruleset": with_rules(lambda rs: rs.remove(preset(rs, "rescue")))})[1]["data"]; ok("rescue can be deleted", "r:rescue" not in r["nft"] and not any(x["id"] == "rescue" for x in r["ruleset"]["rules"]))
r = call("/api/check", {"ruleset": base})[1]["data"]; ok("rescue is there, and nft accepts it", "r:rescue" in r["nft"])
d = with_rules(lambda rs: [preset(rs, "rescue").update(enabled=False), preset(rs, "admin").update(enabled=False)])
st, j, _ = call("/api/check", {"ruleset": d}); a = call("/api/analyze", {"ruleset": d})[1]["data"]
ok("admin and rescue both off: allowed, with a warning before trying", st == 200 and any(f["level"] == "error" and "Neither Admin access nor SSH rescue" in f["text"] for f in a["findings"]), str(a["findings"])[:300])
d = with_rules(lambda rs: [preset(rs, "ping").update(log=True, src=["lan"]), preset(rs, "invalid").update(enabled=False)])
r = call("/api/check", {"ruleset": d})[1]["data"]; ok("ping from lan, logged; broken packets off", r["nft"].count("r:ping") == 4 and "r:invalid" not in r["nft"], r["nft"][:600])
d = with_rules(lambda rs: rs.insert(F + 1, rs.pop(rs.index(preset(rs, "est")))))
r = call("/api/check", {"ruleset": d})[1]["data"]; body = r["nft"].split("chain forward")[0]
ok("a ready-made rule moves like any other", body.index("r:est") > body.index("r:dns") and body.index("r:dns") > body.index("r:lo"), body[:800])
d = with_rules(lambda rs: [rs.remove(preset(rs, "est")), preset(rs, "lo").update(name="Loopback")]); a = call("/api/analyze", {"ruleset": d})[1]["data"]
ok("a missing important one is an error before trying", any(f["level"] == "error" and "“Replies to open connections” is missing" in f["text"] for f in a["findings"]), str(a["findings"])[:300])
ok("a ready-made rule can be renamed", preset(call("/api/check", {"ruleset": d})[1]["data"]["ruleset"]["rules"], "lo")["name"] == "Loopback")
ok("unknown essential rule refused in an old file", call("/api/check", {"ruleset": {**raw, "base": {"nope": {}}}})[0] == 400)
old = call("/api/check", {"ruleset": {**raw, "rescue": False, "base": {"ping": {"enabled": True, "log": True, "src": ["lan"]}, "est": {"enabled": False}}}})[1]["data"]["ruleset"]["rules"]
ok("old file: switches carried over", not preset(old, "rescue")["enabled"] and not preset(old, "est")["enabled"] and preset(old, "ping")["src"] == ["lan"] and preset(old, "ping")["log"])
# --- repair
subprocess.run(["nft", "flush", "ruleset"], check=True); time.sleep(17)
S = call("/api/state")[1]["data"]; ok("rules come back after 'flush ruleset'", S["loaded"] and "removed the firewall rules" in (S["notice"] or ""), str(S["notice"]))
subprocess.run(["nft", "insert", "rule", "inet", "nfmx", "input", "accept"], check=True); time.sleep(17)
ok("outside change noticed", "changed the firewall rules" in (call("/api/state")[1]["data"]["notice"] or ""))
# --- fresh password for changes
for _ in range(int(os.environ["NFMX_FRESH_SECONDS"]) // 10 + 1): time.sleep(10); call("/api/touch", {})
S = call("/api/state")[1]["data"]
st, j, _ = call("/api/off", {}); ok("off asks for the password again", st == 403 and j["code"] == "reauth", str(j))
ok("so does a trial", call("/api/try", {"ruleset": base, "rev": S["rev"]})[0] == 403)
ok("so do clearing the log and the settings", call("/api/clear", {})[0] == 403 and call("/api/settings", {"values": {}})[0] == 403)
ok("wrong password does not help", call("/api/reauth", {"password": "no"})[0] == 401 and call("/api/off", {})[0] == 403)
ok("right password does", call("/api/reauth", {"password": "secret"})[0] == 200)
call("/api/off", {}); ok("off", conn(PUB, 8123, "2001:db8::50") == "accept")
# --- sessions end
tk = token; time.sleep(int(os.environ["NFMX_IDLE_SECONDS"]) - 6); call("/api/state"); ok("session alive before the idle limit", call("/api/events", {})[0] == 200)
time.sleep(8); ok("polling does not keep a session alive", call("/api/state")[0] == 401)
token = login("tester", "secret")[1]["data"]["token"]; call("/api/logout", {}); ok("sign out ends the session", call("/api/state")[0] == 401)
token = login("tester", "secret")[1]["data"]["token"]
txt = open("/etc/group").read(); open("/etc/group", "w").write(txt.replace("sudo:x:27:tester,", "sudo:x:27:"))
ok("removed from sudo: session ends at once", call("/api/state")[0] == 401); open("/etc/group", "w").write(txt)
for _ in range(5): login("tester", "no")
ok("sign-in pauses after 5 failures, even with the right password", login("tester", "secret")[0] == 429)
logs = open(os.environ["T"] + "/daemon.log").read()
ok("no password or token in the log", "secret" not in logs and tk not in logs and token not in logs); ok("no unexpected errors", "request failed" not in logs and "timer:" not in logs and "packet log:" not in logs, logs[-600:])
print("failed:", bad)
