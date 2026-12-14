# SPDX-License-Identifier: GPL-3.0-or-later
# run inside net.sh: kills the root service in the middle of a trial, damages files, uses the emergency switch
cat > $T/ask.py <<'P'
import json, os, socket, sys
def ask(r):
    s = socket.socket(socket.AF_UNIX); s.connect(os.environ["NFMX_RUN"] + "/nfmx.sock"); s.sendall(json.dumps(r).encode() + b"\n"); b = b""
    while not b.endswith(b"\n"): b += s.recv(65536)
    return json.loads(b)
tok = ask({"op": "login", "user": "tester", "password": "secret"})["data"]["token"]
st = ask({"op": "state", "token": tok})["data"]
if sys.argv[1] == "state": print("   active:", st["active"], "loaded:", st["loaded"], "notice:", st["notice"])
else:
    print("   try:", ask({"op": "try", "ruleset": st["ruleset"], "rev": st["rev"], "token": tok})["ok"])
    if sys.argv[1] == "keep": print("   keep:", ask({"op": "keep", "token": tok})["ok"])
P
A="python3 -I $T/ask.py"; n() { nft list tables | grep -c nfmx; }
stop() { pkill -9 -f 'nfmx\.daemon'; sleep .6; }; start() { $DROP python3 -m nfmx.daemon 2>>$T/daemon.log & sleep 2; }
echo "1. crash during a first trial";  $A try; stop; start; echo "   tables after restart (want 0): $(n)"
echo "2. kept, then crash";            $A keep; $A try 2>/dev/null; stop; start; echo "   tables (want 1): $(n)"; $A state
echo "3. state file damaged";          stop; nft flush ruleset; echo '{broken' > $NFMX_STATE/state.json; $A state 2>/dev/null; start; echo "   tables (want 1): $(n)"; $A state
echo "4. both copies damaged";         stop; nft flush ruleset; echo x > $NFMX_STATE/state.json; echo x > $NFMX_STATE/state.json.bak; start; echo "   tables (want 1): $(n)"; $A state
echo "5. log database damaged";        stop; head -c 9000 /dev/urandom > $NFMX_STATE/log.db; rm -f $NFMX_STATE/log.db-*; start; echo "   tables (want 1): $(n)"; $A state
echo "6. emergency switch, restart";   stop; python3 -m nfmx.daemon off 2>/dev/null; start; echo "   tables (want 0): $(n)"; $A state
