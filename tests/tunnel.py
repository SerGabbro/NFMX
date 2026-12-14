# SPDX-License-Identifier: GPL-3.0-or-later
"""Stands in for systemd and ssh: starts nfmx.web on an inherited Unix socket and forwards
127.0.0.1:8899 to it, as `ssh -L 8899:/run/nfmx-web.sock` does."""
import os, socket, sys, threading
path = sys.argv[1]
u = socket.socket(socket.AF_UNIX); u.bind(path); u.listen(32)
if os.fork() == 0:
    fd = u.detach()
    if fd != 3: os.dup2(fd, 3); os.close(fd)
    os.set_inheritable(3, True)
    os.execvpe("python3", ["python3", "-m", "nfmx.web"], {**os.environ, "LISTEN_FDS": "1", "LISTEN_PID": str(os.getpid())})
def pump(a, b):
    try:
        while d := a.recv(65536): b.sendall(d)
    except OSError: pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(("127.0.0.1", 8899)); t.listen(64)
while True:
    a, _ = t.accept(); b = socket.socket(socket.AF_UNIX); b.connect(path)
    for x, y in ((a, b), (b, a)): threading.Thread(target=pump, args=(x, y), daemon=True).start()
