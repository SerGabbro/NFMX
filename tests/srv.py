# SPDX-License-Identifier: GPL-3.0-or-later
import socket, sys, threading
def tcp(s):
    while True: s.accept()[0].close()
def udp(s):
    while True:
        d, a = s.recvfrom(99); s.sendto(d, a)
for p in map(int, sys.argv[1].split(",")):
    for fam in (socket.AF_INET, socket.AF_INET6):
        for k, f in ((socket.SOCK_STREAM, tcp), (socket.SOCK_DGRAM, udp)):
            s = socket.socket(fam, k); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if fam == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind(("", p))
            if k == socket.SOCK_STREAM: s.listen(20)
            threading.Thread(target=f, args=(s,)).start()
