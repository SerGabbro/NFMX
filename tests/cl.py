# SPDX-License-Identifier: GPL-3.0-or-later
import socket, sys
h, p, src, kind = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
fam = socket.AF_INET6 if ":" in h else socket.AF_INET
s = socket.socket(fam, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM); s.settimeout(0.8)
s.bind((src, 0))
try:
    s.connect((h, p))
    if kind == "udp":
        s.send(b"x"); s.recv(9)
    print("accept")
except ConnectionRefusedError: print("reject")
except TimeoutError: print("drop")
