# SPDX-License-Identifier: GPL-3.0-or-later
"""Reads the packets that rules with logging copy to NFLOG."""
import errno
import ipaddress
import os
import socket
import struct
import time

from .common import warn
from .model import LOG_GROUP

L4 = {1: "icmp", 2: "igmp", 6: "tcp", 17: "udp", 58: "icmp"}


def parse_packet(payload):
    """(family, src, dst, proto, sport, dport) from a raw IP packet, or None."""
    if len(payload) < 20:
        return None
    ver = payload[0] >> 4
    if ver == 4:
        ihl, num = (payload[0] & 15) * 4, payload[9]
        src, dst = payload[12:16], payload[16:20]
        l4 = payload[ihl:] if not struct.unpack(">H", payload[6:8])[0] & 0x1FFF else b""
    elif ver == 6 and len(payload) >= 40:
        num, off = payload[6], 40
        src, dst = payload[8:24], payload[24:40]
        while num in (0, 43, 60) and len(payload) >= off + 2:
            num, off = payload[off], off + (payload[off + 1] + 1) * 8
        l4 = payload[off:] if num != 44 else b""
    else:
        return None
    sport = dport = None
    if num in (6, 17) and len(l4) >= 4:
        sport, dport = struct.unpack(">HH", l4[:4])
    return (ver, str(ipaddress.ip_address(src)), str(ipaddress.ip_address(dst)), L4.get(num, str(num)), sport, dport)


def _ifname(data):
    try:
        return socket.if_indextoname(struct.unpack(">I", data)[0])
    except (OSError, struct.error):
        return ""


def parse_nflog(msg):
    attrs, off = {}, 20
    while off + 4 <= len(msg):
        ln, typ = struct.unpack("HH", msg[off:off + 4])
        if ln < 4:
            break
        attrs[typ & 0x3FFF] = msg[off + 4:off + ln]
        off += (ln + 3) & ~3
    prefix = attrs.get(10, b"").rstrip(b"\0").decode("ascii", "replace")
    pkt = parse_packet(attrs.get(9, b""))
    if not prefix.startswith("r:") or not pkt:
        return None
    hook = {1: "input", 2: "forward", 3: "output"}.get(attrs.get(1, b"\0\0\0\0")[2], "?")
    fam, src, dst, proto, sport, dport = pkt
    return {"rule": prefix[2:], "hook": hook, "iif": _ifname(attrs.get(4, b"")), "oif": _ifname(attrs.get(5, b"")),
            "fam": fam, "src": src, "dst": dst, "proto": proto, "sport": sport, "dport": dport}


def nflog_loop(fw, store):
    while True:
        try:
            s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
            s.bind((0, 0))
            for attr, data in ((1, b"\x01"), (2, struct.pack(">IBB", 128, 2, 0))):
                a = struct.pack("HH", 4 + len(data), attr) + data
                a += b"\0" * (-len(a) % 4)
                body = struct.pack(">BBH", 0, 0, LOG_GROUP) + a
                s.send(struct.pack("IHHII", 16 + len(body), (4 << 8) | 1, 5, 1, 0) + body)
                err = struct.unpack("i", s.recv(4096)[16:20])[0]
                if err:
                    raise OSError(-err, os.strerror(-err))
            while True:
                try:
                    data = s.recv(1 << 17)
                except OSError as e:
                    if e.errno == errno.ENOBUFS:   # ENOBUFS: a burst was lost, go on
                        continue
                    raise
                off = 0
                while off + 16 <= len(data):
                    ln, typ = struct.unpack("IH", data[off:off + 6])
                    if ln < 16:
                        break
                    if typ == (4 << 8):
                        ev = parse_nflog(data[off:off + ln])
                        if ev:
                            ev["action"] = fw.action_of(ev["rule"])
                            store.event(ev)
                    off += (ln + 3) & ~3
        except Exception as e:  # never let logging stop the firewall
            warn("packet log:", e)
            time.sleep(5)
