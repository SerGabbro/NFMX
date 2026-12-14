# SPDX-License-Identifier: GPL-3.0-or-later
"""Names of addresses: first those given in Settings, then reverse DNS, when it is on.

A lookup never delays a packet or a search: unknown addresses go in a queue, two threads ask the
system resolver (getnameinfo of the C library), and the page gets the name at its next request."""
import ipaddress
import queue
import socket
import threading
import time

FOUND, MISSING, MOST = 3600, 900, 5000         # seconds a name, or its absence, is remembered


def worth(ip):
    """Only addresses that can have a name of their own: not multicast, broadcast, loopback or link-local."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_multicast or a.is_unspecified or a.is_loopback or a.is_link_local or str(a) == "255.255.255.255")


def clean(name, ip):
    name = name.rstrip(".").lower()
    if not name or name == ip or len(name) > 253 or not all(c.isascii() and (c.isalnum() or c in "-._") for c in name):
        return ""
    return name


def reverse(ip):
    try:
        return clean(socket.getnameinfo((ip, 0), socket.NI_NAMEREQD)[0], ip)
    except (OSError, UnicodeError, ValueError):
        return ""


class Names:
    def __init__(self, settings, lookup=reverse, workers=2):
        self.settings, self.lookup = settings, lookup
        self.cache, self.queued, self.lock, self.todo = {}, set(), threading.Lock(), queue.Queue(2000)
        for _ in range(workers):
            threading.Thread(target=self._work, daemon=True).start()

    def _work(self):
        while True:
            ip = self.todo.get()
            try:
                name = self.lookup(ip)
            except Exception:           # a name is never worth a dead thread
                name = ""
            with self.lock:
                self.queued.discard(ip)
                if len(self.cache) > MOST:
                    self.cache.clear()
                self.cache[ip] = (time.monotonic() + (FOUND if name else MISSING), name)

    def of(self, ips):
        """({address: name} known now, how many are still being looked up)."""
        out, pending, now = {}, 0, time.monotonic()
        for ip in set(ips):
            if ip in self.settings.names:
                out[ip] = self.settings.names[ip]
            elif self.settings.reverse and worth(ip):
                with self.lock:
                    hit = self.cache.get(ip)
                    if hit and hit[0] > now:
                        if hit[1]:
                            out[ip] = hit[1]
                        continue
                    if ip not in self.queued:
                        try:
                            self.todo.put_nowait(ip)
                        except queue.Full:
                            continue
                        self.queued.add(ip)
                    pending += 1
        return out, pending

    def find(self, text, part=False):
        """Addresses whose name is text, or contains it: names given by hand, and those already looked up."""
        text = text.lower().rstrip(".")
        if not text:
            return []
        known = {ip: n.lower() for ip, n in self.settings.names.items()}
        if self.settings.reverse:
            with self.lock:
                known = {ip: n for ip, (_, n) in self.cache.items() if n} | known
        hit = lambda n: text in n if part else n == text or n.split(".")[0] == text
        return sorted(ip for ip, n in known.items() if hit(n))[:100]
