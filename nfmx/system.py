# SPDX-License-Identifier: GPL-3.0-or-later
"""What the daemon asks the machine, through libraries and the kernel: no external commands.

    rules       libnftables, the library behind the nft command
    addresses   getifaddrs() of the C library
    routes      /proc/net/route and /proc/net/ipv6_route
    sockets     the kernel's sock_diag netlink interface, the one ss uses, or /proc/net
    names       getaddrinfo() of the C library
"""
import ctypes as C
import ipaddress
import os
import socket
import struct
import threading

# ------------------------------------------------------------------- nftables
STATELESS, JSON, NUMERIC_PRIO = 1 << 2, 1 << 4, 1 << 8
_nft_lock = threading.Lock()
_lib = None


class Result:
    def __init__(self, returncode, stdout, stderr):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def _libnftables():
    global _lib
    if _lib is None:
        lib = C.CDLL("libnftables.so.1")
        lib.nft_ctx_new.restype, lib.nft_ctx_new.argtypes = C.c_void_p, (C.c_uint32,)
        for name, res, *args in (("nft_ctx_free", None), ("nft_ctx_buffer_output", C.c_int), ("nft_ctx_buffer_error", C.c_int),
                                 ("nft_ctx_get_output_buffer", C.c_char_p), ("nft_ctx_get_error_buffer", C.c_char_p),
                                 ("nft_ctx_output_set_flags", None, C.c_uint), ("nft_ctx_set_dry_run", None, C.c_bool),
                                 ("nft_run_cmd_from_buffer", C.c_int, C.c_char_p)):
            f = getattr(lib, name)
            f.restype, f.argtypes = res, (C.c_void_p, *args)
        _lib = lib
    return _lib


def nft(text, flags=0, check=False):
    """Run nftables commands. With check, nothing is changed: they are only verified."""
    if "\0" in text:
        return Result(1, "", "invalid text")
    with _nft_lock:                     # a context of its own for every call, one call at a time
        lib = _libnftables()
        ctx = lib.nft_ctx_new(0)
        if not ctx:
            return Result(1, "", "libnftables could not start")
        try:
            if lib.nft_ctx_buffer_output(ctx) or lib.nft_ctx_buffer_error(ctx):
                return Result(1, "", "libnftables could not start")
            lib.nft_ctx_output_set_flags(ctx, flags)
            lib.nft_ctx_set_dry_run(ctx, check)
            code = lib.nft_run_cmd_from_buffer(ctx, text.encode())
            out, err = lib.nft_ctx_get_output_buffer(ctx) or b"", lib.nft_ctx_get_error_buffer(ctx) or b""
            return Result(0 if code == 0 else 1, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"))
        finally:
            lib.nft_ctx_free(ctx)


# -------------------------------------------------------------------- systemd
def notify(text):
    """Tell systemd how the service is doing (sd_notify). Does nothing when not started by systemd."""
    path = os.environ.get("NOTIFY_SOCKET", "")
    if path[:1] not in ("/", "@"):
        return
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect("\0" + path[1:] if path[0] == "@" else path)
            s.send(text.encode())
    except OSError:
        pass


# ------------------------------------------------------------------ addresses
class _Ifaddrs(C.Structure):
    pass


_Ifaddrs._fields_ = [("next", C.POINTER(_Ifaddrs)), ("name", C.c_char_p), ("flags", C.c_uint),
                     ("addr", C.c_void_p), ("mask", C.c_void_p), ("dst", C.c_void_p), ("data", C.c_void_p)]


def _sockaddr(ptr):
    if not ptr:
        return None
    family = C.cast(ptr, C.POINTER(C.c_ushort))[0]
    if family == socket.AF_INET:
        return ipaddress.ip_address(C.string_at(ptr + 4, 4))
    if family == socket.AF_INET6:
        return ipaddress.ip_address(C.string_at(ptr + 8, 16))
    return None


def addresses():
    """[(interface, address, prefix length)] of this machine, loopback and link-local left out."""
    libc = C.CDLL("libc.so.6", use_errno=True)
    libc.getifaddrs.argtypes, libc.freeifaddrs.argtypes = (C.POINTER(C.POINTER(_Ifaddrs)),), (C.POINTER(_Ifaddrs),)
    libc.freeifaddrs.restype = None
    head, out = C.POINTER(_Ifaddrs)(), []
    if libc.getifaddrs(C.byref(head)):
        return out
    try:
        p = head
        while p:
            a, m = _sockaddr(p.contents.addr), _sockaddr(p.contents.mask)
            if a is not None and m is not None and not a.is_loopback and not a.is_link_local:
                out.append((os.fsdecode(p.contents.name), a, int(m).bit_count()))
            p = p.contents.next
    finally:
        libc.freeifaddrs(head)
    return out


# --------------------------------------------------------------------- routes
def _lines(path):
    try:
        with open(path) as f:
            return [line.split() for line in f]
    except OSError:
        return []


def _routes4():
    for f in _lines("/proc/net/route")[1:]:
        if len(f) >= 8 and int(f[3], 16) & 1:          # up
            dst, mask = (socket.ntohl(int(f[i], 16)) for i in (1, 7))
            yield f[0], dst, mask, int(f[6])


def default_devices():
    """Interfaces with a default route, IPv4 first, the preferred ones first."""
    v4 = sorted((metric, dev) for dev, dst, mask, metric in _routes4() if dst == 0 and mask == 0)
    v6 = sorted((int(f[5], 16), f[9]) for f in _lines("/proc/net/ipv6_route") if len(f) >= 10 and f[0] == "0" * 32 and f[1] == "00" and int(f[8], 16) & 1)
    return [d for d in dict.fromkeys(dev for _, dev in v4 + v6) if d != "lo"]


def route_device(address):
    """The interface that leads to an IPv4 address: longest prefix, then lowest metric."""
    ip = int(ipaddress.IPv4Address(address))
    found = [(-mask, metric, dev) for dev, dst, mask, metric in _routes4() if ip & mask == dst]
    return min(found)[2] if found else ""


# -------------------------------------------------------------------- sockets
ESTABLISHED, CLOSE, LISTEN = 1, 7, 10


def _diag(family, proto, states):
    """[(local, port, remote, cgroup id, only IPv6)] from the kernel."""
    out = []
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4) as s:
        s.settimeout(5)
        s.bind((0, 0))
        body = struct.pack("=BBBxI", family, proto, 0, sum(1 << x for x in states)) + bytes(48)
        s.send(struct.pack("=IHHII", 16 + len(body), 20, 0x301, 1, 0) + body)
        while True:
            data, off = s.recv(1 << 18), 0
            while off + 16 <= len(data):
                size, kind = struct.unpack_from("=IH", data, off)
                if size < 16:
                    raise OSError("sock_diag: damaged answer")
                if kind == 3:                              # done, with an error when the kernel cannot answer
                    err = struct.unpack_from("=i", data, off + 16)[0] if size >= 20 else 0
                    if err < 0:
                        raise OSError(-err, "sock_diag")
                    return out
                if kind == 2:                              # error
                    raise OSError(-struct.unpack_from("=i", data, off + 16)[0], "sock_diag")
                if size >= 16 + 72:
                    m = off + 16
                    port = struct.unpack_from(">H", data, m + 4)[0]
                    n = 4 if family == socket.AF_INET else 16
                    local, remote = (ipaddress.ip_address(data[m + i:m + i + n]) for i in (8, 24))
                    cgroup, only6, a = 0, False, m + 72
                    while a + 4 <= off + size:
                        ln, typ = struct.unpack_from("=HH", data, a)
                        if ln < 4:
                            break
                        if typ == 11 and ln > 4:           # IPV6_V6ONLY
                            only6 = bool(data[a + 4])
                        elif typ == 21 and ln >= 12:
                            cgroup = struct.unpack_from("=Q", data, a + 4)[0]
                        a += (ln + 3) & ~3
                    out.append((local, port, remote, cgroup, only6))
                off += (size + 3) & ~3


def _proc(family, proto, states):
    """The same from /proc, for kernels without sock_diag; cgroup and IPV6_V6ONLY are not shown there."""
    name, out = {6: "tcp", 17: "udp"}[proto] + ("6" if family == socket.AF_INET6 else ""), []
    for f in _lines("/proc/net/" + name)[1:]:
        if len(f) >= 10 and int(f[3], 16) in states:
            ends = []
            for text in f[1:3]:
                h, _, port = text.partition(":")
                raw = b"".join(struct.pack("=I", int(h[i:i + 8], 16)) for i in range(0, len(h), 8))
                ends.append((ipaddress.ip_address(raw), int(port, 16)))
            out.append((ends[0][0], ends[0][1], ends[1][0], 0, False))
    return out


def _sockets(family, proto, states):
    try:
        return _diag(family, proto, states)
    except OSError:
        return _proc(family, proto, states)


def _first_line(path):
    try:
        with open(path) as f:
            return f.readline().strip()
    except OSError:
        return ""


def _programs(wanted):
    """{cgroup id: name}: the service, or the first program of a container or a session.
    Looking inside other processes would need CAP_SYS_PTRACE, which is as good as full root."""
    out = {}
    for path, _, _ in os.walk("/sys/fs/cgroup") if wanted else ():
        try:
            number = os.stat(path).st_ino
        except OSError:
            continue
        if number in wanted:
            unit = os.path.basename(path)
            pid = _first_line(path + "/cgroup.procs")
            out[number] = unit.removesuffix(".service") if unit.endswith(".service") else _first_line(f"/proc/{pid}/comm") or unit
    return out


def published():
    """{(protocol, port): (container address, container port)} from the arguments of docker-proxy."""
    out = {}
    for pid in filter(str.isdigit, os.listdir("/proc")):
        if _first_line(f"/proc/{pid}/comm") != "docker-proxy":
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                a = f.read().decode().split("\0")
            get = lambda key: a[a.index(key) + 1]
            out[get("-proto"), int(get("-host-port"))] = ipaddress.ip_address(get("-container-ip")), int(get("-container-port"))
        except (OSError, ValueError, IndexError):
            continue
    return out


def listening():
    """[(protocol, address, port, IPv4 too, program)] of every listening TCP and UDP socket."""
    found = [(proto, family, *row) for proto, num, state in (("tcp", 6, LISTEN), ("udp", 17, CLOSE))
             for family in (socket.AF_INET, socket.AF_INET6) for row in _sockets(family, num, (state,)) if row[1]]
    names = _programs({row[5] for row in found} - {0})
    any6 = ipaddress.IPv6Address("::")
    return [(proto, local, port, family == socket.AF_INET6 and local == any6 and not only6, names.get(cgroup, "?"))
            for proto, family, local, port, _, cgroup, only6 in found]


def tcp_peers():
    """[(local port, remote address)] of every open TCP connection."""
    return [(port, getattr(remote, "ipv4_mapped", None) or remote)
            for family in (socket.AF_INET, socket.AF_INET6) for _, port, remote, _, _ in _sockets(family, 6, (ESTABLISHED,))]


# ---------------------------------------------------------------------- names
_lookups = threading.BoundedSemaphore(4)


def lookup(name, seconds=4):
    """Addresses of a name, or an empty list when the resolver is too slow."""
    if not _lookups.acquire(blocking=False):
        return []
    found = []

    def work():
        try:
            found.extend(a[4][0].split("%")[0] for a in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM))
        except (OSError, UnicodeError):
            pass
        finally:
            _lookups.release()
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(seconds)
    return [] if t.is_alive() else sorted(set(found))
