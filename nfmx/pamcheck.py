# SPDX-License-Identifier: GPL-3.0-or-later
"""Check one system password through PAM: user as argument, password on stdin.
Exit status 0 means the password is right and the account is usable. Runs as root in its
own process, so a fault in a PAM module cannot take the firewall service down."""
import ctypes as C
import os
import sys

PAM_SUCCESS, PAM_CONV_ERR, PAM_FAIL_DELAY = 0, 19, 10
PROMPT_ECHO_OFF, ERROR_MSG, TEXT_INFO = 1, 3, 4


class Message(C.Structure):
    _fields_ = [("style", C.c_int), ("msg", C.c_char_p)]


class Response(C.Structure):
    _fields_ = [("resp", C.c_void_p), ("retcode", C.c_int)]


DELAY = C.CFUNCTYPE(None, C.c_int, C.c_uint, C.c_void_p)
CONV = C.CFUNCTYPE(C.c_int, C.c_int, C.POINTER(C.POINTER(Message)), C.POINTER(C.POINTER(Response)), C.c_void_p)


class Conv(C.Structure):
    _fields_ = [("conv", CONV), ("data", C.c_void_p)]


def main():
    user, password = sys.argv[1].encode(), sys.stdin.readline().rstrip("\n").encode()
    if not password:
        return 1
    libc, pam = C.CDLL("libc.so.6"), C.CDLL("libpam.so.0")
    libc.calloc.restype, libc.calloc.argtypes = C.c_void_p, (C.c_size_t, C.c_size_t)
    libc.strdup.restype, libc.strdup.argtypes = C.c_void_p, (C.c_char_p,)
    pam.pam_start.argtypes = (C.c_char_p, C.c_char_p, C.POINTER(Conv), C.POINTER(C.c_void_p))
    pam.pam_set_item.argtypes = (C.c_void_p, C.c_int, C.c_void_p)
    for f in (pam.pam_authenticate, pam.pam_acct_mgmt, pam.pam_end):
        f.argtypes = (C.c_void_p, C.c_int)

    @CONV
    def conv(n, msgs, out, _):
        styles = [msgs[i].contents.style for i in range(n)]
        if any(s not in (PROMPT_ECHO_OFF, ERROR_MSG, TEXT_INFO) for s in styles):
            return PAM_CONV_ERR              # something other than a password was asked: refuse
        mem = libc.calloc(n, C.sizeof(Response))
        if not mem:
            return PAM_CONV_ERR
        resp = C.cast(mem, C.POINTER(Response))
        for i, s in enumerate(styles):
            if s == PROMPT_ECHO_OFF:
                resp[i].resp = libc.strdup(password)
        out[0] = resp
        return PAM_SUCCESS

    handle, c = C.c_void_p(), Conv(conv, None)
    if pam.pam_start(b"nfmx", user, C.byref(c), C.byref(handle)) != PAM_SUCCESS:
        return 1
    # PAM's random delay after a failure would tell real accounts from invented ones;
    # the service waits a fixed time instead
    no_delay = DELAY(lambda *a: None)
    if pam.pam_set_item(handle, PAM_FAIL_DELAY, C.cast(no_delay, C.c_void_p)) != PAM_SUCCESS:
        return 1
    rc = pam.pam_authenticate(handle, 1)     # 1 = PAM_DISALLOW_NULL_AUTHTOK
    if rc == PAM_SUCCESS:
        rc = pam.pam_acct_mgmt(handle, 1)
    pam.pam_end(handle, rc)
    return 0 if rc == PAM_SUCCESS else 1


if __name__ == "__main__":
    try:
        code = main()
    except Exception as e:
        print(type(e).__name__, file=sys.stderr)
        code = 1
    sys.stdout.flush()
    os._exit(code)
