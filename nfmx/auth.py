# SPDX-License-Identifier: GPL-3.0-or-later
"""Sign-in through PAM, and sessions."""
import grp
import hashlib
import os
import pwd
import re
import secrets
import subprocess
import sys
import threading
import time

from .common import ADMIN_GROUP, FRESH_SECONDS, Denied

MAX_SECONDS = 8 * 3600
PAMCHECK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pamcheck.py")


class Auth:
    """System accounts, checked by PAM in a separate short-lived process."""

    def __init__(self, store, settings):
        self.settings = settings
        self.store, self.lock = store, threading.Lock()
        self.sessions, self.fails = {}, {}
        self.slots = threading.Semaphore(2)

    @staticmethod
    def allowed(user):
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user):
            return False
        try:
            p = pwd.getpwnam(user)
            return p.pw_uid != 0 and grp.getgrnam(ADMIN_GROUP).gr_gid in os.getgrouplist(user, p.pw_gid)
        except KeyError:
            return False

    def verify(self, user, password):
        allowed = self.allowed(user)
        key = user if allowed else "?"       # never store what was typed if it is not an account
        with self.lock:
            n, until = self.fails.get(key, (0, 0.0))
            if time.monotonic() < until:
                raise Denied("busy", "Too many attempts. Wait a moment and try again.")
        if not self.slots.acquire(blocking=False):
            raise Denied("busy", "Another sign-in is in progress. Try again.")
        start = time.monotonic()
        try:
            good = False
            if allowed and 0 < len(password) <= 512 and "\0" not in password and "\n" not in password:
                r = subprocess.run([sys.executable, "-I", PAMCHECK, user], input=password + "\n", capture_output=True, text=True, timeout=20, env={"LANG": "C"})
                good = r.returncode == 0
            if not good:                     # same duration for unknown users and wrong passwords
                time.sleep(max(0.0, 2.0 - (time.monotonic() - start)))
        except subprocess.TimeoutExpired:
            good = False
        finally:
            self.slots.release()
        with self.lock:
            if good:
                self.fails.pop(key, None)
            else:
                n += 1
                self.fails[key] = (n, time.monotonic() + (min(900, 60 * 2 ** (n // 5 - 1)) if n % 5 == 0 else 0))
        if not good:
            self.store.audit(user if allowed else "unknown user", "sign-in failed")
            raise Denied("auth", "Wrong user name or password.")

    @staticmethod
    def _key(token):
        return hashlib.sha256(str(token).encode()).hexdigest()

    def login(self, user, password):
        self.verify(user, password)
        token, now = secrets.token_urlsafe(32), time.monotonic()
        with self.lock:
            self.sessions = {k: s for k, s in self.sessions.items() if self._alive(s, now)}
            if len(self.sessions) >= 10:
                del self.sessions[min(self.sessions, key=lambda k: self.sessions[k]["seen"])]
            self.sessions[self._key(token)] = {"user": user, "start": now, "seen": now, "fresh": now}
        self.store.audit(user, "signed in")
        return token

    def _alive(self, s, now):
        return now - s["seen"] < self.settings.idle_seconds and now - s["start"] < MAX_SECONDS

    def session(self, token, fresh=False, touch=False):
        now = time.monotonic()
        with self.lock:
            s = self.sessions.get(self._key(token))
            if not s or not self._alive(s, now):
                self.sessions.pop(self._key(token), None)
                raise Denied("auth", "Your session has ended. Sign in again.")
        if not self.allowed(s["user"]):      # removed from the admin group meanwhile
            self.logout(token)
            raise Denied("auth", "This account can no longer manage the firewall.")
        if touch:
            s["seen"] = now
        if fresh and now - s["fresh"] > FRESH_SECONDS:
            raise Denied("reauth", "Enter your password again to change the firewall.")
        return s

    def refresh(self, s, password):
        self.verify(s["user"], password)
        s["fresh"] = s["seen"] = time.monotonic()

    def logout(self, token):
        with self.lock:
            s = self.sessions.pop(self._key(token), None)
        if s:
            self.store.audit(s["user"], "signed out")
