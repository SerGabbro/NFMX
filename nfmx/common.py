# SPDX-License-Identifier: GPL-3.0-or-later
"""Settings and the few things every part of the daemon needs."""
import os
import sys

RUN = os.environ.get("NFMX_RUN", "/run/nfmx")
STATE = os.environ.get("NFMX_STATE", "/var/lib/nfmx")
ADMIN_GROUP = os.environ.get("NFMX_ADMIN_GROUP", "sudo")
TRY_SECONDS = int(os.environ.get("NFMX_TRY_SECONDS", "180"))
IDLE_SECONDS = int(os.environ.get("NFMX_IDLE_SECONDS", "900"))
FRESH_SECONDS = int(os.environ.get("NFMX_FRESH_SECONDS", "300"))


class Denied(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


def warn(*a):
    print(*a, file=sys.stderr, flush=True)
