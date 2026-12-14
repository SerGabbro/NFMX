#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# NFMX. Installing it does NOT turn the firewall on: you do that from the page.
#   sudo ./install.sh               install or update
#   sudo ./install.sh uninstall     remove everything (rules, services, data)
# Options by environment:  ADMIN_GROUP=wheel  FORCE=1 (ignore conflicts with other firewalls)
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
cd "$(dirname "$(readlink -f "$0")")"
LIB=/usr/local/lib/nfmx
UNITS=/etc/systemd/system
for g in sudo wheel; do [ -n "${ADMIN_GROUP:-}" ] || ! getent group $g >/dev/null || ADMIN_GROUP=$g; done

case "${1:-install}" in
install)
	getent group "${ADMIN_GROUP:-none}" >/dev/null || { echo "no admin group found: set ADMIN_GROUP"; exit 1; }
	for c in nft getent python3 systemctl; do command -v $c >/dev/null || { echo "missing command: $c"; exit 1; }; done
	python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "Python 3.11 or newer is required"; exit 1; }
	python3 -c 'import ctypes; ctypes.CDLL("libnftables.so.1"); ctypes.CDLL("libpam.so.0")' 2>/dev/null || { echo "missing library: libnftables1 or libpam0g"; exit 1; }
	for other in ufw firewalld nftables; do
		if systemctl is-enabled --quiet $other 2>/dev/null && [ -z "${FORCE:-}" ]; then
			echo "$other.service is enabled and also manages the firewall. Disable it, or run again with FORCE=1."; exit 1; fi
	done
	if sshd -T 2>/dev/null | grep -qiE '^allowstreamlocalforwarding (no|remote)$|^disableforwarding yes$'; then
		echo "sshd forbids tunnels to Unix sockets (AllowStreamLocalForwarding): the page would be unreachable."; exit 1; fi
	# the rules in use must also work with this version: otherwise stop before touching anything
	python3 -I - "$PWD" <<'PY' || { echo "Nothing was changed: the installed version keeps working."; exit 1; }
import json, sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
from nfmx import model, system
for path in ("/var/lib/nfmx/state.json", "/var/lib/nfmx/state.json.bak"):
    try:
        with open(path) as f:
            saved = json.load(f)["ruleset"]
    except (OSError, ValueError, KeyError, TypeError):
        continue
    try:
        text = model.generate(model.normalize(saved))
    except model.Invalid as e:
        sys.exit(f"The saved rules are not valid with this version: {e}")
    r = system.nft(text, check=True)
    if r.returncode:
        sys.exit("nftables refuses the saved rules with this version:\n" + r.stderr[:800])
    print("Saved rules checked with this version: ok")
    break
PY
	getent passwd nfmx >/dev/null || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin nfmx
	# root-owned copy: the files in your home are writable without sudo
	rm -rf "$LIB"; install -d -m 755 "$LIB/nfmx/static"
	install -m 644 nfmx/*.py "$LIB/nfmx/"; install -m 644 nfmx/static/* "$LIB/nfmx/static/"
	# system accounts; the service itself also requires the admin group
	if [ -f /etc/pam.d/common-auth ]; then
		printf '%s\n' 'auth requisite pam_succeed_if.so quiet uid >= 1000' '@include common-auth' 'account requisite pam_nologin.so' '@include common-account' > /etc/pam.d/nfmx
	elif [ -f /etc/pam.d/system-auth ]; then
		printf '%s\n' 'auth requisite pam_succeed_if.so quiet uid >= 1000' 'auth include system-auth' 'account requisite pam_nologin.so' 'account include system-auth' > /etc/pam.d/nfmx
	else echo "no common-auth or system-auth in /etc/pam.d: create /etc/pam.d/nfmx by hand"; fi
	cat > /usr/local/sbin/nfmx-off <<EOF
#!/bin/sh
# Emergency switch: turns the firewall off and keeps it off, also after a restart.
[ "\$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
systemctl stop nfmx.service
PYTHONPATH=$LIB PYTHONDONTWRITEBYTECODE=1 python3 -P -m nfmx.daemon off
nft delete table inet nfmx 2>/dev/null
systemctl start nfmx.service
EOF
	chmod 755 /usr/local/sbin/nfmx-off
	# PAM reads the password file as its owner; only where nobody may read it (Fedora, RHEL) one more privilege is needed
	SHADOW_CAP=""; [ "$(stat -c %a /etc/shadow)" != 0 ] || SHADOW_CAP=" CAP_DAC_READ_SEARCH"
	cat > $UNITS/nfmx.service <<EOF
[Unit]
Description=NFMX: rules, packet log and sign-in (root side)
DefaultDependencies=no
After=local-fs.target systemd-modules-load.service
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target
# it must always come back: on start it discards an unconfirmed trial
StartLimitIntervalSec=0

[Service]
# the network waits until the rules are loaded, at most 20 seconds so a fault cannot cut the machine off
Type=notify
NotifyAccess=main
TimeoutStartSec=20
ExecStart=/usr/bin/python3 -P -m nfmx.daemon
Environment=PYTHONPATH=$LIB PYTHONDONTWRITEBYTECODE=1 NFMX_ADMIN_GROUP=$ADMIN_GROUP
Restart=always
RestartSec=2
RuntimeDirectory=nfmx
RuntimeDirectoryMode=0750
StateDirectory=nfmx
StateDirectoryMode=0700
UMask=0077
Group=nfmx
CapabilityBoundingSet=CAP_NET_ADMIN CAP_AUDIT_WRITE$SHADOW_CAP
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectClock=yes
ProtectHostname=yes
ProtectControlGroups=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
MemoryMax=160M
TasksMax=80

[Install]
WantedBy=multi-user.target
EOF
	cat > $UNITS/nfmx-web.socket <<EOF
[Unit]
Description=NFMX: page socket, reached through an SSH tunnel

[Socket]
ListenStream=/run/nfmx-web.sock
SocketUser=root
SocketGroup=$ADMIN_GROUP
SocketMode=0660
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
EOF
	cat > $UNITS/nfmx-web.service <<EOF
[Unit]
Description=NFMX: web page (no privileges, no network)
After=nfmx.service
Wants=nfmx.service
Requires=nfmx-web.socket

[Service]
User=nfmx
Group=nfmx
ExecStart=/usr/bin/python3 -P -m nfmx.web
Environment=PYTHONPATH=$LIB PYTHONDONTWRITEBYTECODE=1
Restart=on-failure
CapabilityBoundingSet=
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateDevices=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
RestrictAddressFamilies=AF_UNIX
MemoryMax=128M
TasksMax=80
EOF
	systemctl daemon-reload
	systemctl stop nfmx-web.service 2>/dev/null || true
	systemctl enable --quiet nfmx.service nfmx-web.socket
	systemctl restart nfmx.service nfmx-web.socket
	sleep 1
	systemctl is-active nfmx.service nfmx-web.socket
	echo "From your computer:  ssh -N -L 8899:/run/nfmx-web.sock ${SUDO_USER:-user}@$(hostname)   then open http://localhost:8899" ;;
uninstall)
	systemctl disable --now --quiet nfmx-web.socket nfmx-web.service nfmx.service 2>/dev/null || true
	nft delete table inet nfmx 2>/dev/null || true
	rm -rf "$LIB" /var/lib/nfmx /etc/pam.d/nfmx /usr/local/sbin/nfmx-off $UNITS/nfmx.service $UNITS/nfmx-web.service $UNITS/nfmx-web.socket
	systemctl daemon-reload; userdel nfmx 2>/dev/null || true; echo "Removed." ;;
*) sed -n '3,6p' "$0"; exit 1 ;;
esac
