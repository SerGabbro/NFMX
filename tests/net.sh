#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Fake network in throwaway namespaces (no root, real firewall untouched):
#   unshare -rnm bash tests/net.sh python3 -I tests/e2e.py
mount -t tmpfs t /run; mkdir -p /run/netns; ip link set lo up
for n in ext web; do ip netns add $n; ip -n $n link set lo up; done
ip link add eth0 type veth peer name e0 netns ext; ip link set eth0 up; ip -n ext link set e0 up
ip addr add 10.1.1.88/24 dev eth0; ip -6 addr add 2001:db8::88/64 dev eth0 nodad; ip -6 addr add fd00:1::88/64 dev eth0 nodad
ip -n ext addr add 10.1.1.50/24 dev e0; ip -n ext addr add 10.1.1.1/24 dev e0; ip -n ext addr add 198.51.100.9/32 dev e0
ip -n ext -6 addr add 2001:db8::50/64 dev e0 nodad; ip -n ext -6 addr add fd00:1::50/64 dev e0 nodad
ip route add default via 10.1.1.1; ip -n ext route add 172.16.0.0/12 via 10.1.1.88
ip link add br-web type bridge; ip addr add 172.30.9.1/24 dev br-web; ip link set br-web up
ip link add vweb type veth peer name eth0 netns web; ip link set vweb master br-web up
ip -n web addr add 172.30.9.3/24 dev eth0; ip -n web link set eth0 up; ip -n web route add default via 172.30.9.1
sysctl -qw net.ipv4.ip_forward=1
T=$(mktemp -d); cd "$(dirname "$(readlink -f "$0")")/.."
# real PAM against fake accounts, visible only inside this namespace
printf '%s\n' root:x:0:0::/root:/bin/sh tester:x:1234:1234::/:/bin/sh plain:x:1235:1235::/:/bin/sh expired:x:1236:1236::/:/bin/sh nopw:x:1237:1237::/:/bin/sh > $T/passwd
printf '%s\n' root:x:0: sudo:x:27:tester,expired,nopw,root tester:x:1234: plain:x:1235: expired:x:1236: nopw:x:1237: > $T/group
H=$(openssl passwd -6 secret); printf '%s\n' "root:$H:20000::::::" "tester:$H:20000::::::" "plain:$H:20000::::::" "expired:$H:20000::::1:" "nopw::20000::::::" > $T/shadow; chmod 640 $T/shadow
cp -r /etc/pam.d $T/pam.d; printf '%s\n' 'auth requisite pam_succeed_if.so quiet uid >= 1000' '@include common-auth' 'account requisite pam_nologin.so' '@include common-account' > $T/pam.d/nfmx
printf "127.0.0.1 localhost\n10.1.1.50 test.example\n" > $T/hosts; echo "hosts: files" > $T/nsswitch.conf; printf "passwd: files\ngroup: files\nshadow: files\n" >> $T/nsswitch.conf
for f in passwd group shadow pam.d hosts nsswitch.conf; do mount --bind $T/$f /etc/$f; done
# the daemon gets the privileges of the real service and nothing else
export DROP="setpriv --bounding-set=-all,+net_admin,+audit_write --inh-caps=-all --no-new-privs"
export NFMX_RUN=$T/run NFMX_STATE=$T/state NFMX_TRY_SECONDS=${NFMX_TRY_SECONDS:-6} PYTHONDONTWRITEBYTECODE=1 T
python3 -I tests/srv.py 22,53,80,8123,8080,3000 & ip netns exec ext python3 -I tests/srv.py 80,443 &
$DROP python3 -m nfmx.daemon 2>$T/daemon.log & python3 tests/tunnel.py $T/web.sock &
sleep 2; "$@"; [ -n "$SHOWLOG" ] && cat $T/daemon.log; kill $(jobs -p); pkill -f nfmx.web; for f in passwd group shadow pam.d hosts nsswitch.conf; do umount /etc/$f; done; rm -rf $T
