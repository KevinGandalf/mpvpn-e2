#!/usr/bin/env python3
"""Runs the ARM or MIPS program on a real kernel in QEMU, no hardware needed.

  tests/vm.py arm|mips <mpvpn-e2 binary> <kernel> <root folder>

The root folder needs busybox (arm: static) and, for mips, the modules in
/m/*.ko. Set WGGO=<wireguard-go> for the VPN server on this machine. Checks what
the namespace test cannot: old kernels, 32 bit, IPv6 and reboot order.

SCENE=package installs, updates and removes packages instead: the root folder
then needs opkg, a python3, /etc/rc*.d and /p/1.ipk, /p/2.ipk (newer), /p/arm.ipk.
"""
import os, shutil, socket, struct, subprocess as sp, sys, tempfile, threading
cpu, binary, kernel, root = sys.argv[1], *map(os.path.abspath, sys.argv[2:5])
INIT = r"""#!/bin/busybox sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
/bin/busybox mkdir -p /proc /sys /dev /tmp /run /etc/mpvpn-e2 /bin
/bin/busybox mount -t proc proc /proc; /bin/busybox mount -t sysfs sys /sys; if ! /bin/busybox mount -t devtmpfs dev /dev 2>/dev/null; then
	rm -f /dev/null; /bin/busybox mknod -m 666 /dev/null c 1 3; /bin/busybox mknod -m 666 /dev/urandom c 1 9
fi
/bin/busybox mount -t tmpfs tmp /tmp; /bin/busybox mount -t tmpfs run /run
/bin/busybox --install -s /bin 2>/dev/null
for m in /m/mii.ko /m/pcnet32.ko /m/tun.ko; do [ -e $m ] && insmod $m; done
date -s 2025.01.01-00:00 >/dev/null 2>&1; uname -a
ok() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; fi; }
who() { O=$(wget -q -T ${2:-6} -O - http://${1:-9.9.9.9}/ 2>/dev/null); echo ${O:-blocked}; }
B=mpvpn-e2
ip link set lo up
@SCENE@echo "--- log"; tail -n 12 /run/mpvpn-e2/log.txt
echo VMDONE; poweroff -f; reboot -f
"""

RUN = r"""cp /c/config.json /etc/mpvpn-e2/; echo @NOW@ > /etc/mpvpn-e2/clock
echo "nameserver 10.0.2.3" > /etc/resolv.conf
$B -lock; ok "locked before the network" 'ip route | grep -q "0.0.0.0/1 dev mpvpn0"'
ip addr add 10.0.2.15/24 dev eth0; ip link set eth0 up; ip route add default via 10.0.2.2
ip -6 addr add 2001:db8::5/64 dev eth0; ip -6 route add default via fe80::2 dev eth0
sleep 2
ok "blocked while booting" '[ "$(who 9.9.9.9 3)" = blocked ]'
ok "IPv6 blocked" 'ping6 -c1 -W2 2606:4700::1111 2>&1 | grep -qi unreachable'
ok "IPv6 in the own network free" 'ip -6 route | grep -q "2001:db8::/64 dev eth0"'
$B & P=$!
for i in $(seq 60); do W=$(who); [ "$W" = tunnel ] && break; sleep 1; done
ok "through the tunnel ($W)" '[ "$W" = tunnel ]'
ok "clock was set forward" '[ $(date +%Y) -ge 2026 ]'
ok "name through the tunnel" 'nslookup probe.example.com > /tmp/ns 2>&1; grep -q 9.9.9.9 /tmp/ns || { cat /tmp/ns; false; }'
ok "tied to the network card: no way out" '! ip route get 9.9.9.9 oif eth0 2>&1 | grep -q via'; ip rule
ok "tied to the network card: IPv6 blocked" '! ping6 -c1 -W2 -I eth0 2606:4700::1111 >/dev/null 2>&1 && ! ip -6 route get 2606:4700::1111 oif eth0 2>&1 | grep -q via'; ip -6 rule
ok "IPv6 still blocked for the others, own network free" 'ping6 -c1 -W2 2606:4700::1111 2>&1 | grep -qi unreachable && ip -6 route get 2001:db8::9 oif eth0 | grep -q "dev eth0"'
ok "router asked for a name: answered by the tunnel" 'nslookup probe2.example.com 10.0.2.3 > /tmp/ns 2>&1; grep -q 9.9.9.9 /tmp/ns || { cat /tmp/ns; false; }'
ok "router reachable" 'ping -c1 -W3 10.0.2.2 >/dev/null'
grep VmRSS /proc/$P/status
T=$(cut -d. -f1 /proc/uptime); wget -q -O /dev/null http://9.9.9.9/big; E=$(cut -d. -f1 /proc/uptime); echo "      4 MB in $((E-T)) s (emulated CPU)"
kill -9 $P; sleep 1
ok "killed: blocked" '[ "$(who 9.9.9.9 3)" = blocked ]'
ok "killed: IPv6 blocked" 'ping6 -c1 -W2 2606:4700::1111 2>&1 | grep -qi unreachable'
ok "killed: own network reachable" 'ping -c1 -W2 -I eth0 10.0.2.2 >/dev/null'
$B & P=$!
for i in $(seq 60); do W=$(who); [ "$W" = tunnel ] && break; sleep 1; done
ok "connected again" '[ "$W" = tunnel ]'
$B -quit; ok "ended: still locked" '[ "$(who 9.9.9.9 3)" = blocked ]'
$B -unlock
sleep 1; W=$(who); ok "unlocked: direct ($W)" '[ "$W" = direct ]'
ok "nothing left" '! ip addr | grep -q mpvpn0 && ! ip -6 route | grep -q 2000::/3 && ! ip route | grep -q unreachable && ! ip rule | grep -q 535 && ! ip -6 rule | grep -q 535 && grep -q 10.0.2.3 /etc/resolv.conf'
"""

# opkg of OpenWrt wants the three parts of the package in a tar.gz instead of ar
PACKAGE = r"""mkdir -p /var/lock /var/run; [ -d /tmp/run ] || mkdir -p /tmp/run /tmp/lock
rm -f /bin/mpvpn-e2; echo "nameserver 10.0.2.3" > /etc/resolv.conf
ip addr add 10.0.2.15/24 dev eth0; ip link set eth0 up; ip route add default via 10.0.2.2
wait_for() { for i in $(seq 40); do W=$(who); [ "$W" = $1 ] && return 0; sleep 1; done; return 1; }
opkg install /p/arm.ipk 2>&1 | head -5
ok "wrong package refused" '[ ! -e /usr/bin/mpvpn-e2 ]'
cp /c/config.json /etc/mpvpn-e2/
opkg install /p/1.ipk 2>&1 | tail -4
ok "installed and connected" 'wait_for tunnel'
ok "boot links" '[ -x /etc/rcS.d/S45mpvpn-e2-lock ] && [ -x /etc/rc3.d/S60mpvpn-e2 ]'
/etc/init.d/mpvpn-e2 status
kill -9 $(pidof mpvpn-e2); sleep 1; ok "crash: blocked" '[ "$(who 9.9.9.9 2)" = blocked ]'
ok "crash: comes back by itself" 'wait_for tunnel'
V=$(mpvpn-e2 -version)
(while [ ! -e /tmp/end ]; do who 9.9.9.9 2; done) > /tmp/seen & 
opkg install /p/2.ipk 2>&1 | tail -4
ok "updated" '[ "$(mpvpn-e2 -version)" != "$V" ] && wait_for tunnel'; touch /tmp/end; sleep 3
ok "never direct during the update" '! grep -q direct /tmp/seen'; sort /tmp/seen | uniq -c
opkg remove enigma2-plugin-extensions-mpvpn 2>&1 | tail -3
ok "removed: direct" 'wait_for direct'
ok "nothing left but the settings" '[ ! -e /usr/bin/mpvpn-e2 ] && [ ! -e /etc/rc3.d/S60mpvpn-e2 ] && [ ! -e /usr/lib/enigma2/python/Plugins/Extensions/MPVPN ] && [ -e /etc/mpvpn-e2/config.json ] && ! pidof mpvpn-e2'
"""

def run(c, **k): return sp.run(c, capture_output=True, text=True, **k).stdout.strip()

def server():
    """Tells tunnel and direct apart by the address of the caller."""
    def http(c, a):
        q = c.recv(4000); b = b"tunnel" if a[0].startswith("10.9.") else b"direct"
        if b"/big" in q: b = bytes(4 << 20)
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(b) + b); c.close()
    def dns(q):
        e = q.index(b"\0", 12) + 5; a = struct.unpack(">H", q[e-4:e-2])[0] == 1
        return q[:2] + b"\x81\x80\0\1" + (b"\0\1" if a else b"\0\0") + b"\0\0\0\0" + q[12:e] + (b"\xc0\x0c\0\1\0\1\0\0\0\1\0\4\x09\x09\x09\x09" if a else b"")
    def dtcp(c, a):
        while len(h := c.recv(2)) == 2:
            q = c.recv(struct.unpack(">H", h)[0]); r = dns(q); c.sendall(struct.pack(">H", len(r)) + r)
        c.close()
    def tcp(port, f):
        l = socket.create_server(("0.0.0.0", port))
        while True: threading.Thread(target=f, args=l.accept(), daemon=True).start()
    def dudp():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("1.1.1.1", 53))
        while True: q, a = s.recvfrom(2000); s.sendto(dns(q), a)
    threading.Thread(target=dudp, daemon=True).start()
    for x in ((80, http), (443, http), (53, dtcp)): threading.Thread(target=tcp, args=x, daemon=True).start()

if os.environ.get("INNER") != "1":  # an own network namespace for server and QEMU
    sys.exit(sp.run(["unshare", "-n", sys.executable, os.path.abspath(__file__)] + sys.argv[1:], env={**os.environ, "INNER": "1"}).returncode)

W = "wg%s" % cpu
t = tempfile.mkdtemp(prefix="e2vm-")
priv, peer = run(["wg", "genkey"]), run(["wg", "genkey"])
pub = lambda k: run(["wg", "pubkey"], input=k)
for c in ("ip link set lo up", "ip addr add 9.9.9.9/32 dev lo", "ip addr add 1.1.1.1/32 dev lo"): sp.run(c.split(), check=True)
wg = sp.Popen([os.environ["WGGO"], "-f", W], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
open(t + "/key", "w").write(priv)
sp.run(["sh", "-c", f"sleep 1; wg set {W} listen-port 51820 private-key {t}/key peer {pub(peer)} allowed-ips 10.9.1.2/32 && ip addr add 10.9.1.1/24 dev {W} && ip link set {W} up"], check=True)
server()
import json, time
conf = f"[Interface]\nPrivateKey = {peer}\nAddress = 10.9.1.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = {pub(priv)}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 10.0.2.2:51820\n"
r = t + "/root"; shutil.copytree(root, r, symlinks=True)
os.makedirs(r + "/c", exist_ok=True); os.makedirs(r + "/bin", exist_ok=True)
json.dump({"tunnels": [{"name": "T1", "conf": conf, "enabled": True}], "strategy": "failover", "kill_switch": True, "autostart": True, "connected": True}, open(r + "/c/config.json", "w"))
open(r + "/init", "w").write(INIT.replace("@SCENE@", PACKAGE if os.environ.get("SCENE") == "package" else RUN).replace("@NOW@", str(int(time.time())))); os.chmod(r + "/init", 0o755)
shutil.copy(binary, r + "/bin/mpvpn-e2"); os.chmod(r + "/bin/mpvpn-e2", 0o755)
if cpu == "mips":  # its kernel takes no initrd
    os.makedirs(r + "/dev", exist_ok=True)
    if not os.path.exists(r + "/dev/console"): os.mknod(r + "/dev/console", 0o20600, os.makedev(5, 1))
    sp.run(["mke2fs", "-q", "-t", "ext4", "-d", r, t + "/disk", "96M"], check=True)
else: sp.run(f"cd {r} && find . | cpio -o -H newc --quiet | gzip -1 > {t}/initrd", shell=True, check=True)
nic = {"arm": "virtio-net-device", "mips": "pcnet"}[cpu]
q = {"arm": ["qemu-system-arm", "-M", "virt", "-cpu", "cortex-a15", "-append", "console=ttyAMA0 quiet panic=-1"],
     "mips": ["qemu-system-mipsel", "-M", "malta", "-cpu", "24Kc", "-append", "console=ttyS0 quiet panic=-1 root=/dev/sda rw init=/init", "-drive", f"file={t}/disk,format=raw"]}[cpu]
q += ["-m", "256", "-nographic", "-no-reboot", "-kernel", kernel] + (["-initrd", t + "/initrd"] if cpu == "arm" else []) + [ "-netdev", "user,id=n", "-device", nic + ",netdev=n"]
bad = 1
p = sp.Popen(q, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT, text=True, errors="replace")
killer = threading.Timer(int(os.environ.get("LIMIT", "150")), p.kill); killer.start()
seen = ""
for l in p.stdout:
    print(l, end="", flush=True); seen += l
    if "VMDONE" in l: bad = int("FAIL" in seen); p.kill()
killer.cancel(); wg.kill(); shutil.rmtree(t)
sys.exit(bad)
