#!/usr/bin/env python3
"""End-to-end test in network namespaces. Needs root, iproute2, wireguard-tools
and, where the kernel has no WireGuard, WGGO=<path to wireguard-go>.

  tests/e2e.py <mpvpn-e2 binary>

  box (receiver) -- router (own line, own "internet") -- s1, s2 (VPN servers)
"""
import json, os, re, shutil, signal, socket, struct, subprocess as sp, sys, tempfile, threading, time, http.client

BIN, WGGO = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else "", os.environ.get("WGGO", "")
WHO = "9.9.9.9"

# ---- helpers that run inside a namespace ----
def serve(name):
    """The 'internet' as seen from here: every service answers with its name."""
    def tcp(port, f):
        l = socket.create_server(("0.0.0.0", port), backlog=100)
        while True:
            c, _ = l.accept(); threading.Thread(target=f, args=(c,), daemon=True).start()
    def who(c):
        try: c.recv(2000); b = name.encode(); c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
        finally: c.close()
    def reply(q):
        end = q.index(b"\0", 12) + 5
        t = struct.unpack(">H", q[end-4:end-2])[0]
        ip = socket.inet_aton({"s1": "9.9.9.9", "s2": "9.9.9.9"}.get(name, "9.9.9.9"))
        an = b"\xc0\x0c\0\1\0\1\0\0\0\1\0\4" + ip if t == 1 else b""
        n = q[13:13+q[12]].decode()
        print("dns", n, flush=True)
        return q[:2] + b"\x81\x80\0\1" + struct.pack(">H", bool(an)) + b"\0\0\0\0" + q[12:end] + an
    def dtcp(c):
        try:
            while True:
                h = c.recv(2)
                if len(h) < 2: return
                r = reply(c.recv(struct.unpack(">H", h)[0])); c.sendall(struct.pack(">H", len(r)) + r)
        except OSError: pass
        finally: c.close()
    def udp():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(0, 8, 1)  # IP_PKTINFO
        s.bind(("0.0.0.0", 53))
        while True:
            q, anc, _, a = s.recvmsg(2000, 100)
            try: s.sendmsg([reply(q)], [(0, 8, anc[0][2])], 0, a)
            except Exception as e: print("dns error", e, flush=True)
    for a in ((80, who), (443, who), (53, dtcp)): threading.Thread(target=tcp, args=a, daemon=True).start()
    udp()

if len(sys.argv) > 2 and sys.argv[1] == "--serve":
    serve(sys.argv[2])

T = tempfile.mkdtemp(prefix="e2-"); os.chmod(T, 0o755)
NS = {n: f"e2{n}" for n in ("box", "router", "s1", "s2")}
procs, failed = [], []

def sh(c, ns=None, check=True, timeout=20):
    a = (["ip", "netns", "exec", NS[ns]] if ns else []) + (c if isinstance(c, list) else ["sh", "-c", c])
    p = sp.run(a, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode: raise SystemExit(f"{c}: {p.stderr or p.stdout}")
    return p.stdout.strip()

def bg(c, ns, log):
    p = sp.Popen(["ip", "netns", "exec", NS[ns]] + c, stdout=open(f"{T}/{log}", "ab"), stderr=sp.STDOUT); procs.append(p); return p

def ok(name, cond, extra=""):
    print(("ok    " if cond else "FAIL  ") + name + (f"   [{extra}]" if extra or not cond else ""), flush=True)
    if not cond: failed.append(name)

def who(host=WHO, t=3):
    r = sh(f"curl -s -m {t} http://{host}/", "box", check=False, timeout=15)
    return r or "blocked"

def until(f, want, t=15):
    end = time.time() + t
    while True:
        v = f()
        if v == want or callable(want) and want(v) or time.time() > end: return v
        time.sleep(.3)

class U(http.client.HTTPConnection):
    def connect(self): self.sock = socket.socket(socket.AF_UNIX); self.sock.settimeout(60); self.sock.connect(f"{T}/run/api.sock")

def api(path, body=None):
    c = U("x"); c.request("GET" if body is None else "POST", "/api/" + path, None if body is None else json.dumps(body))
    r = c.getresponse(); v = json.loads(r.read())
    if r.status != 200: raise RuntimeError(v["error"])
    return v

def daemon():
    p = bg([BIN, "-dir", f"{T}/etc", "-run", f"{T}/run"], "box", "daemon.log")
    end = time.time() + 20
    while time.time() < end:
        try: api("status"); return p
        except OSError: time.sleep(.1)
    raise SystemExit("daemon does not start: " + open(f"{T}/daemon.log").read())

def cli(flag): return sh([BIN, "-dir", f"{T}/etc", "-run", f"{T}/run", flag], "box")
def resolv(): return open("/etc/netns/e2box/resolv.conf").read()
def direct_dns(): return open(f"{T}/router.log").read()
def link(a, ai, aa, b, bi, ba):
    sh(f"ip link add {ai} netns {NS[a]} type veth peer name {bi} netns {NS[b]}")
    for n, i, x in ((a, ai, aa), (b, bi, ba)): sh(f"ip addr add {x} dev {i}; ip link set {i} up", n)

def tunnel(i):
    s = f"s{i}"
    k = [sh("wg genkey") for _ in range(2)]; pub = [sp.run(["wg", "pubkey"], input=x, capture_output=True, text=True).stdout.strip() for x in k]
    open(f"{T}/k{i}", "w").write(k[0])
    if WGGO:
        bg([WGGO, "-f", f"e2wg{i}"], s, "wggo.log"); time.sleep(.7)
    else: sh(f"ip link add e2wg{i} type wireguard", s)
    sh(f"wg set e2wg{i} listen-port 51820 private-key {T}/k{i} peer {pub[1]} allowed-ips 10.9.{i}.2/32; ip addr add 10.9.{i}.1/24 dev e2wg{i}; ip link set e2wg{i} up", s)
    # tunnel 2 is AmneziaWG: junk packets, which a plain WireGuard server ignores
    junk = "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n" if i == 2 else ""
    return f"[Interface]\nPrivateKey = {k[1]}\n{junk}Address = 10.9.{i}.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = {pub[0]}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 10.1.{i}.2:51820\nPersistentKeepalive = 15\n"

def main():
    for n in NS.values():
        sp.run(["ip", "netns", "del", n], capture_output=True)
        sh(["ip", "netns", "add", n]); sh(f"ip -n {n} link set lo up")
    os.makedirs("/etc/netns/e2box", exist_ok=True)
    first = "nameserver 192.168.1.1\nsearch fritz.box\n"
    open("/etc/netns/e2box/resolv.conf", "w").write(first)
    link("box", "eth0", "192.168.1.50/24", "router", "lan", "192.168.1.1/24")
    for i in (1, 2): link("router", f"w{i}", f"10.1.{i}.1/24", f"s{i}", "e", f"10.1.{i}.2/24")
    # arp_ignore: the "internet" addresses on this router must not answer as neighbours
    sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.arp_ignore=1", "router")
    for n in ("router", "s1", "s2"): sh("ip addr add 9.9.9.9/32 dev lo; ip addr add 1.1.1.1/32 dev lo", n)
    for i in (1, 2): sh(f"ip route add default via 10.1.{i}.1", f"s{i}")
    sh("ip route add default via 192.168.1.1; sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.eth0.rp_filter=1", "box")
    for n in ("router", "s1", "s2"): bg([sys.executable, os.path.abspath(__file__), "--serve", n], n, f"{n}.log")
    confs = [tunnel(1), tunnel(2)]
    time.sleep(1)
    ok("before: direct", who() == "router", who())

    d = daemon()
    ok("installed, nothing changed", who() == "router" and resolv() == first)
    for i, c in enumerate(confs): api("tunnel/add", {"name": f"T{i+1}", "conf": c})
    api("strategy", {"name": "failover"})
    s = api("connect", {})
    ok("connected", s["connected"] and s["kill_on"], json.dumps(s["tunnels"])[:300])
    ok("through tunnel 1", until(who, "s1") == "s1", who())
    ok("own network reachable", who("192.168.1.1") == "router")
    ok("names through the tunnel", "198.18.53.2" in resolv() and who("probe1.example.com") == "s1" and "probe1" not in direct_dns())
    ok("local names from the router", (who("tv.fritz.box"), "dns tv" in direct_dns())[1])
    ok("strict rp_filter handled", sh("cat /proc/sys/net/ipv4/conf/eth0/rp_filter", "box") == "2")
    ok("multicast stays in the own network", "eth0" in sh("ip route get 239.255.255.250", "box"), sh("ip route get 239.255.255.250", "box"))
    six = sh("ip -6 route show 2000::/3; ip -6 route show table all | head -5", "box", check=False)
    if os.path.exists("/proc/net/if_inet6"): 
        ok("IPv6 refused", "unreachable" in six, six[:100])
        sh("ip -6 addr add 2001:db8:1::5/64 dev eth0 nodad; ip -6 route add default via fe80::1 dev eth0", "box")
        get6 = lambda a: sh(f"ip -6 route get {a} oif eth0 2>&1", "box", check=False)
        # a new prefix is let through with the next look at the network (3 s)
        near6 = until(lambda: get6("2001:db8:1::9"), lambda v: "dev eth0" in v, 8)
        ok("IPv6 in the own network free, tied to the card", "dev eth0" in near6, near6)
        ok("IPv6 refused, tied to the card", "nreachable" in get6("2606:4700::1111"), get6("2606:4700::1111"))
    chk = {c["id"]: c["state"] for c in api("check")}
    ok("system check", all(v == "ok" for v in chk.values()), str(chk))

    states = lambda: [t["state"] for t in api("status")["tunnels"]]
    ok("both tunnels up", until(states, ["up", "up"], 30) == ["up", "up"], str(states()))
    api("strategy", {"name": "leastconn"})
    hold = bg([sys.executable, "-c", "import socket,time; s=[socket.create_connection(('9.9.9.9',80)) for _ in range(6)]; time.sleep(1.5)\nfor c in s: c.sendall(b'x'); print(c.recv(99)[-2:].decode())"], "box", "hold.log")
    hold.wait(20); seen = open(f"{T}/hold.log").read().split()
    ok("both tunnels at once", seen.count("s1") == 3 and seen.count("s2") == 3, str(seen))
    api("strategy", {"name": "failover"})

    # programs that try to get past the tunnels
    card = lambda host="9.9.9.9": sh(f"curl -s -m 2 --interface eth0 http://{host}/", "box", check=False) or "blocked"
    def ask(name, bind=""):
        q = "import socket,sys;s=socket.socket(2,2);s.settimeout(3)\n" + bind + f"\ns.sendto(b'\\0\\1\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0\\5{name}\\7example\\3com\\0\\0\\1\\0\\1',('192.168.1.1',53));s.recv(999);print('answer')"
        return sh([sys.executable, "-c", q], "box", check=False)
    ok("tied to the network card: blocked", card() == "blocked" and card("200.1.1.1") == "blocked", card())
    ok("tied to the network card: own network reachable", card("192.168.1.1") == "router")
    ok("router asked for a name: answered through the tunnel", ask("lausc") == "answer" and "lausc" not in direct_dns() and any("lausc" in open(f"{T}/s{i}.log").read() for i in (1, 2)))
    ok("router reachable by ping", "1 received" in sh("ping -c1 -W3 192.168.1.1", "box", check=False))

    sh("ip link set e down", "s1"); t0 = time.time()
    r = until(who, "s2", 60); ok("failover to tunnel 2", r == "s2", f"{r} after {time.time()-t0:.0f} s")
    sh("ip link set e down", "s2")
    ok("all servers gone: blocked", all(who() == "blocked" for _ in range(3)))
    for i in (1, 2): sh(f"ip link set e up; ip route replace default via 10.1.{i}.1", f"s{i}")
    ok("back again", until(who, lambda v: v[0] == "s", 60)[0] == "s", who())

    open("/etc/netns/e2box/resolv.conf", "w").write("nameserver 192.168.1.1\n# dhcp\n")
    ok("DHCP rewrites resolv.conf: repaired", "198.18.53.2" in until(resolv, lambda v: "198.18" in v, 8))
    sh("ip route del 0.0.0.0/1", "box")
    ok("route deleted: nothing slips out", who() != "router")
    ok("route deleted: repaired", "mpvpn0" in until(lambda: sh("ip route get 9.9.9.9", "box", check=False), lambda v: "mpvpn0" in v, 8))
    n0 = len(re.findall("probe", direct_dns()))
    sh("ip rule del pref 5350; ip route flush table 5350", "box")
    ok("rules deleted: repaired", "5350" in until(lambda: sh("ip rule", "box"), lambda v: "5350" in v, 8) and until(who, lambda v: v[0] == "s", 40)[0] == "s", who())
    sh("ip link set eth0 down; ip link set eth0 up; ip route add default via 192.168.1.1", "box")
    ok("cable out and in", until(who, lambda v: v[0] == "s", 60)[0] == "s", who())

    # split tunneling
    rules = [{"name": "Direkt", "tunnel": "", "domains": ["direct.example.com"]}, {"name": "T2", "tunnel": "T2", "domains": ["zwei.example.com"]},
             {"name": "Programm", "tunnel": "", "programs": ["python-direct"]}]
    api("split/set", rules); time.sleep(1.2)
    ok("split: domain past the tunnels", who("www.direct.example.com") == "router" and "dns www" in direct_dns(), who("www.direct.example.com"))
    time.sleep(1.2)
    ok("split: domain through tunnel 2", who("zwei.example.com") == "s2" and "zwei" not in direct_dns())
    # all names here share one address, and the last name asked for counts
    who("andere.example.com"); time.sleep(1.2)
    shutil.copy(os.path.realpath("/usr/bin/curl"), T + "/python-direct")
    p = sh([T + "/python-direct", "-s", "-m", "3", "http://9.9.9.9/"], "box", check=False)
    ok("split: program past the tunnels", p == "router" and who("andere.example.com") == "s1", p)
    api("split/set", [])

    # crash
    d.kill(); d.wait(); time.sleep(.5)
    ok("killed: blocked", who() == "blocked" and who("1.1.1.1") == "blocked")
    ok("killed: own network reachable", who("192.168.1.1") == "router")
    ok("killed: nor tied to the card, nor by asking the router", card() == "blocked" and ask("spion") != "answer" and "spion" not in direct_dns())
    ok("killed: no name leaves", who("probe2.example.com") == "blocked" and "probe2" not in direct_dns())
    d = daemon()
    ok("restarted: connects by itself", until(who, lambda v: v[0] == "s", 40)[0] == "s", who())

    # update: no gap
    stop, gap = threading.Event(), []
    def watch():
        while not stop.is_set(): gap.append(who(t=1))
    w = threading.Thread(target=watch); w.start()
    cli("-quit"); d.wait(5); ok("update: locked in between", who() == "blocked"); d = daemon()
    until(who, lambda v: v[0] == "s", 40); stop.set(); w.join()
    ok("update: never direct", "router" not in gap and "s1" in gap, str({g: gap.count(g) for g in gap}))

    # power cut: card, routes and /run are gone, resolv.conf in flash is ours
    d.kill(); d.wait()
    sh("ip link del mpvpn0; ip route flush table main", "box")
    shutil.rmtree(f"{T}/run")
    cli("-lock")
    sh("ip addr replace 192.168.1.50/24 dev eth0; ip route replace 192.168.1.0/24 dev eth0; ip route replace default via 192.168.1.1", "box")
    ok("booting: locked before the network is there", who() == "blocked")
    d = daemon()
    ok("booted: connected", until(who, lambda v: v[0] == "s", 40)[0] == "s", who())

    # own program without the card
    leak = api("leak")
    print("      leak test:", json.dumps(leak["results"], ensure_ascii=False)[:400])
    ok("leak test sees its DNS probes", next(x for x in leak["results"] if x["id"] == "dns")["state"] == "ok")

    s = api("lock", {})
    ok("locked by hand", s["locked"] and who() == "blocked" and card() == "blocked")
    sh("ip route del 128.0.0.0/1", "box"); 
    s = api("disconnect", {})
    ok("released", not s["locked"] and who() == "router" and "192.168.1.1" in resolv(), resolv())
    ok("nothing left", not re.search("mpvpn0|unreachable|535[0-9]", sh("ip addr; ip route show table all; ip rule; ip -6 rule 2>/dev/null; true", "box")) and card() == "router" and "unreachable" not in sh("ip -6 route", "box", check=False))
    # a crash loses the old value, so start from a clean one
    sh("sysctl -qw net.ipv4.conf.eth0.rp_filter=1", "box"); api("connect", {}); api("disconnect", {})
    ok("rp_filter restored", sh("cat /proc/sys/net/ipv4/conf/eth0/rp_filter", "box") == "1")

    # without the kill switch a crash ends in a normal connection
    api("kill", {"on": False}); api("connect", {}); until(who, lambda v: v[0] == "s")
    d.kill(); d.wait(); time.sleep(.3)
    ok("no kill switch: direct after a crash", who() == "router", who())
    d = daemon(); until(who, lambda v: v[0] == "s", 40)
    api("kill", {"on": True})
    web(d)
    rss = int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{pid(d)}/status").read())[1]); print(f"      memory with 2 tunnels: {rss//1024} MB")

    if shutil.which("openvpn"): openvpn()
    else: print("      no openvpn here: not tested")

    # removal
    cli("-quit"); d.wait(5); cli("-unlock")
    ok("removed: normal connection", who() == "router" and "198.18" not in resolv(), who())

def pid(p): return p.pid

def openvpn():
    """A real OpenVPN server on s1, with user name and separate certificate files."""
    o = T + "/ovpn"; os.mkdir(o)
    ec = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30"
    sh(f"""cd {o} && openssl req -x509 {ec} -subj /CN=Test-CA -keyout ca.key -out ca.crt &&
      printf 'extendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n' > srv.ext && printf 'extendedKeyUsage=clientAuth\n' > cli.ext &&
      for x in srv cli; do openssl req {ec} -subj /CN=$x -keyout $x.key -out $x.csr && openssl x509 -req -in $x.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile $x.ext -out $x.crt; done &&
      openvpn --genkey secret ta.key && printf '#!/bin/sh\n[ "$(head -1 $1)" = nutzer ] && [ "$(tail -1 $1)" = "geheim 1" ]\n' > auth && chmod +x auth""")
    def server(proto):
        return bg(["openvpn", "--dev", "tun", "--proto", proto, "--port", "1194", "--server", "10.8.0.0", "255.255.255.0", "--ca", o + "/ca.crt", "--cert", o + "/srv.crt", "--key", o + "/srv.key", "--dh", "none",
                   "--tls-crypt", o + "/ta.key", "--data-ciphers", "CHACHA20-POLY1305:AES-256-GCM", "--auth-user-pass-verify", o + "/auth", "via-file", "--script-security", "2", "--keepalive", "2", "10", "--push", "dhcp-option DNS 1.1.1.1", "--tmp-dir", o], "s1", "openvpn.log")
    import base64
    files = [{"name": n, "data": base64.b64encode(open(f"{o}/{n}", "rb").read()).decode()} for n in ("ca.crt", "cli.crt", "cli.key", "ta.key")]
    conf = lambda proto: f"client\ndev tun\nproto {proto}\nremote 10.1.1.2 1194\nca ca.crt\ncert cli.crt\nkey cli.key\ntls-crypt ta.key\nauth-user-pass\nremote-cert-tls server\ncipher AES-256-GCM\ndata-ciphers CHACHA20-POLY1305:AES-256-GCM\n"
    for t in api("status")["tunnels"]: api("tunnel/enable", {"name": t["name"], "on": False})
    state = lambda: next(t["state"] for t in api("status")["tunnels"] if t["name"] == "O")
    for proto in ("udp", "tcp"):
        srv = server({"udp": "udp", "tcp": "tcp-server"}[proto]); time.sleep(.7)
        try: api("tunnel/add", {"name": "O", "conf": conf(proto), "files": files[1:], "user": "nutzer", "pass": "geheim 1"}); e = "accepted"
        except RuntimeError as x: e = str(x)
        ok(f"OpenVPN {proto}: missing file is named", "ca.crt" in e, e)
        api("tunnel/add", {"name": "O", "conf": conf(proto), "files": files, "user": "nutzer", "pass": "geheim 1"})
        api("connect", {})
        ok(f"OpenVPN {proto}: up", until(state, "up", 30) == "up", state())
        ok(f"OpenVPN {proto}: through the tunnel", until(who, "s1") == "s1" and who("ovpn.example.com") == "s1" and "ovpn.example" not in direct_dns(), who())
        srv.kill(); srv.wait(); ok(f"OpenVPN {proto}: server gone: blocked", who() == "blocked")
        srv = server({"udp": "udp", "tcp": "tcp-server"}[proto])
        t0 = time.time(); ok(f"OpenVPN {proto}: server back", until(who, "s1", 60) == "s1", f"{time.time()-t0:.0f} s")
        api("tunnel/remove", {"name": "O"})
        if proto == "tcp":
            api("tunnel/add", {"name": "O", "conf": conf(proto), "files": files, "user": "nutzer", "pass": "falsch"})
            until(state, "error", 20); e = str([t.get("problem") for t in api("status")["tunnels"]])
            ok("OpenVPN: wrong password is explained", "Anmeldung abgelehnt" in e, e)
            ok("OpenVPN: password never shown", "falsch" not in json.dumps(api("status")) + json.dumps(api("log")))
            api("tunnel/remove", {"name": "O"})
        srv.kill(); srv.wait()
    for t in api("status")["tunnels"]: api("tunnel/enable", {"name": t["name"], "on": True})
    ok("back on WireGuard", until(who, lambda v: v[0] == "s", 40)[0] == "s")

def web(d):
    base = "http://192.168.1.50:7878"
    def c(args): return sh(f"curl -s -m 5 -o {T}/o -w '%{{http_code}}' {args}", "router", check=False)
    ok("web: login page only", c(base + "/") == "401" and c(base + "/api/status") == "401")
    ok("web: foreign name refused", c(f"-H 'Host: evil.example' {base}/") == "403")
    p = api("pair", {})
    ok("web: address and QR code", p["url"] == base and os.path.getsize(p["qr"]) > 100, p["url"])
    ok("web: wrong code", c(f"-d code=0000000 {base}/login") == "401")
    ok("web: code opens", c(f"-c {T}/jar -d code={p['code']} {base}/login") == "303" and c(f"-b {T}/jar {base}/api/status") == "200")
    ok("web: code works once", c(f"-d code={p['code']} {base}/login") == "401")
    ok("web: no change without header", c(f"-b {T}/jar -d '{{}}' {base}/api/disconnect") == "403")
    ok("web: foreign page refused", c(f"-b {T}/jar -H 'X-MPVPN: 1' -H 'Origin: http://evil' -d '{{}}' {base}/api/disconnect") == "403")
    ok("web: change", c(f"-b {T}/jar -H 'X-MPVPN: 1' -d '{{\"on\":true}}' {base}/api/autostart") == "200")
    p = api("pair", {})
    for _ in range(5): c(f"-d code=xxxxxx {base}/login")
    ok("web: five wrong codes end the code", c(f"-d code={p['code']} {base}/login") == "401")
    ok("web: not from the internet", sh(f"curl -s -m 3 --interface 9.9.9.9 -o /dev/null -w '%{{http_code}}' {base}/", "router", check=False) in ("000", "403"))
    ok("private key never shown", "PrivateKey" not in json.dumps(api("status")) and "PrivateKey" not in json.dumps(api("log")))

try:
    main()
finally:
    for p in procs:
        p.kill()
    for n in NS.values(): sp.run(["ip", "netns", "del", n], capture_output=True)
    shutil.rmtree("/etc/netns/e2box", ignore_errors=True)
    if failed: print(f"\n{len(failed)} failed: {failed}\nlogs: {T}"); print(open(f"{T}/daemon.log").read()[-1500:]); sys.exit(1)
    print("\nlogs:", T)
