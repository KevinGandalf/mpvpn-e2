#!/usr/bin/env python3
"""Runs the TV plugin against a real service, with stand-ins for Enigma2.
  tests/plugin_test.py <mpvpn-e2 binary for this machine>   (needs no root)"""
import json, os, re, subprocess, sys, tempfile, time, types
import xml.etree.ElementTree as ET
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = tempfile.mkdtemp()

def module(name, **k):
    m = types.ModuleType(name); m.__dict__.update(k); sys.modules[name] = m
    if "." in name:
        p = name.rsplit(".", 1)[0]
        if p not in sys.modules: module(p)
    return m

class Timer:
    def __init__(self): self.callback = []
    def start(self, ms, once=False): pass
    def stop(self): pass
class Size:
    def width(self): return 1920
class Desktop:
    def size(self): return Size()
class Failure:
    def __init__(self, e): self.e = e
    def getErrorMessage(self): return str(self.e)
    def printTraceback(self): raise self.e
class Deferred:  # at once instead of in a thread
    def __init__(self, f, a, k):
        try: self.v, self.bad = f(*a, **k), None
        except Exception as e: self.v, self.bad = None, Failure(e)
    def addCallbacks(self, ok, bad):
        (bad(self.bad) if self.bad else ok(self.v)); self.bad = None; return self
    def addCallback(self, ok): ok(self.v); return self
    def addErrback(self, f): return self
class Widget:
    def __init__(self, *a): self.text = a[0] if a else ""; self.instance = self; self.list = []
    def setText(self, t): assert isinstance(t, str); self.text = t
    def setPixmap(self, p): self.pixmap = p
    def setList(self, l): self.list = l
    def getCurrent(self): return self.list[self.at] if self.list else None
    def getCurrentIndex(self): return getattr(self, "at", 0)
    def setCurrentIndex(self, i): self.at = i
class ActionMap:
    def __init__(self, contexts, actions, prio=0): self.actions = actions
class Screen(dict):
    def __init__(self, session): self.session, self.onClose, self.onLayoutFinish, self.closed = session, [], [], False
    def setTitle(self, t): pass
    def close(self): self.closed = True; [f() for f in self.onClose]
class MessageBox: TYPE_ERROR, TYPE_INFO, TYPE_YESNO = 1, 2, 3
class ChoiceBox: pass
class VirtualKeyBoard: pass
class Entry(list):
    value = ["/etc/x"]
    def save(self): self.saved = True
class PluginDescriptor:
    WHERE_PLUGINMENU, WHERE_EXTENSIONSMENU, WHERE_SESSIONSTART = 1, 2, 3
    def __init__(self, **k): self.__dict__.update(k)
backup = Entry()
module("enigma", eTimer=Timer, getDesktop=lambda n: Desktop())
module("twisted.internet", threads=types.SimpleNamespace(deferToThread=lambda f, *a, **k: Deferred(f, a, k)))
for n, c in (("ActionMap", ActionMap), ("Label", Widget), ("MenuList", Widget), ("Pixmap", Widget)): module("Components." + n, **{n: c})
module("Components.config", config=types.SimpleNamespace(plugins=types.SimpleNamespace(configurationbackup=types.SimpleNamespace(backupdirs=backup))))
module("Screens.ChoiceBox", ChoiceBox=ChoiceBox); module("Screens.VirtualKeyBoard", VirtualKeyBoard=VirtualKeyBoard); module("Screens.MessageBox", MessageBox=MessageBox); module("Screens.Screen", Screen=Screen)
module("Tools.LoadPixmap", LoadPixmap=lambda p, cached: open(p, "rb").read()[:4])
module("Plugins.Plugin", PluginDescriptor=PluginDescriptor)

class Session:
    def __init__(self): self.log, self.answers = [], []
    def open(self, cls, *a, **k):
        self.log.append((cls, a, k)); self.last = None
        if issubclass(cls, Screen):
            s = cls(self, *a); check(s); [f() for f in s.onLayoutFinish]; self.last = s
        return self.last
    def openWithCallback(self, cb, cls, *a, **k):
        self.log.append((cls, a, k)); want = self.answers.pop(0)
        cb(next(e for e in k["list"] if want in e[0]) if cls is ChoiceBox else want)

def check(s):
    x = ET.fromstring(s.skin); names = {w.get("name") for w in x}
    assert names == set(s) - {"actions"}, names ^ set(s)
    for w in x:
        assert re.fullmatch(r"\d+,\d+", w.get("position")) and re.fullmatch(r"\d+,\d+", w.get("size")), w.attrib
        a, b = [[int(v) for v in w.get(k).split(",")] for k in ("position", "size")]
        assert all(p + q <= m for p, q, m in zip(a, b, map(int, x.get("size").split(",")))), w.attrib
        assert "|" not in (w.get("font") or "")

sys.path.insert(0, ROOT + "/plugin")
import MPVPN.client as client, MPVPN.ui as ui, MPVPN.plugin as plugin
client.SOCKET = T + "/run/api.sock"; client.FOLDERS = (T + "/usb",)
d = Session()
m = d.open(ui.MPVPNMain)
assert "antwortet nicht" in m["state_red"].text and m["list"].list == [], "service off"
m["actions"].actions["green"]()  # nothing may happen
p = subprocess.Popen([sys.argv[1], "-dir", T + "/etc", "-run", T + "/run"])
try:
    for _ in range(50):
        if os.path.exists(client.SOCKET): break
        time.sleep(.1)
    time.sleep(.3); m.refresh()
    assert "Nicht verbunden" in m["state_yellow"].text and "Noch kein Tunnel" in m["detail"].text, m["state_yellow"].text
    m["actions"].actions["ok"](); assert "Keine WireGuard- oder" in d.log[-1][1][0]
    os.mkdir(T + "/usb")
    key = "aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28="
    open(T + "/usb/Zürich.conf", "w").write(f"[Interface]\nPrivateKey = {key}\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n[Peer]\nPublicKey = {key}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n")
    open(T + "/usb/other.conf", "w").write("x")
    d.answers = ["Zürich"]; m["actions"].actions["ok"]()
    assert m["list"].list[0][0].startswith("Zürich   aus"), m["list"].list
    m["list"].at = 0
    d.answers = ["Ausschalten"]; m["actions"].actions["ok"](); assert not m.status["tunnels"][0]["enabled"]
    m["actions"].actions["green"](); assert "Bitte zuerst einen Tunnel" in d.log[-1][1][0], d.log[-1]
    d.answers = ["Einschalten"]; m["actions"].actions["ok"]()
    d.answers = ["Kill-Switch: ein"]; m["actions"].actions["yellow"](); assert not m.status["kill_switch"]
    d.answers = ["Verteilung", "Schnellste"]; m["actions"].actions["menu"](); assert m.status["strategy"] == "lowest-rtt"
    d.answers = ["Werbeblocker: aus"]; m["actions"].actions["yellow"](); assert m.status["blocker"]
    d.answers = ["Systemprüfung"]; m["actions"].actions["yellow"](); assert "TUN-Treiber" in d.log[-1][1][0]
    d.answers = ["Lecktest"]; m["actions"].actions["yellow"](); assert "zuerst verbinden" in d.log[-1][1][0]
    d.answers = ["Löschen", False]; m["actions"].actions["ok"](); assert m.status["tunnels"]
    d.answers = ["Löschen", True]; m["actions"].actions["ok"](); assert not m.status["tunnels"] and m["list"].at == 0
    ca = subprocess.run("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=ca -keyout /dev/null -days 30".split(), capture_output=True).stdout
    open(T + "/usb/ca.crt", "wb").write(ca)
    open(T + "/usb/Firma.ovpn", "w").write("client\ndev tun\nremote vpn.example.com 1194\nca C:\\\\x\\\\ca.crt\nauth-user-pass\ncipher AES-256-GCM\n")
    d.answers = ["Firma", "nutzer", ""]; m["actions"].actions["ok"](); assert not m.status["tunnels"]
    d.answers = ["Firma", "user", "geheim"]; m["actions"].actions["ok"]()
    assert m["list"].list[0][0].startswith("Firma (OpenVPN)"), (m["list"].list, d.log[-1])
    saved = json.load(open(T + "/etc/config.json"))["tunnels"][0]["conf"]; assert "user\ngeheim" in saved and "BEGIN CERTIFICATE" in saved
    open(T + "/usb/pw.txt", "w").write("a\nb\n"); open(T + "/usb/Zwei.ovpn", "w").write("client\nremote x 1\nca ca.crt\nauth-user-pass pw.txt\n")
    m["list"].at = 1; d.answers = ["Zwei"]; m["actions"].actions["ok"]()
    assert len(m.status["tunnels"]) == 2, d.log[-1]
    m["actions"].actions["blue"](); s = d.last
    assert re.fullmatch(r"\d{6}", s["code"].text) and s["url"].text.startswith("http://") and s["qr"].pixmap == b"\x89PNG", s["text"].text
    m.close()
finally:
    p.terminate(); p.wait()
for t in ({"locked": True, "by_hand": False}, {"locked": False, "connected": True, "kill_switch": True, "kill_on": True, "tunnels": [{"state": "up"}]},
          {"locked": False, "connected": True, "kill_switch": True, "kill_on": True, "tunnels": []}, {"locked": False, "connected": True, "kill_switch": True, "kill_on": False, "tunnels": []}):
    print("     ", *client.headline(t))
print("     ", client.tunnelLine({"name": "A", "state": "up", "rtt_ms": 23, "in": 1234567, "out": 999}))
assert len(plugin.Plugins()) == 3; plugin.keepInBackup(); assert "/etc/mpvpn-e2" in backup.value and backup.saved
print("ok")
