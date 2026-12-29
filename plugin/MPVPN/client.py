"""Talks to the mpvpn-e2 service over its local socket. No Enigma2 in here."""
from glob import glob
from http.client import HTTPConnection, HTTPException
from json import dumps, loads
from os.path import basename, getsize
from re import sub
from socket import AF_UNIX, SOCK_STREAM, socket

SOCKET = "/run/mpvpn-e2/api.sock"
FOLDERS = ("/tmp", "/media/usb", "/media/hdd", "/media/*")
STATES = {"off": "aus", "starting": "startet", "up": "läuft", "down": "keine Antwort", "error": "Fehler"}


class ApiError(Exception):
	pass


class LocalConnection(HTTPConnection):
	def __init__(self, timeout):
		HTTPConnection.__init__(self, "mpvpn", timeout=timeout)

	def connect(self):
		self.sock = socket(AF_UNIX, SOCK_STREAM)
		self.sock.settimeout(self.timeout)
		self.sock.connect(SOCKET)


def call(path, data=None, timeout=45):
	"""GET without data, POST with. Blocks: never call it from the GUI thread."""
	c = LocalConnection(timeout)
	try:
		if data is None:
			c.request("GET", "/api/" + path)
		else:
			c.request("POST", "/api/" + path, dumps(data), {"Content-Type": "application/json"})
		r = c.getresponse()
		answer = loads(r.read().decode("utf-8"))
	except (OSError, HTTPException, ValueError):
		raise ApiError("Der MPVPN-Dienst antwortet nicht")
	finally:
		c.close()
	if r.status != 200:
		raise ApiError(answer.get("error") or "Fehler %d" % r.status)
	return answer


def findConfigs():
	"""WireGuard files on USB sticks, the hard disk and in /tmp, without subfolders."""
	found = {}
	for folder in FOLDERS:
		for path in sorted(glob(folder + "/*.conf")):
			try:
				if getsize(path) > 65536:
					continue
				with open(path, encoding="utf-8", errors="replace") as f:
					text = f.read()
			except OSError:
				continue
			if "[Interface]" in text and "[Peer]" in text:
				found.setdefault(path, text)
	return sorted(found.items())


def nameOf(path):
	return sub(r"\.conf$", "", basename(path))[:40]


def amount(n):
	for unit in ("B", "KB", "MB", "GB"):
		if n < 1000 or unit == "GB":
			return ("%d %s" if unit == "B" else "%.1f %s") % (n, unit)
		n /= 1000.0


def headline(s):
	"""State in one sentence, and its colour."""
	if s["locked"]:
		if s["by_hand"]:
			return "Internet gesperrt, von Hand", "red"
		return "Internet gesperrt, bis MPVPN verbunden ist", "red"
	if not s["connected"]:
		return "Nicht verbunden. Der Receiver geht direkt ins Internet.", "yellow"
	up = sum(1 for t in s["tunnels"] if t["state"] == "up")
	if s["kill_switch"] and not s["kill_on"]:
		return "Verbunden, aber der Kill-Switch ist nicht aktiv", "yellow"
	if not up:
		return "Kein Tunnel antwortet, das Internet ist gesperrt", "red"
	return "Verbunden über %d Tunnel" % up, "green"


def tunnelLine(t):
	line = "%s   %s" % (t["name"], STATES.get(t["state"], t["state"]))
	if t["state"] == "up":
		line += "   %d ms   ↓ %s   ↑ %s" % (t["rtt_ms"], amount(t["in"]), amount(t["out"]))
	if t.get("problem"):
		line += "   " + t["problem"]
	return line
