"""Talks to the mpvpn-e2 service over its local socket. No Enigma2 in here."""
from base64 import b64encode
from glob import glob
from http.client import HTTPConnection, HTTPException
from json import dumps, loads
from os.path import basename, dirname, getsize, join
from re import findall, search, split, sub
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


def readable(path):
	try:
		if getsize(path) > 262144:
			return None
		with open(path, "rb") as f:
			return f.read()
	except OSError:
		return None


def findConfigs():
	"""WireGuard and OpenVPN files on USB sticks, the hard disk and in /tmp,
	without subfolders. Each: (path, what tunnel/add needs)."""
	found = {}
	for folder in FOLDERS:
		for path in sorted(glob(folder + "/*.conf") + glob(folder + "/*.ovpn")):
			data = readable(path)
			if data is None or path in found:
				continue
			text = data.decode("utf-8", "replace")
			if "[Interface]" in text and "[Peer]" in text:
				found[path] = {"name": nameOf(path), "conf": text}
			elif search(r"(?mi)^\s*remote\s", text):
				found[path] = openvpn(path, text)
	return sorted(found.items())


def openvpn(path, text):
	"""Adds the files that the profile names and that lie beside it."""
	form = {"name": nameOf(path), "conf": text, "files": []}
	for word, name in findall(r"(?mi)^\s*(ca|cert|key|tls-auth|tls-crypt|tls-crypt-v2|auth-user-pass)[ \t]+[\"']?([^\"'\r\n]+?)[\"']?(?:[ \t]+[01])?[ \t]*$", text):
		data = readable(join(dirname(path), split(r"[/\\\\]", name)[-1]))
		if data is None:
			continue
		if word.lower() == "auth-user-pass":
			lines = data.decode("utf-8", "replace").splitlines()
			if len(lines) > 1:
				form["user"], form["pass"] = lines[0], lines[1]
		else:
			form["files"].append({"name": split(r"[/\\\\]", name)[-1], "data": b64encode(data).decode("ascii")})
	return form


def needsLogin(form):
	text = form["conf"]
	return bool(search(r"(?mi)^\s*auth-user-pass\b", text)) and not search(r"(?mi)^\s*<auth-user-pass>", text) and not form.get("user")


def nameOf(path):
	return sub(r"\.(conf|ovpn)$", "", basename(path))[:40]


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
	line = "%s   %s" % (t["name"] + (" (OpenVPN)" if t.get("type") == "openvpn" else ""), STATES.get(t["state"], t["state"]))
	if t["state"] == "up":
		line += "   %d ms   ↓ %s   ↑ %s" % (t["rtt_ms"], amount(t["in"]), amount(t["out"]))
	if t.get("problem"):
		line += "   " + t["problem"]
	return line
