from os.path import exists
from subprocess import DEVNULL, call as run

from enigma import eTimer, getDesktop
from twisted.internet import threads

from Components.ActionMap import ActionMap
from Components.Label import Label
from Components.MenuList import MenuList
from Components.Pixmap import Pixmap
from Screens.ChoiceBox import ChoiceBox
from Screens.MessageBox import MessageBox
from Screens.Screen import Screen
from Screens.VirtualKeyBoard import VirtualKeyBoard
from Tools.LoadPixmap import LoadPixmap

from .client import call, findConfigs, headline, needsLogin, tunnelLine

STRATEGIES = (
	("sites", "Nach Webseite"),
	("leastconn", "Wenigste Verbindungen"),
	("lowest-rtt", "Schnellste Antwort"),
	("failover", "Reihenfolge, der Rest als Reserve"))
COLOURS = ("red", "yellow", "green")
BUTTONS = (("red", "#9f1313"), ("green", "#1f771f"), ("yellow", "#a08500"), ("blue", "#18188b"))


def scaled(xml):
	"""The skins are drawn for 1280x720."""
	f = getDesktop(0).size().width() / 1280.0

	def number(word):
		return str(int(int(word) * f))
	out = []
	for part in xml.split("|"):  # |numbers| are scaled, the rest is not
		words = part.split(",")
		out.append(",".join(number(w) for w in words) if all(w.isdigit() for w in words) else part)
	return "".join(out)


def buttons(y):
	return "".join(
		'<widget name="key_%s" position="|%d,%d|" size="|275,40|" font="Regular;|20|" halign="center" valign="center" backgroundColor="%s" foregroundColor="#ffffff" />'
		% (name, 20 + i * 285, y, colour) for i, (name, colour) in enumerate(BUTTONS))


class Base(Screen):
	"""Runs calls to the service in a thread, so that the picture never stops."""

	def __init__(self, session):
		Screen.__init__(self, session)
		self.alive = True
		self.onClose.append(self.gone)

	def gone(self):
		self.alive = False

	def ask(self, done, path, data=None, failed=None):
		def ok(answer):
			if self.alive and done:
				done(answer)

		def bad(failure):
			if self.alive:
				(failed or self.showError)(failure.getErrorMessage())
		d = threads.deferToThread(call, path, data)
		d.addCallbacks(ok, bad)
		d.addErrback(lambda failure: failure.printTraceback())

	def showError(self, text):
		self.session.open(MessageBox, text, MessageBox.TYPE_ERROR, windowTitle="MPVPN")

	def info(self, text):
		self.session.open(MessageBox, text, MessageBox.TYPE_INFO, windowTitle="MPVPN")


class MPVPNMain(Base):
	def __init__(self, session):
		self.skin = scaled(
			'<screen name="MPVPNMain" position="center,center" size="|1180,560|" title="MPVPN">'
			+ "".join('<widget name="state_%s" position="|20,15|" size="|1140,40|" font="Regular;|28|" foregroundColor="%s" transparent="1" />' % c for c in (("red", "#ff6b6b"), ("yellow", "#ffd24d"), ("green", "#5fd35f")))
			+ '<widget name="detail" position="|20,60|" size="|1140,56|" font="Regular;|20|" transparent="1" />'
			'<widget name="list" position="|20,125|" size="|1140,360|" font="Regular;|22|" itemHeight="|36|" scrollbarMode="showOnDemand" />'
			+ buttons(505) + "</screen>")
		Base.__init__(self, session)
		self.setTitle("MPVPN")
		for c in COLOURS:
			self["state_" + c] = Label("")
		self["detail"] = Label("")
		self["list"] = MenuList([])
		self["key_red"] = Label("Internet sperren")
		self["key_green"] = Label("Verbinden")
		self["key_yellow"] = Label("Einstellungen")
		self["key_blue"] = Label("Mit dem Handy")
		self["actions"] = ActionMap(["OkCancelActions", "ColorActions", "MenuActions"], {
			"ok": self.tunnelMenu, "cancel": self.close, "red": self.lock, "green": self.toggle,
			"yellow": self.settings, "blue": self.phone, "menu": self.settings}, -1)
		self.status = None
		self.busy = False
		self.waiting = False
		self.timer = eTimer()
		self.timer.callback.append(self.refresh)
		self.onLayoutFinish.append(self.refresh)
		self.onClose.append(self.timer.stop)

	def headline(self, text, colour):
		for c in COLOURS:
			self["state_" + c].setText(text if c == colour else "")

	def refresh(self):
		self.timer.stop()
		if not self.waiting:
			self.waiting = True
			self.ask(self.update, "status", failed=self.offline)
		self.timer.start(3000, True)

	def offline(self, text):
		self.waiting = False
		self.status = None
		self.headline(text, "red")
		self["detail"].setText("Er startet nach einem Absturz von selbst neu. Bleibt es dabei, starte den Receiver neu.")

	def update(self, status):
		self.waiting = False
		self.status = status
		if self.busy:
			return
		self.headline(*headline(status))
		detail = [status[k] for k in ("error", "guard_error") if status.get(k)]
		if not status["tunnels"]:
			detail.append("Noch kein Tunnel. Drücke Blau und füge die Datei deines Anbieters (WireGuard oder OpenVPN) mit dem Handy ein, oder lege sie auf einen USB-Stick und drücke OK.")
		elif not detail:
			detail.append("Verteilung: %s. Kill-Switch: %s. OK öffnet das Menü des Tunnels." % (dict(STRATEGIES).get(status["strategy"], ""), "ein" if status["kill_switch"] else "aus"))
		self["detail"].setText("\n".join(detail))
		rows = [(tunnelLine(t), t) for t in status["tunnels"]] + [("Tunnel aus Datei hinzufügen", None)]
		if rows != self["list"].list:
			at = self["list"].getCurrentIndex()
			self["list"].setList(rows)
			self["list"].setCurrentIndex(min(max(at, 0), len(rows) - 1))
		self["key_green"].setText("Trennen" if status["connected"] else "Verbinden")
		self["key_red"].setText("Sperre aufheben" if status["locked"] else "Internet sperren")

	def do(self, path, data=None, text="Einen Moment …"):
		if self.busy:
			return
		self.busy = True
		self.headline(text, "yellow")

		def done(status):
			self.busy = False
			self.update(status)

		def failed(text):
			self.busy = False
			self.refresh()
			self.showError(text)
		self.ask(done, path, data or {}, failed)

	def toggle(self):
		if self.status:
			if self.status["connected"]:
				self.do("disconnect", text="Trenne …")
			else:
				self.do("connect", text="Verbinde …")

	def lock(self):
		if not self.status:
			return
		if self.status["locked"]:
			def answer(yes):
				if yes:
					self.do("disconnect")
			self.session.openWithCallback(answer, MessageBox, "Sperre aufheben? Der Receiver geht dann ohne Tunnel ins Internet.", MessageBox.TYPE_YESNO, default=False, windowTitle="MPVPN")
		else:
			self.do("lock", text="Sperre …")

	def choose(self, title, entries):
		"""entries: (text, function)"""
		def picked(answer):
			if answer:
				answer[1]()
		self.session.openWithCallback(picked, ChoiceBox, title=title, list=entries)

	def tunnelMenu(self):
		if not self.status:
			return
		row = self["list"].getCurrent()
		t = row and row[1]
		if not t:
			self.importFile()
			return
		name = t["name"]

		def remove():
			def answer(yes):
				if yes:
					self.do("tunnel/remove", {"name": name})
			self.session.openWithCallback(answer, MessageBox, "Tunnel „%s“ löschen?" % name, MessageBox.TYPE_YESNO, default=False, windowTitle="MPVPN")
		self.choose(name, [
			("Ausschalten" if t["enabled"] else "Einschalten", lambda: self.do("tunnel/enable", {"name": name, "on": not t["enabled"]})),
			("An die erste Stelle", lambda: self.do("tunnel/first", {"name": name})),
			("Löschen", remove)])

	def importFile(self):
		def found(files):
			if not self.alive:
				return
			if not files:
				self.info("Keine WireGuard- oder OpenVPN-Datei gefunden. Lege die Datei (Endung .conf oder .ovpn) auf einen USB-Stick, nicht in einen Unterordner, oder drücke Blau und nimm das Handy.")
				return
			self.choose("Welche Datei?", [(path, lambda f=form: self.addTunnel(f)) for path, form in files])
		threads.deferToThread(findConfigs).addCallback(found)

	def addTunnel(self, form):
		if not needsLogin(form):
			self.do("tunnel/add", form)
			return

		def gotPass(text):
			if text:
				self.do("tunnel/add", dict(form, **{"user": self.user, "pass": text}))

		def gotUser(text):
			if text:
				self.user = text
				self.session.openWithCallback(gotPass, VirtualKeyBoard, title="OpenVPN-Passwort")
		self.session.openWithCallback(gotUser, VirtualKeyBoard, title="OpenVPN-Benutzername deines Anbieters")

	def settings(self):
		s = self.status
		if not s:
			return

		def switch(text, path, on):
			return ("%s: %s" % (text, "ein" if on else "aus"), lambda: self.do(path, {"on": not on}))

		def strategy():
			self.choose("Verteilung auf die Tunnel", [(text, lambda k=key: self.do("strategy", {"name": k})) for key, text in STRATEGIES])

		def blocker():
			self.ask(lambda answer: self.refresh(), "blocker/set", {"enabled": not s["blocker"]})
		self.choose("Einstellungen", [
			switch("Kill-Switch", "kill", s["kill_switch"]),
			switch("Nach dem Einschalten wieder verbinden", "autostart", s["autostart"]),
			("Werbeblocker: %s" % ("ein" if s["blocker"] else "aus"), blocker),
			("Verteilung: %s" % dict(STRATEGIES).get(s["strategy"], s["strategy"]), strategy),
			("Lecktest", lambda: self.report("leak", "Teste, das dauert bis zu 25 Sekunden …")),
			("Systemprüfung", lambda: self.report("check", "Prüfe …")),
			("Version %s" % s["version"], lambda: None)])

	def report(self, path, text):
		if self.busy:
			return
		self.busy = True
		self.headline(text, "yellow")

		def end():
			self.busy = False
			self.refresh()

		def done(answer):
			end()
			signs = {"ok": "OK", "warn": "Achtung", "bad": "PROBLEM", "unknown": "Unklar"}
			results = answer["results"] if path == "leak" else answer
			self.info("\n\n".join("%s: %s\n%s" % (r["title"], signs.get(r["state"], ""), r["text"]) for r in results))

		def failed(text):
			end()
			self.showError(text)
		self.ask(done, path, None, failed)

	def phone(self):
		self.session.open(MPVPNPhone)


class MPVPNPhone(Base):
	def __init__(self, session):
		self.skin = scaled(
			'<screen name="MPVPNPhone" position="center,center" size="|900,480|" title="MPVPN: Mit dem Handy">'
			'<widget name="qr" position="|30,40|" size="|360,360|" alphatest="off" scale="1" />'
			'<widget name="text" position="|430,40|" size="|440,190|" font="Regular;|22|" transparent="1" />'
			'<widget name="url" position="|430,240|" size="|440,40|" font="Regular;|24|" transparent="1" />'
			'<widget name="code" position="|430,300|" size="|440,70|" font="Regular;|54|" transparent="1" />'
			'<widget name="note" position="|30,420|" size="|840,50|" font="Regular;|18|" transparent="1" /></screen>')
		Base.__init__(self, session)
		self.setTitle("MPVPN: Mit dem Handy")
		self["qr"] = Pixmap()
		self["text"] = Label("Einen Moment …")
		self["url"] = Label("")
		self["code"] = Label("")
		self["note"] = Label("")
		self["actions"] = ActionMap(["OkCancelActions"], {"ok": self.close, "cancel": self.close}, -1)
		self.onLayoutFinish.append(self.load)

	def load(self):
		self.ask(self.ready, "pair", {}, self["text"].setText)

	def ready(self, p):
		self["text"].setText("Scanne den Code mit der Kamera des Handys. Das Handy muss im selben Netz sein.\n\nOder öffne diese Adresse und gib die Ziffern ein:")
		self["url"].setText(p["url"])
		self["code"].setText(p["code"])
		self["note"].setText("Gilt einmal und %d Minuten lang. Die Seite ist nicht verschlüsselt, nutze sie nur im eigenen Netz." % p["minutes"])
		if p["qr"]:
			picture = LoadPixmap(p["qr"], cached=False)
			if picture:
				self["qr"].instance.setPixmap(picture)


def main(session, **kwargs):
	session.open(MPVPNMain)


def startService():
	"""The service starts at boot. This catches images whose boot links were lost."""
	if exists("/etc/init.d/mpvpn-e2"):
		threads.deferToThread(run, ["/etc/init.d/mpvpn-e2", "start"], stdout=DEVNULL, stderr=DEVNULL)
