from Components.config import config
from Plugins.Plugin import PluginDescriptor

from .ui import main, startService

SETTINGS = "/etc/mpvpn-e2"


def keepInBackup():
	"""Adds the tunnels to the image's own backup, so that they survive flashing."""
	try:
		entry = config.plugins.configurationbackup.backupdirs
		if SETTINGS not in entry.value:
			entry.value = entry.value + [SETTINGS]
			entry.save()
	except Exception as err:
		print("[MPVPN] not added to the backup: %s" % err)


def sessionStart(reason, **kwargs):
	if reason == 0 and "session" in kwargs:
		startService()
		keepInBackup()


def Plugins(**kwargs):
	text = "Mehrere WireGuard- und OpenVPN-Tunnel gleichzeitig, mit Kill-Switch"
	return [
		PluginDescriptor(name="MPVPN", description=text, where=PluginDescriptor.WHERE_PLUGINMENU, icon="plugin.png", fnc=main),
		PluginDescriptor(name="MPVPN", description=text, where=PluginDescriptor.WHERE_EXTENSIONSMENU, fnc=main),
		PluginDescriptor(where=PluginDescriptor.WHERE_SESSIONSTART, fnc=sessionStart)]
