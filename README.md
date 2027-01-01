# MPVPN für Enigma2

Plugin für Linux-Receiver mit openATV und ähnlichen Images. Es schickt den Internetverkehr des Receivers durch
mehrere WireGuard- und OpenVPN-Tunnel gleichzeitig, mit Kill-Switch. Aufbau wie bei [WireFlow](https://github.com/keggy6893/WireFlow),
Funktionen wie bei MPVPN Lite für Windows.

**Stand: Prototyp.** Geprüft in simulierten Netzen und auf emulierten ARM- und MIPS-Prozessoren, noch auf keinem echten Receiver.

## Installieren

1. Passende Datei wählen: `arm` (die meisten 4K-Receiver), `mips` (die meisten HD-Receiver), `aarch64` (Images mit 64 Bit).
   Welche es ist, zeigt `uname -m` auf dem Receiver. Eine falsche Datei bricht ab, ohne etwas zu ändern.
2. Datei nach `/tmp` auf den Receiver kopieren und dort ausführen:
   ```
   opkg install /tmp/enigma2-plugin-extensions-mpvpn_*.ipk
   ```
3. Enigma2 neu starten. MPVPN steht dann bei den Erweiterungen.

Gebraucht werden ein Image mit Python 3, der TUN-Treiber (haben alle geprüften openATV-Kernels) und etwa 17 MB Platz in `/usr`.

## Bedienen

| Taste | Wirkung |
|---|---|
| Grün | Verbinden oder trennen |
| Rot | Internet von Hand sperren oder die Sperre aufheben |
| Gelb | Kill-Switch, Start nach dem Einschalten, Werbeblocker, Verteilung, Lecktest, Systemprüfung |
| Blau | QR-Code und Ziffern für das Handy |
| OK | Tunnel ein- oder ausschalten, an die erste Stelle setzen, löschen, aus einer Datei hinzufügen |

Tunnel kommen als WireGuard- oder AmneziaWG-Datei (`.conf`) oder als OpenVPN-Profil (`.ovpn`) auf den Receiver: über das Handy, von einem
USB-Stick oder aus `/tmp`. Zertifikate und Schlüssel, die ein OpenVPN-Profil als eigene Dateien nennt, wählt man am Handy mit aus oder legt sie
neben das Profil. Nach Benutzername und Passwort fragt MPVPN, wenn das Profil sie braucht.
Alle Einstellungen, auch Listen und Ausnahmen des Werbeblockers, gibt es auf der Webseite des Receivers (`http://<Adresse>:7878`).
Anmelden geht nur mit dem Code vom Fernseher.

## Was es kann

- bis zu 10 Tunnel gleichzeitig, WireGuard, AmneziaWG und OpenVPN gemischt, verteilt je Webseite, nach Last, nach Antwortzeit oder als Reserve
- Umschalten, wenn ein Tunnel ausfällt
- Kill-Switch, der auch nach einem Absturz, bei einem Update und beim Hochfahren sperrt
- Namensauflösung durch die Tunnel, IPv6 ins Internet gesperrt
- Split-Tunneling: Dienste, Domains, Adressen oder Programme ohne VPN oder über einen bestimmten Tunnel (Webseite)
- Werbeblocker, Lecktest, Systemprüfung

## Grenzen

- Geschützt ist nur der Receiver selbst, nicht andere Geräte im Haus.
- Der Kill-Switch arbeitet mit Routen und Regeln, weil den meisten Receiver-Kernels eine passende Firewall fehlt. Er hält auch Programme auf,
  die sich fest an die Netzwerkkarte binden oder den Router direkt nach Namen fragen. Vorbei kommt nur, wer beides zugleich tut, oder ein
  Programm mit Root-Rechten, das Routen, Regeln oder die Markierung von MPVPN absichtlich benutzt.
- Fehlt dem Kernel das Policy-Routing (9 von 196 geprüften Konfigurationen in oe-alliance-core) oder ist der Kill-Switch aus, hält er fest
  gebundene Programme nicht auf. Die Systemprüfung sagt es.
- Solange MPVPN verbunden ist, ist der Receiver aus dem Internet nicht über eine Portfreigabe erreichbar. Im eigenen Netz schon.
- Nur IPv4 geht durch die Tunnel.
- OpenVPN: kein TAP, keine Komprimierung, keine `.p12`-Dateien, kein Schlüssel mit Kennwort. Das Passwort liegt mit im gespeicherten Profil.
- 32-Bit-ARM und MIPS verschlüsseln in reiner Software. Wie schnell das auf einem Receiver ist, ist noch nicht gemessen.
- Die Webseite ist nicht verschlüsselt. Nutze sie nur im eigenen Netz.
- Die privaten Schlüssel liegen in `/etc/mpvpn-e2` (nur für root lesbar) und damit auch in der Sicherung von openATV. Die Sicherung ist nicht verschlüsselt, und viele Images haben ab Werk kein root-Passwort: Setze eines (`passwd`), sonst liest jeder im Heimnetz die Schlüssel über FTP oder Telnet.
- Die Pakete der Paketquelle sind nicht signiert. Ihre Echtheit hängt an HTTPS und an GitHub.
- Split-Tunneling nach Programm unterscheidet keine Plugins: Sie laufen alle in Enigma2. Nimm dafür Domains oder Dienste.

## Wenn etwas klemmt

```
/etc/init.d/mpvpn-e2 release     # Dienst beenden und Sperre aufheben
/etc/init.d/mpvpn-e2 start       # wieder starten
cat /run/mpvpn-e2/log.txt        # Protokoll
opkg remove enigma2-plugin-extensions-mpvpn
```

Nach dem Entfernen bleiben die Tunnel in `/etc/mpvpn-e2`. Löschen: `rm -r /etc/mpvpn-e2`.

## Wie es arbeitet

Ein Programm (Go, `cmd/mpvpn-e2`) nimmt den Verkehr an der virtuellen Netzwerkkarte `mpvpn0` an und verteilt jede Verbindung auf einen
Tunnel. Vom Kernel braucht es nur TUN und einfache Routen: `0.0.0.0/1` und `128.0.0.0/1` zeigen auf `mpvpn0`, die Tunnel selbst sind an
die echte Netzwerkkarte gebunden. Stirbt das Programm, bleiben Karte und Routen stehen und verschlucken alles.
Das Plugin (`plugin/MPVPN`, Python 3) spricht mit dem Programm über `/run/mpvpn-e2/api.sock`.

## Bauen und testen

```
scripts/build.py 2026.12.29.1 dist                       # drei Pakete
go test ./internal/...
sudo tests/e2e.py <Programm>                             # zwei VPN-Server in getrennten Netzen
tests/plugin_test.py <Programm>                          # Plugin mit nachgebautem Enigma2
sudo WGGO=<wireguard-go> tests/vm.py arm|mips …          # echte Kernel in QEMU
```

`internal/core` kommt aus mpvpn-full (`scripts/sync-core.sh`), eigene Dateien darin heißen `lite_*`.

GPL-3.0, siehe [LICENSE](LICENSE). Fremde Bestandteile: [THIRD-PARTY.md](THIRD-PARTY.md).
