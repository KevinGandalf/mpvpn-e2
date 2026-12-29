package app

import (
	"strings"
	"testing"
)

func TestOpenVPNNeeds(t *testing.T) {
	a, _ := newApp(t, &fakeNet{})
	base := "client\ndev tun\nremote vpn.example.com 1194 udp\ncipher AES-256-GCM\n"
	for _, c := range []struct{ conf, want string }{
		{base, "fehlen noch Dateien: ca"},
		{base + "ca x/ca.crt\n", "fehlen noch Dateien: ca.crt"},
		{base + "<ca>\nbroken\n</ca>\n", "OpenVPN"},
		{"hello", "weder eine WireGuard-Datei"},
	} {
		if err := a.Add("x", c.conf); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v", c.want, err)
		}
	}
	if len(a.Status().Tunnels) != 0 {
		t.Fatal("stored a broken profile")
	}
	if got := ovpnError("udp://x:1: authentication failed: x"); !strings.Contains(got, "Anmeldung abgelehnt") {
		t.Fatal(got)
	}
}
