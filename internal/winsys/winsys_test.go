package winsys

import (
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
)

func TestOwner(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	u, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	self, _ := os.Executable()
	if got := Owner(false, netip.MustParseAddrPort(c.LocalAddr().String())); got != self {
		t.Errorf("tcp: %q, want %q", got, self)
	}
	port := netip.MustParseAddrPort(u.LocalAddr().String()).Port()
	if got := Owner(true, netip.AddrPortFrom(netip.MustParseAddr("198.18.53.1"), port)); got != self {
		t.Errorf("udp: %q, want %q", got, self)
	}
	if got := Owner(false, netip.MustParseAddrPort("127.0.0.1:1")); got != "" {
		t.Errorf("unknown: %q", got)
	}
	if slices.Contains(Programs(), self) {
		t.Error("lists itself")
	}
}
