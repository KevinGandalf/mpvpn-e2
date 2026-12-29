package netcfg

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// The name server file. Every program of the receiver reads it, so pointing it
// at the virtual card sends all lookups through the tunnels.

const mark = "# MPVPN"

var (
	resolvConf = "/etc/resolv.conf"
	// Dir keeps the original file; it has to survive a power cut.
	Dir = "/etc/mpvpn-e2"
)

func savedResolv() string { return filepath.Join(Dir, "resolv.orig") }

func isOurs(text string) bool { return strings.HasPrefix(text, mark) }

func parseResolv(text string) (servers []netip.Addr, suffix string) {
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "nameserver":
			if a, err := netip.ParseAddr(f[1]); err == nil && a.Unmap().Is4() && a.Unmap() != DNSAddr && !a.IsLoopback() {
				servers = append(servers, a.Unmap())
			}
		case "domain", "search":
			suffix = f[1]
		}
	}
	return servers, suffix
}

// takeResolv makes our resolver the only one. It is called again and again,
// because a DHCP client writes the file whenever it renews its lease.
func takeResolv() error {
	b, err := os.ReadFile(resolvConf)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if isOurs(string(b)) {
		return nil
	}
	if servers, _ := parseResolv(string(b)); len(servers) > 0 {
		if err := os.MkdirAll(Dir, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(savedResolv(), b, 0o600); err != nil {
			return err
		}
	}
	text := mark + ": wird beim Trennen wieder zurueckgestellt\nnameserver " + DNSAddr.String() + "\n"
	if _, s := parseResolv(string(b)); s != "" {
		text += "search " + s + "\n"
	}
	return os.WriteFile(resolvConf, []byte(text), 0o644)
}

// giveResolv puts the original back.
func giveResolv() error {
	b, err := os.ReadFile(resolvConf)
	if err != nil || !isOurs(string(b)) {
		return nil
	}
	old, err := os.ReadFile(savedResolv())
	if err != nil {
		gw := ""
		if p, err := physical(); err == nil && p.gw.IsValid() {
			gw = "nameserver " + p.gw.String() + "\n"
		}
		old = []byte(gw)
	}
	return os.WriteFile(resolvConf, old, 0o644)
}

// routerDNS are the name servers of the own network.
func routerDNS(gw netip.Addr) (servers []netip.Addr, suffix string) {
	b, _ := os.ReadFile(resolvConf)
	if isOurs(string(b)) {
		b, _ = os.ReadFile(savedResolv())
	}
	servers, suffix = parseResolv(string(b))
	if len(servers) == 0 && gw.IsValid() {
		servers = []netip.Addr{gw}
	}
	return servers, suffix
}
