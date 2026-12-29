package web

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-e2/internal/app"
	"github.com/KevinGandalf/mpvpn-e2/internal/check"
	"github.com/KevinGandalf/mpvpn-e2/internal/core/geo"
	"github.com/KevinGandalf/mpvpn-e2/internal/engine"
	"github.com/KevinGandalf/mpvpn-e2/internal/netcfg"
)

var testAddr = netip.MustParseAddr("1.1.1.1")

// wayOut and haveTUN are replaced in tests.
var (
	wayOut  = netcfg.WayOut
	haveTUN = netcfg.HaveTUN
	guarded = netcfg.Guarded
)

// check looks for things that stop the program or leave a gap.
func (s *Server) check(context.Context) []check.Result {
	st := s.App.Status()

	t := check.Result{ID: "tun", Title: "TUN-Treiber", State: check.OK, Text: "Vorhanden."}
	if err := haveTUN(); err != nil {
		t.State, t.Text = check.Bad, err.Error()
	}

	w := check.Result{ID: "way", Title: "Weg ins Internet"}
	way := wayOut(testAddr)
	switch {
	case !st.Connected && !st.Locked:
		w.State, w.Text = check.Unknown, "Wird geprüft, sobald MPVPN verbunden ist."
	case way == netcfg.Name:
		w.State, w.Text = check.OK, "Programme des Receivers kommen nur durch die Tunnel ins Internet."
	default:
		w.State, w.Text = check.Bad, "Programme des Receivers gehen am Tunnel vorbei ins Internet, über „"+way+"“."
	}

	k := check.Result{ID: "kill", Title: "Kill-Switch"}
	switch {
	case st.Locked:
		k.State, k.Text = check.OK, "Das Internet ist gesperrt."
	case !st.KillSwitch:
		k.State, k.Text = check.Warn, "Ausgeschaltet. Stürzt MPVPN ab, geht der Receiver ohne Schutz ins Internet."
	case !st.Connected:
		k.State, k.Text = check.Unknown, "Gilt, sobald MPVPN verbunden ist."
	case st.KillOn && !guarded():
		k.State, k.Text = check.Warn, "Aktiv. Er sperrt auch, wenn MPVPN abstürzt. Programme, die sich selbst fest an die Netzwerkkarte binden, erfasst er auf diesem Receiver nicht: Dem Kernel fehlen die Regeln dafür."
	case st.KillOn:
		k.State, k.Text = check.OK, "Aktiv. Er sperrt auch, wenn MPVPN abstürzt, und hält Programme auf, die sich fest an die Netzwerkkarte binden."
	default:
		k.State, k.Text = check.Bad, "Eingeschaltet, aber nicht aktiv. "+st.GuardError
	}
	return []check.Result{t, w, k}
}

const probes = 3

// leakTest asks from the receiver itself, the way any of its programs would.
func (s *Server) leakTest(ctx context.Context) (any, error) {
	d := s.App.DNS()
	if d == nil {
		return nil, errors.New("Bitte zuerst verbinden")
	}
	tok := token()[:20]
	d.ExpectProbe(tok)
	var wg sync.WaitGroup
	for i := range probes {
		wg.Go(func() {
			c, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			net.DefaultResolver.LookupHost(c, fmt.Sprintf("%c.%s.%s.", 'a'+i, tok, engine.ProbeDomain))
		})
	}
	six := false
	wg.Go(func() {
		c, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		if conn, err := (&net.Dialer{}).DialContext(c, "tcp6", "[2606:4700:4700::1111]:443"); err == nil {
			conn.Close()
			six = true
		}
	})
	var own app.Exit
	wg.Go(func() {
		if i, err := geo.ExitIP(ctx, (&net.Dialer{}).DialContext); err == nil {
			own = app.Exit{IP: i.IP, Country: i.Country, Org: i.Org}
		}
	})
	var line app.Exit
	var tunnels []app.Exit
	wg.Go(func() { line, tunnels = s.App.Exits(ctx) })
	wg.Wait()
	seen, err := d.TakeProbe(tok)
	if err != nil {
		return nil, err
	}
	return map[string]any{"line": line, "tunnels": tunnels, "own": own, "results": judge(seen, six, own, line, tunnels)}, nil
}

// judge turns what the test saw into results.
func judge(seen int, six bool, own, line app.Exit, tunnels []app.Exit) []check.Result {
	ip := check.Result{ID: "ip", Title: "Öffentliche Adresse"}
	var bad []string
	for _, t := range tunnels {
		if t.IP != "" && t.IP == line.IP {
			bad = append(bad, t.Name)
		}
	}
	switch {
	case own.IP != "" && own.IP == line.IP:
		ip.State, ip.Text = check.Bad, "Webseiten sehen die Adresse deines Anschlusses."
	case len(bad) > 0:
		ip.State, ip.Text = check.Bad, "Diese Tunnel zeigen deine eigene Adresse: "+strings.Join(bad, ", ")+"."
	case own.IP == "":
		ip.State, ip.Text = check.Unknown, "Die Adresse ließ sich nicht ermitteln."
	case line.IP == "":
		ip.State, ip.Text = check.Unknown, "Webseiten sehen "+own.IP+". Die Adresse deines Anschlusses ließ sich zum Vergleich nicht ermitteln."
	default:
		ip.State, ip.Text = check.OK, "Webseiten sehen "+own.IP+", nicht die Adresse deines Anschlusses."
	}
	v6 := check.Result{ID: "ipv6", Title: "IPv6", State: check.OK, Text: "Gesperrt. Die Tunnel nutzen nur IPv4."}
	if six {
		v6.State, v6.Text = check.Bad, "Der Receiver geht über IPv6 am Tunnel vorbei ins Internet."
	}
	dns := check.Result{ID: "dns", Title: "DNS"}
	switch {
	case seen >= probes:
		dns.State, dns.Text = check.OK, "Der Receiver fragt Namen durch die Tunnel ab."
	case seen > 0:
		dns.State, dns.Text = check.Warn, "Nur ein Teil der DNS-Anfragen kam bei MPVPN an."
	default:
		dns.State, dns.Text = check.Bad, "Der Receiver fragt Namen am Tunnel vorbei ab."
	}
	return []check.Result{ip, v6, dns}
}
