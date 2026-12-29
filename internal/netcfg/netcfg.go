// Package netcfg sets up the receiver's network: the virtual card, its routes,
// the name server, the kill switch, and it follows the physical network.
//
// It relies on nothing but TUN and plain routes, because that is all the kernels
// of Enigma2 receivers have in common: no nftables. Policy routing, where the
// kernel has it, closes two more gaps (guard.go).
//
//   - Two routes, 0.0.0.0/1 and 128.0.0.0/1, lead into the virtual card. They
//     win against the router's default route, which stays untouched. The own
//     network is more specific and keeps working.
//   - The tunnels' own sockets are tied to the physical card and do not see
//     these routes (internal/core/uplink/lite_bind.go).
//   - Kill switch: the virtual card is made persistent. When the program dies
//     the card and its routes stay and swallow everything.
package netcfg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-e2/internal/core/uplink"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

var (
	addr4 = netip.MustParsePrefix("198.18.53.1/30")
	// DNSAddr is answered by the engine, not by a real server.
	DNSAddr = netip.MustParseAddr("198.18.53.2")

	captured  = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	multicast = netip.MustParsePrefix("224.0.0.0/4") // stays in the own network (UPnP, SAT>IP)
	// all of the IPv6 internet; the own network is more specific
	global6 = netip.MustParsePrefix("2000::/3")
)

const refreshEvery = 3 * time.Second

// Mode is what protects the receiver.
type Mode struct {
	Kill bool // nothing leaves except through a tunnel, also after a crash
}

// state is shared by the kill switch and the running program: both work on the
// same card.
var state struct {
	sync.Mutex
	tun *os.File // attached
	// cards whose strict reverse path filter we loosened: name → old value
	filter map[string]string
}

type card struct {
	name  string
	index int
	gw    netip.Addr
	addr  netip.Addr
}

func toAddr(ip []byte) netip.Addr { a, _ := netip.AddrFromSlice(ip); return a.Unmap() }

func isDefault(r netlink.Route) bool {
	if r.Dst == nil {
		return true
	}
	ones, _ := r.Dst.Mask.Size()
	return ones == 0 && r.Dst.IP.IsUnspecified()
}

// physical finds the network card with the best default route.
func physical() (c card, err error) {
	rs, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return c, err
	}
	best := -1
	for _, r := range rs {
		if !isDefault(r) || r.Type != unix.RTN_UNICAST && r.Type != 0 || r.LinkIndex == 0 {
			continue
		}
		if best >= 0 && r.Priority >= best {
			continue
		}
		l, err := netlink.LinkByIndex(r.LinkIndex)
		if err != nil || l.Attrs().Name == Name || l.Attrs().OperState == netlink.OperDown {
			continue
		}
		best = r.Priority
		c = card{name: l.Attrs().Name, index: r.LinkIndex, gw: toAddr(r.Gw)}
		if as, err := netlink.AddrList(l, netlink.FAMILY_V4); err == nil && len(as) > 0 {
			c.addr = toAddr(as[0].IP)
		}
	}
	return c, nil
}

func haveIPv6() bool { _, err := os.Stat("/proc/net/if_inet6"); return err == nil }

func route6() *netlink.Route {
	return &netlink.Route{Family: netlink.FAMILY_V6, Dst: ipnet(global6), Type: unix.RTN_UNREACHABLE, Priority: 1, Table: unix.RT_TABLE_MAIN}
}

// blockIPv6 refuses the IPv6 internet: the tunnels carry IPv4 only.
func blockIPv6() error {
	if !haveIPv6() {
		return nil
	}
	if err := netlink.RouteReplace(route6()); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("IPv6 sperren: %w", err)
	}
	if err := setRules(netlink.FAMILY_V6, prioOwn6, prioNet6, rules6()); err != nil {
		slog.Debug("no IPv6 rules", "error", err)
	}
	return nil
}

func freeIPv6() {
	if haveIPv6() {
		if err := netlink.RouteDel(route6()); err != nil && !errors.Is(err, unix.ESRCH) {
			slog.Warn("IPv6 stays blocked", "error", err)
		}
		setRules(netlink.FAMILY_V6, prioOwn6, prioNet6, nil)
	}
}

// setup gives the card address and routes. It may be called again at any time.
func setup(mtu int) error {
	l, err := netlink.LinkByName(Name)
	if err != nil {
		return err
	}
	if mtu > 0 {
		if err := netlink.LinkSetMTU(l, mtu); err != nil {
			return fmt.Errorf("MTU: %w", err)
		}
	}
	if err := netlink.AddrReplace(l, &netlink.Addr{IPNet: ipnet(addr4)}); err != nil {
		return fmt.Errorf("Adresse %s setzen: %w", addr4, err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return fmt.Errorf("Netzwerkkarte einschalten: %w", err)
	}
	for _, p := range captured {
		if err := netlink.RouteReplace(&netlink.Route{LinkIndex: l.Attrs().Index, Dst: ipnet(p), Scope: netlink.SCOPE_LINK}); err != nil {
			return fmt.Errorf("Route %s setzen: %w", p, err)
		}
	}
	return nil
}

func routesInPlace() (bool, error) {
	l, err := netlink.LinkByName(Name)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	rs, err := netlink.RouteList(l, netlink.FAMILY_V4)
	if err != nil {
		return false, err
	}
	n := 0
	for _, r := range rs {
		if r.Dst != nil && slices.Contains(captured, prefix(r.Dst)) {
			n++
		}
	}
	return n == len(captured), nil
}

// looseFilter lets answers for the tunnels in. With a strict reverse path
// filter the kernel would drop them, because its route back leads into the
// virtual card.
func looseFilter(name string) {
	if name == "" {
		return
	}
	p := filepath.Join("/proc/sys/net/ipv4/conf", name, "rp_filter")
	all, _ := os.ReadFile("/proc/sys/net/ipv4/conf/all/rp_filter")
	own, _ := os.ReadFile(p)
	if strings.TrimSpace(string(own)) == "2" || strings.TrimSpace(string(all)) != "1" && strings.TrimSpace(string(own)) != "1" {
		return
	}
	if err := os.WriteFile(p, []byte("2\n"), 0o644); err != nil {
		slog.Warn("reverse path filter", "card", name, "error", err)
		return
	}
	if state.filter == nil {
		state.filter = map[string]string{}
	}
	if _, ok := state.filter[name]; !ok {
		state.filter[name] = strings.TrimSpace(string(own))
	}
}

func restoreFilter() {
	for name, old := range state.filter {
		os.WriteFile(filepath.Join("/proc/sys/net/ipv4/conf", name, "rp_filter"), []byte(old+"\n"), 0o644)
	}
	state.filter = nil
}

func multicastRoute(index int) *netlink.Route {
	return &netlink.Route{LinkIndex: index, Dst: ipnet(multicast), Scope: netlink.SCOPE_LINK}
}

// Locked reports whether the kill switch holds the receiver off the internet
// or keeps it in the tunnels.
func Locked() (bool, error) {
	state.Lock()
	defer state.Unlock()
	return routesInPlace()
}

// Engage cuts the receiver off the internet. The own network stays reachable.
func Engage() error {
	state.Lock()
	defer state.Unlock()
	f := state.tun
	if f == nil {
		var err error
		if f, err = openTUN(); err != nil {
			return err
		}
		defer f.Close()
	}
	if err := persist(f, true); err != nil {
		return err
	}
	if err := setup(0); err != nil {
		return err
	}
	if err := blockIPv6(); err != nil {
		return err
	}
	c, _ := physical()
	dns, _ := routerDNS(c.gw)
	if err := closeGaps(c, dns, true); err != nil {
		return err
	}
	if err := takeResolv(); err != nil {
		slog.Warn("name server", "error", err)
	}
	return nil
}

// Release puts everything back as it was, also what a crash left behind.
func Release() error {
	state.Lock()
	defer state.Unlock()
	return release()
}

func release() error {
	restoreFilter()
	freeIPv6()
	openGaps()
	if c, err := physical(); err == nil && c.index != 0 {
		netlink.RouteDel(multicastRoute(c.index))
	}
	var err error
	if l, lerr := netlink.LinkByName(Name); lerr == nil {
		err = netlink.LinkDel(l)
	}
	return errors.Join(err, giveResolv())
}

// Net is the network of a running program.
type Net struct {
	mu        sync.Mutex
	phys      card
	dns       []netip.Addr
	suffix    string
	mode      Mode
	modeErr   error
	capturing bool
	mtu       int

	ep     *channel.Endpoint
	stop   context.CancelFunc
	wg     sync.WaitGroup
	onNet  func(suffix string)
	opened bool
}

// Start finds the physical network and ties the tunnels to it. Call it before
// tunnels are created.
func Start(onNetwork func(suffix string)) (*Net, error) {
	n := &Net{onNet: onNetwork}
	n.refresh(true)
	ctx, cancel := context.WithCancel(context.Background())
	n.stop = cancel
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		t := time.NewTicker(refreshEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				n.refresh(false)
			}
		}
	}()
	return n, nil
}

func (n *Net) refresh(first bool) {
	c, err := physical()
	if err != nil {
		slog.Warn("network: route table", "error", err)
		return
	}
	n.mu.Lock()
	dns, suffix := routerDNS(c.gw)
	changed := first || c != n.phys
	dnsChanged := first || !slices.Equal(dns, n.dns)
	n.phys, n.dns, n.suffix = c, dns, suffix
	if n.capturing {
		n.keep(changed)
	} else { // locked, by hand or by an earlier run: the tunnels need a way out
		state.Lock()
		if locked, err := routesInPlace(); err == nil && locked {
			n.gaps(true)
			if err := blockIPv6(); err != nil {
				slog.Warn("network", "error", err)
			}
		}
		state.Unlock()
	}
	n.mu.Unlock()
	if dnsChanged {
		uplink.SetPhysicalDNS(dns)
	}
	if changed {
		uplink.SetPhysical(c.name)
	}
	if changed || dnsChanged {
		slog.Info("network: physical connection", "card", c.name, "gateway", c.gw, "dns", dns)
		n.onNet(suffix)
	}
}

// gaps needs n.mu and state.
func (n *Net) gaps(refuse bool) {
	if err := closeGaps(n.phys, n.dns, refuse); err != nil {
		slog.Warn("network", "error", err)
	}
}

// keep repairs what others change while we are connected: a DHCP client the
// name server, a network restart the routes. Needs n.mu.
func (n *Net) keep(changed bool) {
	state.Lock()
	defer state.Unlock()
	if state.tun == nil {
		return
	}
	if err := takeResolv(); err != nil {
		slog.Warn("name server", "error", err)
	}
	looseFilter(n.phys.name)
	if changed && n.phys.index != 0 {
		if err := netlink.RouteReplace(multicastRoute(n.phys.index)); err != nil {
			slog.Debug("multicast route", "error", err)
		}
	}
	if ok, err := routesInPlace(); err == nil && !ok {
		slog.Warn("network: routes were gone, setting them again")
		n.modeErr = setup(n.mtu)
	}
	// Without the kill switch a crash has to end in a normal connection, and
	// the refusal would stay.
	n.gaps(n.mode.Kill)
	if err := blockIPv6(); err != nil {
		slog.Warn("network", "error", err)
	}
}

// Open attaches to the virtual card, without sending any traffic to it yet.
func (n *Net) Open(mtu int) (stack.LinkEndpoint, error) {
	state.Lock()
	defer state.Unlock()
	f, err := openTUN()
	if err != nil {
		return nil, err
	}
	state.tun = f
	n.opened, n.mtu = true, mtu
	n.ep = channel.New(512, uint32(mtu), "")
	n.pump(f)
	return n.ep, nil
}

func (n *Net) pump(dev *os.File) {
	ep := n.ep
	n.wg.Add(2)
	go func() { // receiver → engine
		defer n.wg.Done()
		buf := make([]byte, 65535)
		for {
			c, err := dev.Read(buf)
			if err != nil {
				if errors.Is(err, os.ErrClosed) || errors.Is(err, io.EOF) {
					return
				}
				// the card is down for a moment (network restart)
				time.Sleep(200 * time.Millisecond)
				continue
			}
			if c == 0 || buf[0]>>4 != 4 {
				continue // the card has no IPv6 routes; only the kernel's own chatter
			}
			p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), buf[:c]...))})
			ep.InjectInbound(header.IPv4ProtocolNumber, p)
			p.DecRef()
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	stop := n.stop
	n.stop = func() { stop(); cancel() }
	go func() { // engine → receiver
		defer n.wg.Done()
		for {
			p := ep.ReadContext(ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			p.DecRef()
			if _, err := dev.Write(v.AsSlice()); err != nil {
				slog.Debug("tun write", "error", err)
			}
			v.Release()
		}
	}()
}

// Capture sends the receiver's traffic into the virtual card. The kill switch
// comes first: there is no moment in which something slips past.
func (n *Net) Capture(mtu int, mode Mode) error {
	if err := n.Protect(mode); err != nil {
		return fmt.Errorf("Der Kill-Switch ließ sich nicht einschalten: %w", err)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	state.Lock()
	err := setup(mtu)
	if err == nil {
		err = blockIPv6()
	}
	if err == nil {
		if err = takeResolv(); err != nil {
			err = fmt.Errorf("DNS-Server setzen: %w", err)
		}
	}
	state.Unlock()
	if err != nil {
		return err
	}
	n.capturing = true
	n.keep(true)
	return nil
}

// Protect switches the kill switch.
func (n *Net) Protect(mode Mode) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	state.Lock()
	defer state.Unlock()
	if state.tun == nil {
		return errors.New("Die virtuelle Netzwerkkarte fehlt")
	}
	if n.modeErr = persist(state.tun, mode.Kill); n.modeErr == nil {
		n.mode = mode
		slog.Info("protection", "kill_switch", mode.Kill)
		if n.capturing {
			n.gaps(mode.Kill)
		}
	}
	return n.modeErr
}

// Protection reports what is on, and why the last change failed.
func (n *Net) Protection() (Mode, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.mode, n.modeErr
}

// Info describes the physical connection.
func (n *Net) Info() (card string, addr netip.Addr, online bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.phys.name, n.phys.addr, n.phys.index != 0
}

// StopCapture lets go of the virtual card. With keepLock it stays behind and
// keeps the receiver off the internet.
func (n *Net) StopCapture(keepLock bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.capturing = false
	state.Lock()
	defer state.Unlock()
	if n.opened && state.tun != nil {
		if err := persist(state.tun, keepLock); err != nil {
			slog.Error("kill switch", "error", err)
		}
		state.tun.Close()
		state.tun = nil
	}
	if keepLock {
		return
	}
	if err := release(); err != nil {
		slog.Error("release network", "error", err)
	}
}

// Close ends everything. Call it after the engine and the tunnels are closed.
func (n *Net) Close() {
	n.stop()
	n.wg.Wait()
	if n.ep != nil {
		n.ep.Close()
	}
	uplink.ClearPhysical()
	uplink.SetPhysicalDNS(nil)
}

// WayOut is the card a normal program's packets to a leave through.
func WayOut(a netip.Addr) string {
	rs, err := netlink.RouteGet(a.AsSlice())
	if err != nil || len(rs) == 0 {
		return ""
	}
	l, err := netlink.LinkByIndex(rs[0].LinkIndex)
	if err != nil {
		return ""
	}
	return l.Attrs().Name
}

// LocalAddr is the receiver's address in its own network.
func LocalAddr() netip.Addr {
	c, _ := physical()
	return c.addr
}
