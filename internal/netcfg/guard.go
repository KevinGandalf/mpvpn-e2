package netcfg

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync/atomic"

	"github.com/KevinGandalf/mpvpn-e2/internal/core/uplink"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Two ways past the tunnels need more than the routes into the virtual card:
//
//   - A program that ties itself to the network card (SO_BINDTODEVICE) does not
//     see those routes. For it there is a refusal right behind them
//     (0.0.0.0/1 and 128.0.0.0/1 "unreachable" with a bad metric), which the
//     kernel meets before the router's default route. Our own sockets carry a
//     mark, and a rule sends marked packets to a table with the real way out.
//   - A program that asks the router for names stays in the own network. A rule
//     sends these lookups into the virtual card, where the engine answers them.
//     Kernels before 4.17 have no rules for ports. There everything for the
//     router goes into the card, and the engine passes on what is not DNS.
//
// Policy routing is in nearly all receiver kernels, but not in all. Without it
// the refusal would hit our own tunnels, so it stays out.

const (
	tableLine   = 5350 // the real way out
	tableRouter = 5351 // the router's DNS, into the virtual card

	prioMark   = 5350
	prioReply  = 5351
	prioRouter = 5352
	prioOwn6   = 5353
	prioNet6   = 5354

	refusal = 9999 // metric
)

var guard struct {
	// both protected by state
	noRules bool // the kernel has no policy routing
	noPorts bool // ... or none for ports
	near    atomic.Pointer[[]netip.Addr]
	active  atomic.Bool
}

// Near reports whether a is the router or another DNS server of the own
// network. What arrives for it in the virtual card goes there directly.
func Near(a netip.Addr) bool {
	p := guard.near.Load()
	return p != nil && slices.Contains(*p, a)
}

// Guarded reports whether programs tied to the network card are held back too.
func Guarded() bool { return guard.active.Load() }

func rule(prio int) *netlink.Rule {
	r := netlink.NewRule()
	r.Family, r.Priority = netlink.FAMILY_V4, prio
	return r
}

func ruleKey(r netlink.Rule) string {
	s := fmt.Sprint(r.Priority, r.Table, r.Mark)
	for _, n := range []any{r.Src, r.Dst} {
		s += fmt.Sprint(" ", n)
	}
	if r.Dport != nil {
		s += fmt.Sprint(" ", *r.Dport)
	}
	return s
}

// setRules makes the rules between the priorities lo and hi exactly these.
func setRules(family, lo, hi int, want []*netlink.Rule) error {
	have, err := netlink.RuleList(family)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, r := range want {
		keep[ruleKey(*r)] = true
	}
	there := map[string]bool{}
	var old []netlink.Rule
	for _, r := range have {
		if r.Priority < lo || r.Priority > hi {
			continue
		}
		if k := ruleKey(r); keep[k] && !there[k] {
			there[k] = true
		} else {
			old = append(old, r)
		}
	}
	for _, r := range want {
		if !there[ruleKey(*r)] {
			if err := netlink.RuleAdd(r); err != nil && !errors.Is(err, unix.EEXIST) {
				return err
			}
		}
	}
	for _, r := range old {
		r.Family = family
		if err := netlink.RuleDel(&r); err != nil {
			return err
		}
	}
	return nil
}

func host(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

// setTable makes the routes of a table exactly these.
func setTable(table int, want []netlink.Route) error {
	have, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return err
	}
	key := func(r netlink.Route) string {
		p := netip.MustParsePrefix("0.0.0.0/0")
		if !isDefault(r) {
			p = prefix(r.Dst)
		}
		return fmt.Sprint(p, r.LinkIndex, toAddr(r.Gw))
	}
	var there []string
	for _, r := range have {
		if k := key(r); slices.ContainsFunc(want, func(w netlink.Route) bool { return key(w) == k }) {
			there = append(there, k)
		} else {
			netlink.RouteDel(&r)
		}
	}
	for _, r := range want {
		if !slices.Contains(there, key(r)) {
			r.Table = table
			if err := netlink.RouteReplace(&r); err != nil {
				return err
			}
		}
	}
	return nil
}

// closeGaps sets up both protections. It may be called again at any time; c is
// the physical card (empty: none), dns are the servers of the own network. With
// refuse, programs tied to the card are held back. Needs state.
func closeGaps(c card, dns []netip.Addr, refuse bool) error {
	if guard.noRules {
		return nil
	}
	mark := rule(prioMark)
	mark.Mark, mark.Table = uplink.Mark, tableLine
	if !guard.active.Load() { // the first time: can this kernel do it?
		if err := setRules(netlink.FAMILY_V4, prioMark, prioMark, []*netlink.Rule{mark}); err != nil {
			guard.noRules = true
			slog.Warn("kernel without policy routing: programs tied to the network card are not held back", "error", err)
			return nil
		}
	}

	var line, router []netlink.Route
	var near []netip.Addr
	if c.index != 0 {
		l, err := netlink.LinkByIndex(c.index)
		if err != nil {
			return err
		}
		as, err := netlink.AddrList(l, netlink.FAMILY_V4)
		if err != nil {
			return err
		}
		var own []netip.Prefix
		for _, a := range as {
			p := prefix(a.IPNet).Masked()
			if p.Bits() < 32 && !slices.Contains(own, p) {
				own = append(own, p)
				line = append(line, netlink.Route{LinkIndex: c.index, Dst: ipnet(p), Scope: netlink.SCOPE_LINK})
			}
		}
		if c.gw.IsValid() && !c.gw.IsUnspecified() {
			line = append(line, netlink.Route{LinkIndex: c.index, Dst: ipnet(netip.MustParsePrefix("0.0.0.0/0")), Gw: c.gw.AsSlice(), Flags: int(netlink.FLAG_ONLINK)})
		} else {
			line = append(line, netlink.Route{LinkIndex: c.index, Dst: ipnet(netip.MustParsePrefix("0.0.0.0/0")), Scope: netlink.SCOPE_LINK})
		}
		for _, a := range append([]netip.Addr{c.gw}, dns...) {
			if a.IsValid() && !slices.Contains(near, a) && slices.ContainsFunc(own, func(p netip.Prefix) bool { return p.Contains(a) }) {
				near = append(near, a)
			}
		}
	}
	if err := setTable(tableLine, line); err != nil {
		return fmt.Errorf("Weg der Tunnel festlegen: %w", err)
	}
	guard.near.Store(&near)

	rules := []*netlink.Rule{mark}
	if tun, err := netlink.LinkByName(Name); err == nil && tun.Attrs().Flags&unix.IFF_UP != 0 {
		for _, a := range near {
			router = append(router, netlink.Route{LinkIndex: tun.Attrs().Index, Dst: ipnet(host(a)), Scope: netlink.SCOPE_LINK})
		}
		if err := setTable(tableRouter, router); err != nil {
			return fmt.Errorf("DNS des Routers umleiten: %w", err)
		}
		add := func() {
			rules = rules[:1]
			for _, a := range near {
				if guard.noPorts && c.addr.IsValid() { // answers to connections from there
					r := rule(prioReply)
					r.Src, r.Dst, r.Table = ipnet(host(c.addr)), ipnet(host(a)), tableLine
					rules = append(rules, r)
				}
				r := rule(prioRouter)
				r.Dst, r.Table = ipnet(host(a)), tableRouter
				if !guard.noPorts {
					r.Dport = netlink.NewRulePortRange(53, 53)
				}
				rules = append(rules, r)
			}
		}
		add()
		if !guard.noPorts && len(near) > 0 && !guard.active.Load() && !portRules(rules[1]) {
			guard.noPorts = true
			add()
		}
	}
	if err := setRules(netlink.FAMILY_V4, prioMark, prioRouter, rules); err != nil {
		return fmt.Errorf("Regeln setzen: %w", err)
	}

	for _, p := range captured {
		r := &netlink.Route{Dst: ipnet(p), Type: unix.RTN_UNREACHABLE, Priority: refusal, Table: unix.RT_TABLE_MAIN}
		if refuse {
			if err := netlink.RouteReplace(r); err != nil {
				return fmt.Errorf("Feste Bindung sperren: %w", err)
			}
		} else {
			netlink.RouteDel(r)
		}
	}
	guard.active.Store(refuse)
	return nil
}

// portRules tries whether the kernel understands rules for ports. Old ones
// ignore the port without a word.
func portRules(r *netlink.Rule) bool {
	if netlink.RuleAdd(r) != nil {
		return false
	}
	defer netlink.RuleDel(r)
	rs, err := netlink.RuleList(netlink.FAMILY_V4)
	return err == nil && slices.ContainsFunc(rs, func(x netlink.Rule) bool { return x.Priority == r.Priority && x.Dport != nil })
}

// openGaps removes everything closeGaps left behind, also in an earlier run.
func openGaps() {
	guard.active.Store(false)
	guard.near.Store(nil)
	for _, p := range captured {
		netlink.RouteDel(&netlink.Route{Dst: ipnet(p), Type: unix.RTN_UNREACHABLE, Priority: refusal, Table: unix.RT_TABLE_MAIN})
	}
	if setRules(netlink.FAMILY_V4, prioMark, prioRouter, nil) != nil {
		return // no policy routing
	}
	setTable(tableLine, nil)
	setTable(tableRouter, nil)
}

// rules6 refuse the IPv6 internet to programs tied to the network card as well:
// first the prefixes of the own network, then no. The main table must not be
// asked about anything else: kernels before 4.2 keep the answers in it as
// routes of their own, which would win against the refusal from then on.
func rules6() []*netlink.Rule {
	var rules []*netlink.Rule
	rs, _ := netlink.RouteList(nil, netlink.FAMILY_V6)
	for _, r := range rs {
		if r.Dst == nil || r.Gw != nil || r.LinkIndex == 0 || r.Type != unix.RTN_UNICAST {
			continue
		}
		if p := prefix(r.Dst); p.Bits() > global6.Bits() && p.Bits() < 128 && global6.Contains(p.Addr()) {
			own := rule(prioOwn6)
			own.Family, own.Dst, own.Table = netlink.FAMILY_V6, ipnet(p), unix.RT_TABLE_MAIN
			if !slices.ContainsFunc(rules, func(x *netlink.Rule) bool { return ruleKey(*x) == ruleKey(*own) }) {
				rules = append(rules, own)
			}
		}
	}
	no := rule(prioNet6)
	no.Family, no.Dst, no.Type = netlink.FAMILY_V6, ipnet(global6), unix.RTN_UNREACHABLE
	return append(rules, no)
}
