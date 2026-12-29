// Package app ties tunnels, packet engine and the network of the receiver together.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-e2/internal/core/geo"
	"github.com/KevinGandalf/mpvpn-e2/internal/core/openvpn"
	"github.com/KevinGandalf/mpvpn-e2/internal/core/sinkhole"
	"github.com/KevinGandalf/mpvpn-e2/internal/core/uplink"
	"github.com/KevinGandalf/mpvpn-e2/internal/core/wgquick"
	"github.com/KevinGandalf/mpvpn-e2/internal/engine"
	"github.com/KevinGandalf/mpvpn-e2/internal/netcfg"
	"github.com/KevinGandalf/mpvpn-e2/internal/split"
	"github.com/KevinGandalf/mpvpn-e2/internal/winsys"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	defaultMTU    = 1420
	probeInterval = 10 * time.Second
	probeTimeout  = 3 * time.Second
	probeFails    = 3
	retryEvery    = 15 * time.Second
	maxTunnels    = 10
	resumeFor     = 5 * time.Minute
)

// probeTarget is the health check: a TCP connect through the tunnel.
var probeTarget = "1.1.1.1:443"

// Net is the operating system side (netcfg, a fake in tests).
type Net interface {
	Open(mtu int) (stack.LinkEndpoint, error)
	Capture(mtu int, mode netcfg.Mode) error
	Protect(mode netcfg.Mode) error
	Protection() (on netcfg.Mode, err error)
	Info() (card string, addr netip.Addr, online bool)
	StopCapture(keepLock bool)
	Close()
}

// Lock is the kill switch as an earlier run may have left it: its rules
// outlive a crash.
type Lock interface {
	Locked() (bool, error)
	// Engage cuts the receiver off; the own network stays reachable.
	Engage() error
	Release() error
}

// App is the running program.
type App struct {
	path     string
	startNet func(onNetwork func(suffix string)) (Net, error)
	lock     Lock
	blocker  *sinkhole.Engine

	op sync.Mutex // one change at a time (connect, add, remove …)

	mu      sync.Mutex // the fields below
	cfg     Config
	run     *running
	problem map[string]string // tunnel name → why it did not start
	lastErr string
}

type running struct {
	net   Net
	eng   *engine.Engine
	ups   *uplink.Set
	since time.Time
	stop  chan struct{}
	done  chan struct{}
	// the ad blocker fetches its lists while connected
	endLists context.CancelFunc
	lists    chan struct{}
}

// New loads the configuration from dir. The blocklists go to cache: a folder
// in memory spares the receiver's flash.
func New(dir, cache string, startNet func(onNetwork func(suffix string)) (Net, error), lock Lock) (*App, error) {
	p := filepath.Join(dir, "config.json")
	c, err := loadConfig(p)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	a := &App{path: p, cfg: c, startNet: startNet, lock: lock, problem: map[string]string{}}
	a.blocker = sinkhole.New(filepath.Join(cache, "sinkhole"), a.dialTunnel)
	a.applyBlocker(c.Blocker)
	return a, nil
}

func (a *App) config() Config {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.cfg
	c.Tunnels = slices.Clone(c.Tunnels)
	return c
}

// change edits and saves the configuration.
func (a *App) change(f func(c *Config) error) error {
	c := a.config()
	if err := f(&c); err != nil {
		return err
	}
	if err := c.save(a.path); err != nil {
		return fmt.Errorf("Einstellungen speichern: %w", err)
	}
	a.mu.Lock()
	a.cfg = c
	a.mu.Unlock()
	return nil
}

func (a *App) running() *running {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.run
}

func (a *App) setProblem(name, text string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if text == "" {
		delete(a.problem, name)
	} else {
		a.problem[name] = text
	}
}

// Resume goes on where the last run ended: locked, connected or neither. With
// the kill switch the receiver is cut off until the tunnels are up. It keeps
// trying, because right after booting there may be no network yet.
// boot: the receiver was just switched on.
func (a *App) Resume(boot bool) {
	c := a.config()
	if boot && c.Connected && !c.Autostart {
		if err := a.change(func(c *Config) error { c.Connected = false; return nil }); err != nil {
			slog.Error("settings", "error", err)
		}
		c.Connected = false
	}
	if !c.LockAtStart(boot) {
		a.op.Lock()
		if a.running() == nil {
			if err := a.release(); err != nil { // left by a crash or a power cut
				slog.Error("clean up", "error", err)
			}
		}
		a.op.Unlock()
	} else {
		a.op.Lock()
		err := a.lock.Engage()
		a.op.Unlock()
		if err != nil {
			slog.Error("kill switch", "error", err)
		}
	}
	for end := time.Now().Add(resumeFor); a.config().Connected && a.running() == nil; time.Sleep(retryEvery) {
		err := a.Connect()
		if err == nil {
			return
		}
		slog.Error("connect", "error", err)
		if !a.locked() && time.Now().After(end) {
			return
		}
	}
}

// Lock cuts the receiver off at once and ends the tunnels, whatever the settings
// say. Disconnect or Connect ends it.
func (a *App) Lock() error {
	a.op.Lock()
	defer a.op.Unlock()
	if err := a.lock.Engage(); err != nil {
		return fmt.Errorf("Das Internet ließ sich nicht sperren: %w", err)
	}
	slog.Info("locked by hand")
	a.disconnect(true)
	return a.change(func(c *Config) error { c.Connected, c.Locked = false, true; return nil })
}

func (a *App) locked() bool {
	on, err := a.lock.Locked()
	if err != nil {
		slog.Warn("kill switch: state unknown", "error", err)
	}
	return on
}

// Connect starts the tunnels and sends the receiver's traffic through them.
func (a *App) Connect() error {
	a.op.Lock()
	defer a.op.Unlock()
	err := a.connect()
	a.mu.Lock()
	a.lastErr = ""
	if err != nil {
		a.lastErr = err.Error()
	}
	a.mu.Unlock()
	return err
}

func (a *App) connect() error {
	if a.running() != nil {
		return nil
	}
	c := a.config()
	if !slices.ContainsFunc(c.Tunnels, func(t Tunnel) bool { return t.Enabled }) {
		return errors.New("Bitte zuerst einen Tunnel hinzufügen oder einschalten")
	}
	r := &running{ups: uplink.NewSet(nil), since: time.Now(), stop: make(chan struct{}), done: make(chan struct{})}
	var suffix struct {
		sync.Mutex
		s string
	}
	onNet := func(s string) {
		suffix.Lock()
		defer suffix.Unlock()
		suffix.s = s
		if r.eng != nil {
			r.eng.DNS.LocalSuffix.Store(&s)
		}
	}
	n, err := a.startNet(onNet)
	if err != nil {
		return err
	}
	r.net = n
	// Left by a crash: then a failed attempt must not open the receiver up.
	keepLock := (c.KillSwitch || c.Locked) && a.locked()
	fail := func(err error) error {
		n.StopCapture(keepLock)
		if r.eng != nil {
			r.eng.Close()
		}
		closeAll(r.ups)
		n.Close()
		return err
	}
	mtu := defaultMTU
	for _, t := range c.Tunnels {
		if t.Enabled {
			mtu = min(mtu, mtuOf(t.Conf))
		}
	}
	ep, err := n.Open(mtu)
	if err != nil {
		return fail(err)
	}
	eng, err := engine.New(ep, r.ups, c.Strategy)
	if err != nil {
		return fail(err)
	}
	eng.Near = netcfg.Near
	suffix.Lock()
	r.eng = eng
	s := suffix.s
	eng.DNS.LocalSuffix.Store(&s)
	eng.DNS.Blocker.Store(a.blocker)
	eng.Split.Store(split.Compile(c.Split))
	owner := winsys.Owner
	eng.Owner.Store(&owner)
	suffix.Unlock()

	a.startMissing(r)
	if r.ups.Len() == 0 {
		return fail(errors.New("Kein Tunnel ließ sich starten. " + a.firstProblem()))
	}
	// Wait a moment for the first tunnel: the switch should not cut the
	// receiver off. If none answers, connect anyway and keep trying; nothing leaves
	// unprotected then.
	for end := time.Now().Add(6 * time.Second); time.Now().Before(end) && !anyHealthy(r.ups); {
		time.Sleep(50 * time.Millisecond)
	}
	// A lock set by hand holds until everything works, also with the kill
	// switch off.
	mode := c.mode()
	mode.Kill = mode.Kill || keepLock
	if err := n.Capture(mtu, mode); err != nil {
		return fail(err)
	}
	if mode != c.mode() {
		if err := n.Protect(c.mode()); err != nil {
			return fail(err)
		}
	}
	winsys.FlushDNS()
	go a.retry(r)
	ctx, cancel := context.WithCancel(context.Background())
	r.endLists, r.lists = cancel, make(chan struct{})
	a.mu.Lock()
	a.run = r
	a.mu.Unlock()
	go func() {
		defer close(r.lists)
		a.blocker.Run(ctx, 2*time.Second)
	}()
	slog.Info("connected", "tunnels", r.ups.Len(), "mtu", mtu)
	return a.change(func(c *Config) error { c.Connected, c.Locked = true, false; return nil })
}

func (a *App) firstProblem() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	for n, p := range a.problem {
		return n + ": " + p
	}
	return ""
}

func anyHealthy(s *uplink.Set) bool {
	return slices.ContainsFunc(s.Snapshot(), func(u uplink.Uplink) bool { return u.Healthy() })
}

func closeAll(s *uplink.Set) {
	list := s.Snapshot()
	s.Replace(nil)
	for _, u := range list {
		u.Close()
	}
}

// startMissing starts the enabled tunnels that do not run yet.
func (a *App) startMissing(r *running) {
	for _, t := range a.config().Tunnels {
		if !t.Enabled || r.ups.Get(t.Name) != nil {
			continue
		}
		u, err := startTunnel(t)
		if err != nil {
			slog.Warn("tunnel did not start", "tunnel", t.Name, "error", err)
			a.setProblem(t.Name, err.Error())
			continue
		}
		a.setProblem(t.Name, "")
		r.ups.Replace(ordered(append(r.ups.Snapshot(), u), a.config().Tunnels))
	}
}

// ordered keeps the order of the list: it decides for the failover strategy.
func ordered(ups []uplink.Uplink, ts []Tunnel) []uplink.Uplink {
	pos := func(n string) int { return slices.IndexFunc(ts, func(t Tunnel) bool { return t.Name == n }) }
	slices.SortStableFunc(ups, func(x, y uplink.Uplink) int { return pos(x.Name()) - pos(y.Name()) })
	return ups
}

func startTunnel(t Tunnel) (uplink.Uplink, error) {
	if openvpn.IsProfile(t.Conf) {
		u, err := uplink.NewOVPNUplink(t.Name, t.Conf, defaultMTU, 1, false)
		if err != nil {
			return nil, errors.New(ovpnError(err.Error()))
		}
		uplink.StartHealth(u, probeTarget, probeInterval, probeTimeout, probeFails)
		return u, nil
	}
	ip, ok := wgquick.LocalIP(t.Conf)
	if !ok {
		return nil, errors.New("Address fehlt in der Datei")
	}
	u, err := uplink.NewWGUplink(t.Name, t.Conf, ip, mtuOf(t.Conf), 1, false)
	if err != nil {
		return nil, err
	}
	uplink.StartHealth(u, probeTarget, probeInterval, probeTimeout, probeFails)
	return u, nil
}

// mtuOf reads the MTU line of a WireGuard file.
func mtuOf(conf string) int {
	for _, l := range strings.Split(wgquick.Normalize(conf), "\n") {
		k, v, _ := strings.Cut(l, "=")
		if strings.EqualFold(strings.TrimSpace(k), "mtu") {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1280 && n <= 1420 {
				return n
			}
		}
	}
	return defaultMTU
}

// retry starts tunnels that failed (a server name that did not resolve).
func (a *App) retry(r *running) {
	defer close(r.done)
	t := time.NewTicker(retryEvery)
	defer t.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-t.C:
			if a.op.TryLock() { // else a change is under way
				select {
				case <-r.stop:
				default:
					a.startMissing(r)
				}
				a.op.Unlock()
			}
		}
	}
}

// Disconnect puts the receiver back on its normal connection.
func (a *App) Disconnect() error {
	a.op.Lock()
	defer a.op.Unlock()
	a.disconnect(false)
	err := a.change(func(c *Config) error { c.Connected, c.Locked = false, false; return nil })
	return errors.Join(a.release(), err)
}

// Shutdown ends the tunnels without remembering it for the next start. The
// kill switch stays: an update or a restart of the program must not open a gap.
func (a *App) Shutdown() {
	a.op.Lock()
	defer a.op.Unlock()
	c := a.config()
	if c.LockAtStart(false) && (a.running() != nil || a.locked()) {
		a.disconnect(true)
		return
	}
	a.disconnect(false)
	if err := a.release(); err != nil {
		slog.Error("kill switch", "error", err)
	}
}

// release opens the receiver up again, also after an earlier crash.
func (a *App) release() error {
	if err := a.lock.Release(); err != nil {
		return fmt.Errorf("Die Sperre ließ sich nicht aufheben: %w. Bitte den Receiver neu starten", err)
	}
	return nil
}

func (a *App) disconnect(keepLock bool) {
	a.mu.Lock()
	r := a.run
	a.run = nil
	clear(a.problem)
	a.lastErr = ""
	a.mu.Unlock()
	if r == nil {
		return
	}
	close(r.stop)
	r.endLists()
	<-r.done
	<-r.lists
	r.net.StopCapture(keepLock)
	r.eng.Close()
	closeAll(r.ups)
	r.net.Close()
	slog.Info("disconnected")
}

// Add stores a WireGuard file or a complete OpenVPN profile and starts it when
// connected.
func (a *App) Add(name, conf string) error { return a.AddWith(name, conf, nil, "", "") }

// AddWith also takes what an OpenVPN profile may need besides itself.
func (a *App) AddWith(name, conf string, files []File, user, pass string) error {
	a.op.Lock()
	defer a.op.Unlock()
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 40 || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' }) {
		return errors.New("Bitte einen Namen mit höchstens 40 Zeichen angeben")
	}
	var err error
	if openvpn.IsProfile(conf) {
		conf, err = completeOVPN(conf, files, user, pass)
	} else {
		conf, err = checkWG(conf)
	}
	if err != nil {
		return err
	}
	err = a.change(func(c *Config) error {
		if len(c.Tunnels) >= maxTunnels {
			return fmt.Errorf("Mehr als %d Tunnel gehen nicht", maxTunnels)
		}
		if slices.ContainsFunc(c.Tunnels, func(t Tunnel) bool { return strings.EqualFold(t.Name, name) }) {
			return errors.New("Diesen Namen gibt es schon")
		}
		c.Tunnels = append(c.Tunnels, Tunnel{Name: name, Conf: conf, Enabled: true})
		return nil
	})
	if err == nil {
		if r := a.running(); r != nil {
			a.startMissing(r)
		}
	}
	return err
}

func checkWG(conf string) (string, error) {
	conf = wgquick.Repair(conf)
	if !wgquick.Is(conf) {
		return "", errors.New("Das ist weder eine WireGuard-Datei ([Interface] und [Peer] fehlen) noch ein OpenVPN-Profil (remote fehlt)")
	}
	for _, i := range wgquick.Check(conf).Issues {
		if i.Level == wgquick.LevelError {
			return "", fmt.Errorf("Zeile %d: %s. %s", i.Line, i.DE, i.HintDE)
		}
	}
	_, err := wgquick.Parse(conf)
	return conf, err
}

func index(c *Config, name string) (int, error) {
	i := slices.IndexFunc(c.Tunnels, func(t Tunnel) bool { return t.Name == name })
	if i < 0 {
		return 0, errors.New("Diesen Tunnel gibt es nicht")
	}
	return i, nil
}

// Remove deletes a tunnel.
func (a *App) Remove(name string) error {
	return a.edit(name, func(c *Config, i int) { c.Tunnels = slices.Delete(c.Tunnels, i, i+1) })
}

// Enable switches a tunnel on or off.
func (a *App) Enable(name string, on bool) error {
	return a.edit(name, func(c *Config, i int) { c.Tunnels[i].Enabled = on })
}

// First moves a tunnel to the top (failover uses the first one that works).
func (a *App) First(name string) error {
	return a.edit(name, func(c *Config, i int) {
		t := c.Tunnels[i]
		c.Tunnels = slices.Insert(slices.Delete(c.Tunnels, i, i+1), 0, t)
	})
}

func (a *App) edit(name string, f func(c *Config, i int)) error {
	a.op.Lock()
	defer a.op.Unlock()
	err := a.change(func(c *Config) error {
		i, err := index(c, name)
		if err == nil {
			f(c, i)
		}
		return err
	})
	if err != nil {
		return err
	}
	c := a.config()
	wanted := func(n string) bool {
		return slices.ContainsFunc(c.Tunnels, func(t Tunnel) bool { return t.Name == n && t.Enabled })
	}
	if !wanted(name) {
		a.setProblem(name, "")
	}
	r := a.running()
	if r == nil {
		return nil
	}
	var keep, gone []uplink.Uplink
	for _, u := range r.ups.Snapshot() {
		if wanted(u.Name()) {
			keep = append(keep, u)
		} else {
			gone = append(gone, u)
		}
	}
	r.ups.Replace(ordered(keep, c.Tunnels))
	for _, u := range gone {
		u.Close()
	}
	a.startMissing(r)
	return nil
}

// SetStrategy changes how connections are spread.
func (a *App) SetStrategy(s string) error {
	a.op.Lock()
	defer a.op.Unlock()
	if !engine.ValidStrategy(s) {
		return errors.New("Unbekannte Verteilung")
	}
	if r := a.running(); r != nil {
		if err := r.eng.SetStrategy(s); err != nil {
			return err
		}
	}
	return a.change(func(c *Config) error { c.Strategy = s; return nil })
}

// SetKillSwitch switches the kill switch.
func (a *App) SetKillSwitch(on bool) error { return a.protect(func(c *Config) { c.KillSwitch = on }) }

// SetAutostart decides whether it connects when the receiver is switched on.
func (a *App) SetAutostart(on bool) error {
	a.op.Lock()
	defer a.op.Unlock()
	return a.change(func(c *Config) error { c.Autostart = on; return nil })
}

// protect changes the rules first: the setting never promises more than
// the kernel does.
func (a *App) protect(f func(c *Config)) error {
	a.op.Lock()
	defer a.op.Unlock()
	c := a.config()
	f(&c)
	if r := a.running(); r != nil {
		if err := r.net.Protect(c.mode()); err != nil {
			return fmt.Errorf("Der Receiver hat die Änderung nicht angenommen: %w", err)
		}
	} else if !c.KillSwitch && !c.Locked {
		if err := a.release(); err != nil {
			return err
		}
	} else if a.locked() {
		if err := a.lock.Engage(); err != nil {
			return fmt.Errorf("Der Receiver hat die Änderung nicht angenommen: %w", err)
		}
	}
	return a.change(func(c *Config) error { f(c); return nil })
}

// TunnelStatus is one row of the page.
type TunnelStatus struct {
	Name     string `json:"name"`
	Type     string `json:"type"` // wireguard, openvpn
	Endpoint string `json:"endpoint"`
	Enabled  bool   `json:"enabled"`
	State    string `json:"state"` // off, starting, up, down, error
	Problem  string `json:"problem,omitempty"`
	RTT      int64  `json:"rtt_ms"`
	Active   int64  `json:"active"`
	In       uint64 `json:"in"`
	Out      uint64 `json:"out"`
}

// Traffic counts one way out.
type Traffic struct {
	Active int64  `json:"active"`
	In     uint64 `json:"in"`
	Out    uint64 `json:"out"`
}

// Status is what the page shows.
type Status struct {
	Connected  bool           `json:"connected"`
	Since      time.Time      `json:"since,omitzero"`
	Card       string         `json:"card,omitempty"`
	Online     bool           `json:"online"`
	Strategy   string         `json:"strategy"`
	KillSwitch bool           `json:"kill_switch"`
	Autostart  bool           `json:"autostart"`
	KillOn     bool           `json:"kill_on"`
	Locked     bool           `json:"locked"`  // not connected, and blocked
	ByHand     bool           `json:"by_hand"` // … because the user wanted it
	GuardError string         `json:"guard_error,omitempty"`
	Queries    uint64         `json:"dns_queries"`
	Failed     uint64         `json:"dns_failed"`
	Blocker    bool           `json:"blocker"`
	Split      int            `json:"split"`  // rules in force
	Direct     Traffic        `json:"direct"` // past the tunnels by a rule
	Error      string         `json:"error,omitempty"`
	Tunnels    []TunnelStatus `json:"tunnels"`
}

// Status collects it. Private keys are never part of it.
func (a *App) Status() Status {
	c := a.config()
	a.mu.Lock()
	r := a.run
	s := Status{Strategy: c.Strategy, KillSwitch: c.KillSwitch, Autostart: c.Autostart, ByHand: c.Locked, Blocker: c.Blocker.Enabled, Error: a.lastErr, Tunnels: []TunnelStatus{}}
	problems := map[string]string{}
	for k, v := range a.problem {
		problems[k] = v
	}
	a.mu.Unlock()
	for _, x := range c.Split {
		if !x.Off {
			s.Split++
		}
	}
	if r != nil {
		_, s.Direct.In, s.Direct.Out, s.Direct.Active = r.eng.Direct().Snapshot()
		s.Connected, s.Since = true, r.since
		s.Card, _, s.Online = r.net.Info()
		on, err := r.net.Protection()
		s.KillOn = on.Kill
		if err != nil {
			s.GuardError = err.Error()
		}
		s.Queries, s.Failed = r.eng.DNS.Stats()
	} else {
		s.Locked, _ = a.lock.Locked()
	}
	for _, t := range c.Tunnels {
		ts := TunnelStatus{Name: t.Name, Enabled: t.Enabled, State: "off", Type: "wireguard"}
		if openvpn.IsProfile(t.Conf) {
			ts.Type, ts.Endpoint = "openvpn", openvpn.FirstRemote(t.Conf)
		} else {
			ts.Endpoint = wgquick.Check(t.Conf).Endpoint
		}
		if p := problems[t.Name]; p != "" && t.Enabled {
			ts.State, ts.Problem = "error", p
		}
		if r != nil {
			if u := r.ups.Get(t.Name); u != nil {
				ts.RTT = u.RTT().Milliseconds()
				_, ts.In, ts.Out, ts.Active = u.Metrics().Snapshot()
				switch {
				case u.Healthy():
					ts.State = "up"
				case ts.RTT == 0:
					ts.State = "starting"
				default:
					ts.State = "down"
				}
				if o, ok := u.(*uplink.OVPNUplink); ok && ts.State != "up" {
					if e, _ := o.Status()["error"].(string); e != "" {
						ts.State, ts.Problem = "error", ovpnError(e)
					}
				}
			}
		}
		s.Tunnels = append(s.Tunnels, ts)
	}
	return s
}

// DNS returns the resolver while connected.
func (a *App) DNS() *engine.DNS {
	if r := a.running(); r != nil {
		return r.eng.DNS
	}
	return nil
}

// Exit is the public address seen through one way.
type Exit struct {
	Name    string `json:"name"`
	IP      string `json:"ip,omitempty"`
	Country string `json:"country,omitempty"`
	Org     string `json:"org,omitempty"`
	Error   string `json:"error,omitempty"`
}

func exit(ctx context.Context, name string, dial geo.DialFunc) Exit {
	i, err := geo.ExitIP(ctx, dial)
	if err != nil {
		slog.Info("exit address not determined", "way", name, "error", err)
		return Exit{Name: name, Error: "nicht ermittelt"}
	}
	return Exit{Name: name, IP: i.IP, Country: i.Country, Org: i.Org}
}

// Exits asks for the address of the own line and of every working tunnel.
func (a *App) Exits(ctx context.Context) (line Exit, tunnels []Exit) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tunnels = []Exit{}
	r := a.running()
	if r == nil {
		return exit(ctx, "", uplink.DialPhysical), tunnels
	}
	var ups []uplink.Uplink
	for _, u := range r.ups.Snapshot() {
		if u.Healthy() {
			ups = append(ups, u)
		}
	}
	tunnels = make([]Exit, len(ups))
	var wg sync.WaitGroup
	wg.Go(func() { line = exit(ctx, "", uplink.DialPhysical) })
	for i, u := range ups {
		wg.Go(func() { tunnels[i] = exit(ctx, u.Name(), u.DialContext) })
	}
	wg.Wait()
	return line, tunnels
}
