package uplink

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"

	"github.com/KevinGandalf/mpvpn-e2/internal/core/transport"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
)

// Every tunnel socket must leave through the physical network card, never
// through our own virtual one (that would be a loop). MPVPN uses a fwmark and
// policy routing for this, but some receiver kernels are built without it.
// SO_BINDTODEVICE works on all of them: a socket tied to eth0 does not see the
// routes into the virtual card and takes the router's default route. Where the
// kernel has policy routing, that way is closed to all other programs and Mark
// opens it (internal/netcfg/guard.go).

// Mark is on every packet the program itself sends past the virtual card.
const Mark = 0x4d5045

var phys struct {
	sync.Mutex
	name  string // "": no physical network at the moment
	set   bool   // false: do not bind at all (tests, not connected)
	binds map[*physBind]struct{}
}

// SetPhysical ties all tunnel sockets, open and future, to the interface.
// "" means there is no network: tunnels send nothing until the next call.
func SetPhysical(name string) { setPhysical(name, true) }

// ClearPhysical lets the system choose the interface again.
func ClearPhysical() { setPhysical("", false) }

func setPhysical(name string, set bool) {
	phys.Lock()
	defer phys.Unlock()
	phys.name, phys.set = name, set
	for b := range phys.binds {
		_ = b.apply()
	}
}

// Physical returns what SetPhysical set.
func Physical() (name string, set bool) {
	phys.Lock()
	defer phys.Unlock()
	return phys.name, phys.set
}

func isPhysicalSet() bool { _, set := Physical(); return set }

var errNoNetwork = errors.New("no network connection")

func bindTo(c syscall.RawConn, name string) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		if name != "" {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, Mark)
		}
		if serr == nil {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, name)
		}
	}); err != nil {
		return err
	}
	return serr
}

// markSocket ties a socket to the physical network card. Sockets to this
// receiver itself are left alone.
func markSocket(_, addr string, c syscall.RawConn) error {
	name, set := Physical()
	if !set || strings.HasPrefix(addr, "127.") {
		return nil
	}
	if name == "" {
		return errNoNetwork
	}
	return bindTo(c, name)
}

// physBind is a plain IPv4 WireGuard bind, one datagram at a time. The bind of
// wireguard-go reads 128 datagrams of 64 KB each at once, which costs about
// 17 MB per tunnel: too much for a receiver.
type physBind struct {
	mu   sync.RWMutex
	pc   *net.UDPConn
	mute bool // no physical network: send nothing
}

type endpoint struct{ netip.AddrPort }

func (e *endpoint) ClearSrc()           {}
func (e *endpoint) SrcToString() string { return "" }
func (e *endpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e *endpoint) DstIP() netip.Addr   { return e.Addr() }
func (e *endpoint) DstToString() string { return e.String() }
func (e *endpoint) DstToBytes() []byte  { b, _ := e.MarshalBinary(); return b }

func (b *physBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	phys.Lock()
	defer phys.Unlock()
	b.mu.Lock()
	if b.pc != nil {
		b.mu.Unlock()
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(port)})
	if err != nil {
		b.mu.Unlock()
		return nil, 0, err
	}
	b.pc = pc
	b.mu.Unlock()
	if err := b.apply(); err != nil {
		b.mu.Lock()
		b.pc = nil
		b.mu.Unlock()
		pc.Close()
		return nil, 0, fmt.Errorf("bind to network card: %w", err)
	}
	if phys.binds == nil {
		phys.binds = map[*physBind]struct{}{}
	}
	phys.binds[b] = struct{}{}
	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, from, err := pc.ReadFromUDPAddrPort(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = &endpoint{netip.AddrPortFrom(from.Addr().Unmap(), from.Port())}
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, uint16(pc.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *physBind) Close() error {
	phys.Lock()
	delete(phys.binds, b)
	phys.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pc == nil {
		return nil
	}
	err := b.pc.Close()
	b.pc = nil
	return err
}

// apply needs phys locked. If the card cannot be set, the bind stays silent:
// better no tunnel than one that runs in circles.
func (b *physBind) apply() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pc == nil {
		return nil
	}
	b.mute = phys.set && phys.name == ""
	if b.mute {
		return nil
	}
	name := ""
	if phys.set {
		name = phys.name
	}
	rc, err := b.pc.SyscallConn()
	if err == nil {
		err = bindTo(rc, name)
	}
	if err != nil && !phys.set {
		return nil // nothing to undo without the right to bind (tests)
	}
	b.mute = err != nil
	return err
}

func (b *physBind) SetMark(uint32) error { return nil }
func (b *physBind) BatchSize() int       { return 1 }

func (b *physBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.RLock()
	pc, mute := b.pc, b.mute
	b.mu.RUnlock()
	if pc == nil {
		return net.ErrClosed
	}
	if mute {
		return errNoNetwork
	}
	for _, p := range bufs {
		if _, err := pc.WriteToUDPAddrPort(p, e.AddrPort); err != nil {
			return err
		}
	}
	return nil
}

func (b *physBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &endpoint{netip.AddrPortFrom(a.Addr().Unmap(), a.Port())}, nil
}

func bindFor(name, rawConf string) (conn.Bind, error) {
	if usesObfuscation(rawConf) {
		return nil, fmt.Errorf("uplink %s uses obfuscation, which MPVPN E2 does not support", name)
	}
	return &physBind{}, nil
}

func httpsTransport(string) (func(ctx context.Context) (transport.Packet, error), error) {
	return nil, errors.New("MPVPN E2 does not support the https transport")
}

func usesObfuscation(rawConf string) bool {
	for _, line := range strings.Split(rawConf, "\n") {
		if strings.EqualFold(strings.TrimSpace(line), "[obfuscation]") {
			return true
		}
	}
	return false
}
