package engine

import (
	"context"
	"net/netip"
	"time"

	"github.com/KevinGandalf/mpvpn-e2/internal/core/uplink"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

var pingSlots = make(chan struct{}, 64)

// ping forwards ICMP echo requests ("ping" on the receiver) through a tunnel.
func (e *Engine) ping(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	dst, src := addr(id.LocalAddress), addr(id.RemoteAddress)
	if !forwardable(dst) {
		return true
	}
	echo := append([]byte(nil), pkt.TransportHeader().Slice()...)
	echo = append(echo, pkt.Data().AsRange().ToSlice()...)
	if len(echo) < header.ICMPv4MinimumSize || header.ICMPv4(echo).Type() != header.ICMPv4Echo {
		return true
	}
	ident := header.ICMPv4(echo).Ident()
	send := pingDirect
	if !e.near(dst) {
		p, ok := e.pick(dst, nil).(uplink.Pinger)
		if !ok {
			return true
		}
		send = p.Ping
	}
	select {
	case pingSlots <- struct{}{}:
	default:
		return true
	}
	go func() {
		defer func() { <-pingSlots }()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		reply, err := send(ctx, dst, echo)
		if err != nil || len(reply) < header.ICMPv4MinimumSize || header.ICMPv4(reply).Type() != header.ICMPv4EchoReply {
			return
		}
		// The tunnel's ping socket used its own identifier; The program waits for
		// the one it sent.
		header.ICMPv4(reply).SetIdentWithChecksumUpdate(ident)
		e.injectICMP(dst, src, reply)
	}()
	return true
}

func (e *Engine) injectICMP(from, to netip.Addr, msg []byte) {
	ip := make([]byte, header.IPv4MinimumSize+len(msg))
	h := header.IPv4(ip)
	h.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(ip)),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(from.As4()),
		DstAddr:     tcpip.AddrFrom4(to.As4()),
	})
	h.SetChecksum(^h.CalculateChecksum())
	copy(ip[header.IPv4MinimumSize:], msg)
	e.stack.WriteRawPacket(nicID, header.IPv4ProtocolNumber, buffer.MakeWithData(ip))
}

// pingDirect sends the request through the physical card.
func pingDirect(ctx context.Context, dst netip.Addr, echo []byte) ([]byte, error) {
	c, err := uplink.DialPhysical(ctx, "ip4:icmp", dst.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	if _, err := c.Write(echo); err != nil {
		return nil, err
	}
	want := header.ICMPv4(echo)
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		b := buf[:n]
		if n >= header.IPv4MinimumSize && b[0]>>4 == 4 { // raw sockets show the IP header
			if h := int(b[0]&15) * 4; h <= n {
				b = b[h:]
			}
		}
		if len(b) < header.ICMPv4MinimumSize {
			continue
		}
		if r := header.ICMPv4(b); r.Type() == header.ICMPv4EchoReply && r.Ident() == want.Ident() && r.Sequence() == want.Sequence() {
			return b, nil
		}
	}
}
