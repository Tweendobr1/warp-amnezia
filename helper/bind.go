package main

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// liteBind is a minimal UDP bind for a single userspace WireGuard/AmneziaWG
// device. It sends encrypted packets from an ordinary ephemeral UDP socket on
// the host and never creates a TUN interface.
type liteBind struct {
	mu   sync.Mutex
	conn *net.UDPConn
}

type udpEndpoint struct {
	dst netip.AddrPort
}

func newLiteBind() *liteBind {
	return &liteBind{}
}

func (b *liteBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		return nil, 0, errors.New("UDP bind is already open")
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.conn = c
	actual := uint16(c.LocalAddr().(*net.UDPAddr).Port)
	receive := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		if len(bufs) == 0 || len(sizes) == 0 || len(eps) == 0 {
			return 0, errors.New("missing receive buffers")
		}
		for {
			n, addr, err := c.ReadFromUDPAddrPort(bufs[0])
			if err == nil {
				sizes[0] = n
				eps[0] = &udpEndpoint{dst: addr}
				return 1, nil
			}
			if errors.Is(err, net.ErrClosed) {
				return 0, net.ErrClosed
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			// Windows reports ICMP port unreachable as a transient read error
			// on connected sockets; on unconnected UDP sockets simply retry.
			continue
		}
	}
	return []conn.ReceiveFunc{receive}, actual, nil
}

func (b *liteBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	c := b.conn
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	addr, ok := ep.(*udpEndpoint)
	if !ok || addr == nil {
		return errors.New("invalid UDP endpoint")
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, addr.dst); err != nil {
			return err
		}
	}
	return nil
}

func (b *liteBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &udpEndpoint{dst: addr}, nil
}

func (b *liteBind) Close() error {
	b.mu.Lock()
	c := b.conn
	b.conn = nil
	b.mu.Unlock()
	if c == nil {
		return nil
	}
	return c.Close()
}

func (b *liteBind) SetMark(uint32) error { return nil }
func (b *liteBind) BatchSize() int       { return 1 }

func (e *udpEndpoint) ClearSrc()           {}
func (e *udpEndpoint) SrcToString() string { return "" }
func (e *udpEndpoint) DstToString() string { return e.dst.String() }
func (e *udpEndpoint) DstToBytes() []byte {
	b, _ := e.dst.MarshalBinary()
	return b
}
func (e *udpEndpoint) DstIP() netip.Addr { return e.dst.Addr() }
func (e *udpEndpoint) SrcIP() netip.Addr { return netip.Addr{} }
