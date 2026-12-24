// Package tunneltest gives tests WireGuard sockets on 127.0.0.1 only, so that a test never listens on the computer's
// network interfaces.
package tunneltest

import (
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// NewBind makes a WireGuard socket on 127.0.0.1.
func NewBind() conn.Bind { return &bind{} }

// NewBindShowing makes sockets on 127.0.0.1 that show every sender at this address, so that a test can have a device
// that came from the public internet.
func NewBindShowing(address netip.Addr) func() conn.Bind {
	return func() conn.Bind { return &bind{shown: address} }
}

// NewBindBehindRouter makes a socket on 127.0.0.1 of a computer behind an ordinary home router: nothing reaches it
// from an address and port it has not sent to. Without that, a server's packets from a new port arrive and repair a
// connection that no real computer could repair.
func NewBindBehindRouter() conn.Bind { return &bind{sent: map[netip.AddrPort]bool{}} }

var loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})

type bind struct {
	shown netip.Addr // not valid: senders are shown as they are

	mu     sync.Mutex
	socket *net.UDPConn
	sent   map[netip.AddrPort]bool // behind a router: where it has sent to; nil: anything arrives
}

func (b *bind) passes(from netip.AddrPort) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sent == nil || b.sent[from]
}

func (b *bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.socket = socket
	receive := func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		var n int
		var from netip.AddrPort
		for {
			var err error
			if n, from, err = socket.ReadFromUDPAddrPort(packets[0]); err != nil {
				return 0, net.ErrClosed
			}
			if b.passes(from) {
				break
			}
		}
		if b.shown.IsValid() {
			from = netip.AddrPortFrom(b.shown, from.Port())
		}
		sizes[0], endpoints[0] = n, &conn.StdNetEndpoint{AddrPort: from}
		return 1, nil
	}
	return []conn.ReceiveFunc{receive}, uint16(socket.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return nil
	}
	err := b.socket.Close()
	b.socket = nil
	return err
}

func (b *bind) SetMark(uint32) error { return nil }

func (b *bind) Send(bufs [][]byte, endpoint conn.Endpoint) error {
	to, ok := endpoint.(*conn.StdNetEndpoint)
	if !ok {
		return net.ErrClosed
	}
	address := to.AddrPort
	if address.Addr() == b.shown {
		address = netip.AddrPortFrom(loopback, address.Port())
	}
	b.mu.Lock()
	socket := b.socket
	if b.sent != nil {
		b.sent[address] = true
	}
	b.mu.Unlock()
	if socket == nil {
		return net.ErrClosed
	}
	for _, buf := range bufs {
		if _, err := socket.WriteToUDPAddrPort(buf, address); err != nil {
			return err
		}
	}
	return nil
}

func (b *bind) ParseEndpoint(text string) (conn.Endpoint, error) {
	address, err := netip.ParseAddrPort(text)
	if err != nil {
		return nil, err
	}
	return &conn.StdNetEndpoint{AddrPort: address}, nil
}

func (b *bind) BatchSize() int { return 1 }
