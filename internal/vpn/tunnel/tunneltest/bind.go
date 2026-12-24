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

var loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})

type bind struct {
	shown netip.Addr // not valid: senders are shown as they are

	mu     sync.Mutex
	socket *net.UDPConn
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
		n, from, err := socket.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, net.ErrClosed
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
	b.mu.Lock()
	socket := b.socket
	b.mu.Unlock()
	to, ok := endpoint.(*conn.StdNetEndpoint)
	if socket == nil || !ok {
		return net.ErrClosed
	}
	address := to.AddrPort
	if address.Addr() == b.shown {
		address = netip.AddrPortFrom(loopback, address.Port())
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
