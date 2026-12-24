package tunnel

import (
	"encoding/binary"
	"net/netip"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
)

// Packet is what of an incoming packet decides whether it is taken.
type Packet struct {
	Source, Destination netip.Addr
	// Protocol is the IP protocol number; TCP is 6.
	Protocol byte
	// DestinationPort is the TCP or UDP port; zero when the packet has none.
	DestinationPort uint16
	// Fragment says that the packet is a piece of a larger one.
	Fragment bool
}

// readPacket reads an IPv4 header. The VPN has no other packets.
func readPacket(packet []byte) (Packet, bool) {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return Packet{}, false
	}
	header := int(packet[0]&0x0f) * 4
	if header < 20 || len(packet) < header {
		return Packet{}, false
	}
	read := Packet{
		Source:      netip.AddrFrom4([4]byte(packet[12:16])),
		Destination: netip.AddrFrom4([4]byte(packet[16:20])),
		Protocol:    packet[9],
		Fragment:    binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0,
	}
	if (read.Protocol == 6 || read.Protocol == 17) && len(packet) >= header+4 {
		read.DestinationPort = binary.BigEndian.Uint16(packet[header+2 : header+4])
	}
	return read, true
}

// hub stands between WireGuard and the network stack in memory. A packet for this computer goes to the stack; on the
// server, a packet for another device goes back into WireGuard, which encrypts it for that device.
type hub struct {
	tun.Device // the stack's side
	self       netip.Addr
	forward    bool
	allow      func(Packet) bool

	events  chan tun.Event
	passing chan []byte // packets of one peer on their way to another
	sending chan []byte // packets of this computer's own stack
	closed  chan struct{}
	close   sync.Once
}

// queued bounds the packets waiting to be passed on; what does not fit is dropped, as a router does.
const queued = 4096

func newHub(inner tun.Device, config Config) *hub {
	h := &hub{Device: inner, self: config.Address, forward: config.Forward, allow: config.Allow,
		events: make(chan tun.Event), passing: make(chan []byte, queued), sending: make(chan []byte, queued), closed: make(chan struct{})}
	go h.drain()
	return h
}

// drain takes what the stack sends. It goes on until the stack is closed, so that closing it never blocks on us.
func (h *hub) drain() {
	sizes := []int{0}
	for {
		buffer := make([]byte, mtu+100)
		n, err := h.Device.Read([][]byte{buffer}, sizes, 0)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		select {
		case h.sending <- buffer[:sizes[0]]:
		case <-h.closed:
		}
	}
}

// Read gives WireGuard the next packet to encrypt.
func (h *hub) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var packet []byte
	select {
	case packet = <-h.passing:
	case packet = <-h.sending:
	case <-h.closed:
		return 0, os.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], packet)
	return 1, nil
}

// Write takes the packets WireGuard decrypted. Each came from the peer whose addresses allow its source.
func (h *hub) Write(bufs [][]byte, offset int) (int, error) {
	for _, buffer := range bufs {
		packet := buffer[offset:]
		read, ok := readPacket(packet)
		if !ok || (h.allow != nil && !h.allow(read)) {
			continue
		}
		if read.Destination != h.self {
			if h.forward && vpn.Network.Contains(read.Destination) {
				select {
				case h.passing <- append([]byte(nil), packet...):
				default:
				}
			}
			continue
		}
		if _, err := h.Device.Write([][]byte{buffer}, offset); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

// Events has none: the interface is brought up and configured by Open, so that its errors reach the caller.
func (h *hub) Events() <-chan tun.Event { return h.events }

// BatchSize is one packet at a time.
func (h *hub) BatchSize() int { return 1 }

// Close closes the stack.
func (h *hub) Close() error {
	var err error
	h.close.Do(func() {
		close(h.closed)
		close(h.events)
		err = h.Device.Close()
	})
	return err
}
