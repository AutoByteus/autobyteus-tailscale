// Package tunnel is one WireGuard interface that lives in the program: wireguard-go with a network stack in memory,
// so no system network interface and no administrator password are needed. The server's also passes packets between
// its peers, which is how two devices of a VPN reach each other.
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

// mtu is the largest packet inside the tunnel.
const mtu = 1420

// ErrPortInUse says that the UDP port could not be opened.
var ErrPortInUse = errors.New("the UDP port could not be opened")

// Bind makes the interface's UDP socket. It is the WireGuard library's, named here so that no other package has to know
// the library.
type Bind = conn.Bind

// Config is one interface.
type Config struct {
	PrivateKey wgkey.Key
	// Address is this computer's address in the VPN.
	Address netip.Addr
	// ListenPort is the UDP port; zero takes any.
	ListenPort uint16
	// Forward passes packets between peers (the server).
	Forward bool
	// Allow decides which packets of the peers are taken; nil takes all.
	Allow func(Packet) bool
	// NewBind makes the UDP sockets; nil is the system's, on all interfaces.
	NewBind func() Bind
	Logf    func(string, ...any)
}

// Peer is one computer, phone or file the interface talks with.
type Peer struct {
	Key wgkey.Key // public
	// Allowed are the addresses this peer's packets may come from and that are sent to it.
	Allowed netip.Prefix
	// Endpoint is where it is reached; not valid while unknown: it is then learned from its first packet.
	Endpoint netip.AddrPort
	// Keepalive, in seconds, keeps a known endpoint reachable.
	Keepalive int
}

// PeerStatus is what the interface knows of a peer.
type PeerStatus struct {
	Endpoint      netip.AddrPort // not valid until the peer is heard from or given one
	LastHandshake time.Time      // zero until the first
}

// Tunnel is a running interface.
type Tunnel struct {
	device  *device.Device
	stack   *netstack.Net
	newBind func() Bind
}

// Open brings an interface up.
func Open(config Config) (*Tunnel, error) {
	if config.NewBind == nil {
		config.NewBind = conn.NewDefaultBind
	}
	if config.Logf == nil {
		config.Logf = func(string, ...any) {}
	}
	inner, stack, err := netstack.CreateNetTUN([]netip.Addr{config.Address}, nil, mtu)
	if err != nil {
		return nil, err
	}
	// The library's own logger writes to stdout, which here carries the program's replies.
	logger := &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   func(format string, args ...any) { config.Logf("wireguard: "+format, args...) },
	}
	t := &Tunnel{device: device.NewDevice(newHub(inner, config), config.NewBind(), logger), stack: stack, newBind: config.NewBind}
	if err := t.device.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", config.PrivateKey.Hex(), config.ListenPort)); err != nil {
		t.device.Close()
		return nil, err
	}
	if err := t.device.Up(); err != nil {
		t.device.Close()
		if config.ListenPort != 0 {
			return nil, fmt.Errorf("%w: %v", ErrPortInUse, err)
		}
		return nil, err
	}
	return t, nil
}

// SetPeer adds a peer or changes what is given of it.
func (t *Tunnel) SetPeer(peer Peer) error {
	lines := fmt.Sprintf("public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s\n", peer.Key.Hex(), peer.Allowed)
	if peer.Endpoint.IsValid() {
		lines += fmt.Sprintf("endpoint=%s\n", peer.Endpoint)
	}
	lines += fmt.Sprintf("persistent_keepalive_interval=%d\n", peer.Keepalive)
	return t.device.IpcSet(lines)
}

// RemovePeer drops a peer and its sessions at once: nothing of it is taken any more.
func (t *Tunnel) RemovePeer(key wgkey.Key) error {
	return t.device.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", key.Hex()))
}

// Peers reports every peer by its public key.
func (t *Tunnel) Peers() (map[wgkey.Key]PeerStatus, error) {
	state, err := t.device.IpcGet()
	if err != nil {
		return nil, err
	}
	peers := map[wgkey.Key]PeerStatus{}
	var key wgkey.Key
	for _, line := range strings.Split(state, "\n") {
		name, value, _ := strings.Cut(line, "=")
		if name == "public_key" {
			if key, err = wgkey.ParseHex(value); err != nil {
				return nil, err
			}
			peers[key] = PeerStatus{}
			continue
		}
		status, known := peers[key]
		if !known {
			continue
		}
		switch name {
		case "endpoint":
			if endpoint, err := netip.ParseAddrPort(value); err == nil {
				status.Endpoint = netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())
			}
		case "last_handshake_time_sec":
			if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds > 0 {
				status.LastHandshake = time.Unix(seconds, 0).UTC()
			}
		case "last_handshake_time_nsec": // follows the seconds
			if nanos, err := strconv.ParseInt(value, 10, 64); err == nil && !status.LastHandshake.IsZero() {
				status.LastHandshake = status.LastHandshake.Add(time.Duration(nanos))
			}
		}
		peers[key] = status
	}
	return peers, nil
}

// CanListen says whether another UDP port is free, by opening it for a moment.
func (t *Tunnel) CanListen(port uint16) bool { return CanListen(t.newBind, port) }

// CanListen says whether a UDP port is free, by opening it for a moment.
func CanListen(newBind func() Bind, port uint16) bool {
	if newBind == nil {
		newBind = conn.NewDefaultBind
	}
	bind := newBind()
	if _, _, err := bind.Open(port); err != nil {
		return false
	}
	_ = bind.Close()
	return true
}

// SetListenPort moves a running interface to another UDP port. After an error it listens on none.
func (t *Tunnel) SetListenPort(port uint16) error {
	if err := t.device.IpcSet(fmt.Sprintf("listen_port=%d\n", port)); err != nil {
		return fmt.Errorf("%w: %v", ErrPortInUse, err)
	}
	return nil
}

// Listen listens at this computer's address in the VPN.
func (t *Tunnel) Listen(port int) (net.Listener, error) {
	return t.stack.ListenTCP(&net.TCPAddr{Port: port})
}

// Dial connects to an address of the VPN.
func (t *Tunnel) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	return t.stack.DialContext(ctx, network, address)
}

// Close takes the interface down: its socket, its listeners and its connections.
func (t *Tunnel) Close() { t.device.Close() }
