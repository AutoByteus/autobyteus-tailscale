package server

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/address"
)

// Env is what the server needs of its surroundings.
type Env struct {
	// Dir is the state folder.
	Dir string
	// NewBind makes the UDP socket; nil is the system's.
	NewBind func() conn.Bind
	// Lookup asks for the public address.
	Lookup address.Lookup
	// Updates sends domain updates.
	Updates *http.Client
	// UserAgent is sent with domain updates.
	UserAgent string
	// ProviderURL is where a domain provider takes updates.
	ProviderURL func(provider, updateAddress string) (string, bool)
	// OwnAddresses are the addresses of this computer's network interfaces.
	OwnAddresses func() []netip.Addr
	// ServeNode serves this computer's private address while the tunnel is up: each connection's caller is the device
	// at its address.
	ServeNode func(ctx context.Context, listener net.Listener, machineAt func(netip.Addr) (string, bool))
	Now       func() time.Time
	// LookEvery is how often the public address is looked at; ObserveEvery how often the devices are.
	LookEvery, ObserveEvery time.Duration
	Logf                    func(string, ...any)
}

func (e *Env) defaults() {
	if e.ProviderURL == nil {
		e.ProviderURL = address.UpdateURL
	}
	if e.OwnAddresses == nil {
		e.OwnAddresses = ownAddresses
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.LookEvery == 0 {
		e.LookEvery = time.Minute
	}
	if e.ObserveEvery == 0 {
		e.ObserveEvery = time.Second
	}
	if e.Logf == nil {
		e.Logf = func(string, ...any) {}
	}
}

func ownAddresses() []netip.Addr {
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var own []netip.Addr
	for _, each := range interfaces {
		if network, ok := each.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(network.IP); ok {
				own = append(own, ip.Unmap())
			}
		}
	}
	return own
}
