// Package member is a computer that joined a server's VPN: it keeps one connection to the server, which tells it the
// machines and where the server is, and it finds the server again when the address changes or the server restarts.
package member

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/codes"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/link"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/tunnel"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

// Env is what a member needs of its surroundings.
type Env struct {
	// Dir is the state folder.
	Dir string
	// NewBind makes the UDP socket; nil is the system's.
	NewBind func() tunnel.Bind
	// Resolve gives the address of a server's domain name.
	Resolve func(ctx context.Context, name string) (netip.Addr, error)
	// ServeNode serves this computer's private address: each connection's caller is the machine at its address.
	ServeNode func(ctx context.Context, listener net.Listener, machineAt func(netip.Addr) (string, bool))
	Now       func() time.Time
	Logf      func(string, ...any)
}

func (e *Env) defaults() {
	if e.Resolve == nil {
		e.Resolve = resolve
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.Logf == nil {
		e.Logf = func(string, ...any) {}
	}
}

// resolve asks the system's resolver, preferring an IPv4 address.
func resolve(ctx context.Context, name string) (netip.Addr, error) {
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
	if err != nil || len(found) == 0 {
		found, err = net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	}
	if err != nil {
		return netip.Addr{}, err
	}
	if len(found) == 0 {
		return netip.Addr{}, &net.DNSError{Err: "no address", Name: name, IsNotFound: true}
	}
	return found[0].Unmap(), nil
}

// The times of reaching a server.
const (
	resolveWait = 3 * time.Second
	joinDial    = 4 * time.Second
	joinAnswer  = 5 * time.Second
	sessionDial = 3 * time.Second
)

var serverAt = netip.AddrPortFrom(vpn.ServerIP, vpn.LinkPort).String()

// endpoint turns a server's address and port into where WireGuard sends to.
func (e *Env) endpoint(ctx context.Context, host string, port uint16) (netip.AddrPort, error) {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		ctx, cancel := context.WithTimeout(ctx, resolveWait)
		defer cancel()
		if ip, err = e.Resolve(ctx, host); err != nil {
			return netip.AddrPort{}, err
		}
	}
	return netip.AddrPortFrom(ip.Unmap(), port), nil
}

// reach points the tunnel at the server, with a new WireGuard session, and opens the connection to the join port.
func (e *Env) reach(ctx context.Context, through *tunnel.Tunnel, serverKey wgkey.Key, host string, port uint16, wait time.Duration) (*link.Conn, error) {
	to, err := e.endpoint(ctx, host, port)
	if err != nil {
		return nil, err
	}
	// Removed and added again: the handshake starts over at once, also after the server restarted.
	if err := through.RemovePeer(serverKey); err != nil {
		return nil, err
	}
	if err := through.SetPeer(tunnel.Peer{Key: serverKey, Allowed: vpn.Network, Endpoint: to, Keepalive: vpn.Keepalive}); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	connection, err := through.Dial(ctx, "tcp", serverAt)
	if err != nil {
		return nil, err
	}
	return link.New(connection), nil
}

// Join asks the code's server to take this computer, which will have the given key and name. It tries the server's
// public address, then its local one, and returns the membership to save. Refusals: CODE_EXPIRED, CODE_USED,
// CODE_OTHER, NO_ANSWER.
func Join(ctx context.Context, env Env, code codes.JoinCode, key wgkey.Key, name string) (*state.Member, error) {
	env.defaults()
	if env.Now().After(code.Expires) {
		return nil, vpn.Refuse("CODE_EXPIRED")
	}
	once, err := tunnel.Open(tunnel.Config{PrivateKey: code.Key, Address: code.IP, NewBind: env.NewBind, Logf: env.Logf})
	if err != nil {
		return nil, err
	}
	defer once.Close()

	hosts := []string{code.Address}
	var local *netip.Addr
	if code.LocalAddress.IsValid() {
		address := code.LocalAddress
		local = &address
		hosts = append(hosts, address.String())
	}
	// Twice round: one lost packet must not end a join.
	for attempt := 0; attempt < 2*len(hosts); attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		answer, err := env.ask(ctx, once, code, hosts[attempt%len(hosts)], link.Join{PublicKey: key.Public(), Name: name})
		if err != nil {
			env.Logf("join: no answer: %v", err)
			continue
		}
		switch said := answer.(type) {
		case link.Joined:
			if !vpn.Network.Contains(said.IP) || vpn.OneTime.Contains(said.IP) || said.IP == vpn.ServerIP || said.ID == "" {
				continue
			}
			return &state.Member{ID: said.ID, Name: name, PrivateKey: key, IP: said.IP, Server: state.ServerInfo{Name: code.ServerName,
				PublicKey: code.ServerKey, Address: code.Address, Port: code.Port, LocalAddress: local}}, nil
		case link.Refused:
			switch said.Code {
			case link.RefusedUsed:
				return nil, vpn.Refuse("CODE_USED")
			case link.RefusedOtherDevice:
				return nil, vpn.Refusal{Code: "CODE_OTHER", Name: vpn.CleanName(said.Name)}
			}
			return nil, vpn.Refuse("CODE_EXPIRED")
		}
	}
	return nil, vpn.Refusal{Code: "NO_ANSWER", Server: code.ServerName, Port: code.Port}
}

func (e *Env) ask(ctx context.Context, through *tunnel.Tunnel, code codes.JoinCode, host string, join link.Join) (link.Message, error) {
	connection, err := e.reach(ctx, through, code.ServerKey, host, code.Port, joinDial)
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	if err := connection.Send(join); err != nil {
		return nil, err
	}
	return connection.Receive(joinAnswer)
}
