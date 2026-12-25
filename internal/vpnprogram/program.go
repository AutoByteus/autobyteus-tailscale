// Package vpnprogram is the AutoByteus VPN program put together: a computer's role on its VPN (server or member), the
// hand-over of connections to the node, the relay, and the JSON-lines channel to the server part.
// cmd/autobyteus-vpn only reads flags.
package vpnprogram

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/callersocket"
	"github.com/AutoByteus/autobyteus-tailscale/internal/control"
	"github.com/AutoByteus/autobyteus-tailscale/internal/handover"
	"github.com/AutoByteus/autobyteus-tailscale/internal/relay"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/address"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/member"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/server"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/tunnel"
)

// Config is one run of the program.
type Config struct {
	StateDir     string
	CallerSocket string
	Version      string
	// Logf is the program's own log (stderr).
	Logf func(string, ...any)

	// The surroundings. A zero value is the real one; tests stay on 127.0.0.1 and ask nothing outside.
	NewBind      func() tunnel.Bind
	Lookup       address.Lookup
	Updates      *http.Client
	ProviderURL  func(provider, updateAddress string) (string, bool)
	Resolve      func(ctx context.Context, name string) (netip.Addr, error)
	OwnAddresses func() []netip.Addr
	Now          func() time.Time
	DrawQR       func(string) ([]string, error)
}

// relayNetwork is the network the relay serves.
var relayNetwork = relay.Network{Realm: "AutoByteus VPN", Ranges: []netip.Prefix{vpn.Network}}

type program struct {
	config Config
	// ctx ends the hand-overs and the outside requests.
	ctx context.Context

	// changing lets one change of role happen at a time: start, join, leave.
	changing sync.Mutex

	mu       sync.Mutex
	host     vpn.Host
	server   *server.Server
	member   *member.Member
	starting bool
}

// Run runs the program until stdin ends or ctx is cancelled.
func Run(ctx context.Context, config Config, stdin io.Reader, stdout io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if config.Logf == nil {
		config.Logf = func(string, ...any) {}
	}
	userAgent := "AutoByteus VPN/" + config.Version
	if config.Lookup == nil {
		config.Lookup = address.Ask(address.NewClient(), address.Services, userAgent)
	}
	if config.Updates == nil {
		config.Updates = address.NewClient()
	}
	p := &program{config: config, ctx: ctx, host: vpn.Host{Name: computerName()}}
	defer p.stop()

	credential, err := relay.NewCredential()
	if err != nil {
		return err
	}
	networkRelay := relay.New(credential, relayNetwork, p.dial, config.Logf)
	if err := networkRelay.Listen(); err != nil {
		return fmt.Errorf("the relay could not start: %w", err)
	}
	defer networkRelay.Close()

	if err := p.resume(); err != nil {
		return err
	}

	channel := control.NewChannel(stdout)
	go p.watch(ctx, func() { channel.Event("changed", nil) })
	channel.Event("ready", map[string]any{"version": config.Version})

	handle := func(ctx context.Context, action string, input json.RawMessage) (any, error) {
		if action == "relay" {
			return map[string]any{"port": networkRelay.Port(), "credential": networkRelay.Credential()}, nil
		}
		return p.answer(ctx, action, input)
	}
	served := make(chan error, 1)
	go func() { served <- control.Serve(ctx, stdin, channel, handle) }()
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
		return nil
	}
}

// computerName names this computer until the node says what it is called.
func computerName() string {
	name, err := os.Hostname()
	if err != nil {
		return "Computer"
	}
	if clean := vpn.CleanName(strings.TrimSuffix(name, ".local")); clean != "" {
		return clean
	}
	return "Computer"
}

// resume takes up what the state folder says this computer is.
func (p *program) resume() error {
	savedServer, savedMember, err := state.Load(p.config.StateDir)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case savedServer != nil:
		p.server, err = server.Open(p.serverEnv(), savedServer, p.host)
	case savedMember != nil:
		p.member, err = member.Open(p.memberEnv(), *savedMember, false)
	}
	return err
}

func (p *program) stop() {
	p.changing.Lock()
	defer p.changing.Unlock()
	runningServer, runningMember := p.roles()
	if runningServer != nil {
		runningServer.Stop()
	}
	if runningMember != nil {
		runningMember.Stop()
	}
}

func (p *program) roles() (*server.Server, *member.Member) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.server, p.member
}

func (p *program) serverEnv() server.Env {
	return server.Env{Dir: p.config.StateDir, NewBind: p.config.NewBind, Lookup: p.config.Lookup, Updates: p.config.Updates,
		UserAgent: "AutoByteus VPN/" + p.config.Version, ProviderURL: p.config.ProviderURL, OwnAddresses: p.config.OwnAddresses,
		ServeNode: p.serveNode, Now: p.config.Now, DrawQR: p.config.DrawQR, Logf: p.config.Logf}
}

func (p *program) memberEnv() member.Env {
	return member.Env{Dir: p.config.StateDir, NewBind: p.config.NewBind, Resolve: p.config.Resolve, ServeNode: p.serveNode, Logf: p.config.Logf}
}

// serveNode hands every connection that arrives at this computer's private address to its node, naming the machine
// whose key sent it.
func (p *program) serveNode(ctx context.Context, listener net.Listener, machineAt func(netip.Addr) (string, bool)) {
	whois := func(_ context.Context, remote string) (handover.Caller, error) {
		from, err := netip.ParseAddrPort(remote)
		if err != nil {
			return handover.Caller{}, err
		}
		ip := from.Addr().Unmap()
		id, known := machineAt(ip)
		if !known {
			return handover.Caller{}, errors.New("no machine of the VPN has this address")
		}
		return handover.Caller{Machine: id, IP: ip.String()}, nil
	}
	dial := func(ctx context.Context) (net.Conn, error) { return callersocket.Dial(ctx, p.config.CallerSocket) }
	if err := handover.Serve(ctx, listener, whois, dial, p.config.Logf); err != nil && ctx.Err() == nil {
		p.config.Logf("hand-over stopped: %v", err)
	}
}

// dial is the relay's way into the VPN.
func (p *program) dial(ctx context.Context, network, to string) (net.Conn, error) {
	runningServer, runningMember := p.roles()
	switch {
	case runningServer != nil:
		return runningServer.Dial(ctx, network, to)
	case runningMember != nil:
		return runningMember.Dial(ctx, network, to)
	}
	return nil, errors.New("this computer is on no VPN")
}

// watch reports when what the page shows has changed.
func (p *program) watch(ctx context.Context, changed func()) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	previous := p.fingerprint()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if now := p.fingerprint(); now != previous {
			previous = now
			changed()
		}
	}
}

// fingerprint is the page without what changes all the time: when a connected device was last seen.
func (p *program) fingerprint() string {
	page := p.page()
	if shown, ok := page.(server.Page); ok {
		for i := range shown.Devices {
			if shown.Devices[i].State == "connected" {
				shown.Devices[i].LastSeenAt = nil
			}
		}
		page = shown
	}
	body, _ := json.Marshal(page)
	return string(body)
}
