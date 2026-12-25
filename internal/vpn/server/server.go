// Package server is the computer that runs its own VPN. It decides who may connect, what their codes and addresses
// are and what a device may reach, and it keeps the server's file.
package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/address"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/tunnel"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

// Server is a running VPN server.
type Server struct {
	env   Env
	ctx   context.Context
	stop  context.CancelFunc
	loops sync.WaitGroup
	// reports holds that the server part reported since the public address was last looked at.
	reports chan struct{}

	// telling keeps the messages to the joined computers in the order of the changes they report.
	telling sync.Mutex

	mu   sync.Mutex
	file *state.Server
	host vpn.Host
	// tunnel is nil while the UDP port is taken.
	tunnel *tunnel.Tunnel
	// listensOn is the UDP port the tunnel listens on, since listensSince. A handshake made before that moment reached
	// another port.
	listensOn    uint16
	listensSince time.Time

	downSink context.CancelFunc // ends what listens in the tunnel
	links    map[string]*session
	moving   map[string]time.Time // computers that have not confirmed a change yet, until when that is shown
	invites  map[netip.Addr]*invite
	lastCode *issued
	seen     map[string]time.Time // latest sign of life of a device
	shook    map[string]time.Time // latest handshake with a device's present key
	// public is the latest public address that counts, waiting one that is not the saved address and counts once the next
	// report names its network. Each carries the network of the report it was looked up for.
	public  address.Present
	waiting address.Present
	silent  bool // the domain provider did not answer the last update
}

func newServer(env Env, file *state.Server, host vpn.Host) *Server {
	env.defaults()
	ctx, stop := context.WithCancel(context.Background())
	return &Server{env: env, ctx: ctx, stop: stop, reports: make(chan struct{}, 1), file: file, host: host,
		links: map[string]*session{}, moving: map[string]time.Time{}, invites: map[netip.Addr]*invite{},
		seen: map[string]time.Time{}, shook: map[string]time.Time{}}
}

// Open runs the server of a saved file. Nothing is looked up before the first report.
func Open(env Env, file *state.Server, host vpn.Host) (*Server, error) {
	s := newServer(env, file, host)
	if err := s.namePhonesApart(); err != nil {
		return nil, err
	}
	if err := s.start(); err != nil {
		s.Stop()
		return nil, err
	}
	return s, nil
}

// ValidPort says whether an owner may choose this UDP port.
func ValidPort(port int) bool { return port >= 1024 && port <= 65535 }

// Create sets this computer up as the server of a new VPN and runs it. port zero takes the usual one; an empty
// public address is asked for.
func Create(ctx context.Context, env Env, host vpn.Host, port int, public string) (*Server, error) {
	if port == 0 {
		port = vpn.DefaultPort
	}
	if !ValidPort(port) {
		return nil, vpn.Refuse("PORT_INVALID")
	}
	if public != "" && !address.Valid(public) {
		return nil, vpn.Refuse("ADDRESS_INVALID")
	}
	key, err := wgkey.NewPrivate()
	if err != nil {
		return nil, err
	}
	file := &state.Server{Role: state.RoleServer, ID: vpn.NewID("dev"), Name: host.Name, PrivateKey: key, Port: uint16(port), Devices: []state.Device{}}
	s := newServer(env, file, host)
	if found, ok := s.look(ctx); ok {
		s.public = found
	}
	s.setPublic(public)
	if err := s.save(); err != nil {
		return nil, err
	}
	if err := s.start(); err != nil {
		s.Stop()
		return nil, err
	}
	return s, nil
}

// start brings the tunnel up and starts watching. A taken port is not an error: it is the server's state.
func (s *Server) start() error {
	s.mu.Lock()
	err := s.openLocked()
	s.mu.Unlock()
	if err != nil && !errors.Is(err, tunnel.ErrPortInUse) {
		return err
	}
	s.loops.Add(2)
	go s.watch()
	go s.keep()
	return nil
}

// Stop takes the server down; its file stays.
func (s *Server) Stop() {
	s.stop()
	s.mu.Lock()
	s.closeLocked()
	s.mu.Unlock()
	s.loops.Wait()
}

// openLocked opens the tunnel with every device and unused code, and listens at this computer's private address.
func (s *Server) openLocked() error {
	if s.tunnel != nil || s.ctx.Err() != nil {
		return nil
	}
	since := time.Now() // the library stamps a handshake with the system's clock
	opened, err := tunnel.Open(tunnel.Config{PrivateKey: s.file.PrivateKey, Address: vpn.ServerIP, ListenPort: s.file.Port,
		Forward: true, Allow: allow, NewBind: s.env.NewBind, Logf: s.env.Logf})
	if err != nil {
		s.env.Logf("the VPN could not listen on UDP port %d: %v", s.file.Port, err)
		return err
	}
	ready := false
	defer func() {
		if !ready {
			opened.Close()
		}
	}()
	for _, device := range s.file.Devices {
		if err := opened.SetPeer(peerOf(device)); err != nil {
			return err
		}
	}
	for ip, invite := range s.invites {
		if err := opened.SetPeer(invite.peer(ip)); err != nil {
			return err
		}
	}
	node, err := opened.Listen(vpn.NodePort)
	if err != nil {
		return err
	}
	links, err := opened.Listen(vpn.LinkPort)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(s.ctx)
	s.tunnel, s.downSink, ready = opened, cancel, true
	s.listensOn, s.listensSince = s.file.Port, since
	if s.env.ServeNode != nil {
		go s.env.ServeNode(ctx, node, s.machineAt)
	}
	go s.accept(ctx, links)
	return nil
}

func (s *Server) closeLocked() {
	if s.tunnel == nil {
		return
	}
	s.downSink()
	for id, link := range s.links {
		link.conn.Close()
		delete(s.links, id)
	}
	s.tunnel.Close()
	s.tunnel = nil
}

// allow is what a device may reach: an unused code's address reaches the join port and nothing else.
func allow(packet tunnel.Packet) bool {
	if !vpn.OneTime.Contains(packet.Source) {
		return true
	}
	return packet.Destination == vpn.ServerIP && packet.Protocol == 6 && packet.DestinationPort == vpn.LinkPort && !packet.Fragment
}

func peerOf(device state.Device) tunnel.Peer {
	peer := tunnel.Peer{Key: device.PublicKey, Allowed: netip.PrefixFrom(device.IP, 32)}
	if device.LastEndpoint != nil {
		peer.Endpoint, peer.Keepalive = *device.LastEndpoint, vpn.Keepalive
	}
	return peer
}

// machineAt names the device at an address of the VPN: the address is the one its key may send from.
func (s *Server) machineAt(ip netip.Addr) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, device := range s.file.Devices {
		if device.IP == ip {
			return device.ID, true
		}
	}
	return "", false
}

// Dial connects to a machine of the VPN.
func (s *Server) Dial(ctx context.Context, network, to string) (net.Conn, error) {
	s.mu.Lock()
	running := s.tunnel
	s.mu.Unlock()
	if running == nil {
		return nil, errors.New("the VPN is not running")
	}
	return running.Dial(ctx, network, to)
}

func (s *Server) save() error { return state.SaveServer(s.env.Dir, s.file) }

// saveLogged saves a change that the program observed itself; nobody waits for it.
func (s *Server) saveLogged() {
	if err := s.save(); err != nil {
		s.env.Logf("the VPN's state could not be saved: %v", err)
	}
}

func (s *Server) device(id string) *state.Device {
	for i := range s.file.Devices {
		if s.file.Devices[i].ID == id {
			return &s.file.Devices[i]
		}
	}
	return nil
}

// LocalHost takes a report of the server part: what the node knows of this computer now. It decides on an address that
// waited for it, and starts a lookup when one is due.
func (s *Server) LocalHost(host vpn.Host) {
	s.mu.Lock()
	s.host = host
	changed := s.confirmLocked(host.NetworkID())
	name := vpn.CleanName(host.Name)
	renamed := name != "" && name != s.file.Name
	if renamed {
		s.file.Name = name
		s.saveLogged()
	}
	s.mu.Unlock()
	select {
	case s.reports <- struct{}{}:
	default:
	}
	if renamed || changed {
		s.tell()
	}
}
