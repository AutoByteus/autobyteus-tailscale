package server

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/link"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

// session is a joined computer's open connection.
type session struct{ conn *link.Conn }

// accept takes the connections of the join port.
func (s *Server) accept(ctx context.Context, listener net.Listener) {
	defer listener.Close()
	for {
		accepted, err := listener.Accept()
		if err != nil {
			if ctx.Err() == nil {
				s.env.Logf("the join port stopped: %v", err)
			}
			return
		}
		go s.serve(link.New(accepted))
	}
}

// serve speaks with one connection: with an unused code's address it is a computer that joins, with a joined
// computer's address it is that computer's session.
func (s *Server) serve(conn *link.Conn) {
	defer conn.Close()
	from, err := conn.RemoteIP()
	if err != nil {
		return
	}
	if vpn.OneTime.Contains(from) {
		s.serveJoin(conn, from)
		return
	}
	s.serveSession(conn, from)
}

// rekeyLocked gives a device a key and the present address, and saves. With a new key the old one is cut off and
// nothing of where it was seen is kept.
func (s *Server) rekeyLocked(device *state.Device, key wgkey.Key) error {
	if device.PublicKey != key {
		if !device.PublicKey.IsZero() && s.tunnel != nil {
			if err := s.tunnel.RemovePeer(device.PublicKey); err != nil {
				return err
			}
		}
		device.PublicKey, device.LastEndpoint = key, nil
		delete(s.shook, device.ID)
		if open := s.links[device.ID]; open != nil {
			open.conn.Close()
			delete(s.links, device.ID)
		}
	}
	device.Knows = s.currentLocked()
	delete(s.moving, device.ID)
	if s.tunnel != nil {
		if err := s.tunnel.SetPeer(peerOf(*device)); err != nil {
			return err
		}
	}
	return s.save()
}

// serveSession keeps a joined computer's connection: it is told the machines and every change, and answers.
func (s *Server) serveSession(conn *link.Conn, from netip.Addr) {
	message, err := conn.Receive(link.ServerWaits)
	if err != nil {
		return
	}
	if _, hello := message.(link.Hello); !hello {
		return
	}
	id, ok := s.register(conn, from)
	if !ok {
		return
	}
	defer s.unregister(id, conn)
	s.tell()
	for {
		message, err := conn.Receive(link.ServerWaits)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.seen[id] = s.env.Now()
		s.mu.Unlock()
		switch each := message.(type) {
		case link.Ping:
			if conn.Send(link.Pong{}) != nil {
				return
			}
		case link.Ack:
			s.acknowledged(id, each.Port)
		default:
			return
		}
	}
}

// register takes a joined computer's connection. Only computers have one.
func (s *Server) register(conn *link.Conn, from netip.Addr) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, device := range s.file.Devices {
		if device.IP != from || device.Kind != state.KindComputer {
			continue
		}
		if open := s.links[device.ID]; open != nil {
			open.conn.Close()
		}
		s.links[device.ID] = &session{conn: conn}
		s.seen[device.ID] = s.env.Now()
		// A connection opened after a change: the computer is back.
		delete(s.moving, device.ID)
		return device.ID, true
	}
	return "", false
}

func (s *Server) unregister(id string, conn *link.Conn) {
	s.mu.Lock()
	open := s.links[id]
	gone := open != nil && open.conn == conn
	if gone {
		delete(s.links, id)
	}
	s.mu.Unlock()
	if gone {
		s.tell()
	}
}

// acknowledged records that a computer has the present address with this port: the only way its row loses
// "Old address" without a new code.
func (s *Server) acknowledged(id string, port uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	device := s.device(id)
	if device == nil || s.file.Address == nil {
		return
	}
	knows := net.JoinHostPort(*s.file.Address, strconv.Itoa(int(port)))
	if device.Knows == knows {
		return
	}
	device.Knows = knows
	s.forgetChangeLocked()
	s.saveLogged()
}

// tell sends every joined computer the machines and where the server is.
func (s *Server) tell() {
	s.telling.Lock()
	defer s.telling.Unlock()
	s.mu.Lock()
	message := s.networkLocked()
	open := make([]*session, 0, len(s.links))
	for _, each := range s.links {
		open = append(open, each)
	}
	s.mu.Unlock()
	for _, each := range open {
		if err := each.conn.Send(message); err != nil {
			each.conn.Close()
		}
	}
}

func (s *Server) networkLocked() link.Network {
	message := link.Network{Port: s.file.Port, Machines: []link.Machine{
		{ID: s.file.ID, Name: s.file.Name, IP: vpn.ServerIP, Kind: link.KindServer, Online: true}}}
	if s.file.Address != nil {
		message.Address = *s.file.Address
	}
	now := s.env.Now()
	for _, device := range s.file.Devices {
		message.Machines = append(message.Machines, link.Machine{ID: device.ID, Name: device.Name, IP: device.IP, Kind: device.Kind,
			Online: s.onlineLocked(device, now)})
	}
	return message
}

// phoneQuiet is how long after its last handshake a phone or file still counts as connected.
const phoneQuiet = 3 * time.Minute

func (s *Server) onlineLocked(device state.Device, now time.Time) bool {
	if device.Kind == state.KindComputer {
		return s.links[device.ID] != nil
	}
	shook, ok := s.shook[device.ID]
	return ok && now.Sub(shook) < phoneQuiet
}
