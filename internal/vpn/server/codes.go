package server

import (
	"net/netip"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/codes"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/link"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/tunnel"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

// codeLife is how long a join code can be used.
const codeLife = 30 * time.Minute

// invite is an unused or just used join code. It lives in memory only: a restart ends it.
type invite struct {
	id      string
	key     wgkey.Key // the one-time public key
	codeFor string    // the computer the code renews; empty: a computer not yet on the VPN
	usedBy  wgkey.Key // the key that joined with it
	joined  string    // the device that joined with it
	expires time.Time
}

func (i *invite) peer(ip netip.Addr) tunnel.Peer {
	return tunnel.Peer{Key: i.key, Allowed: netip.PrefixFrom(ip, 32)}
}

// issued is the newest join code, for the page to say who used it.
type issued struct {
	id      string
	expires time.Time
	joined  string // device id
}

// Code is a join code just made.
type Code struct {
	ID        string    `json:"id"`
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// NewJoinCode makes a code for a computer to join, or to renew the computer with this id.
func (s *Server) NewJoinCode(codeFor string) (Code, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file.Address == nil {
		return Code{}, vpn.Refuse("NO_ADDRESS")
	}
	if codeFor != "" {
		if device := s.device(codeFor); device == nil || device.Kind != state.KindComputer {
			return Code{}, vpn.Refuse("NO_DEVICE")
		}
		for ip, each := range s.invites {
			if each.codeFor == codeFor {
				s.dropLocked(ip)
			}
		}
	}
	s.dropExpiredLocked()
	ip := s.freeOneTimeLocked()
	key, err := wgkey.NewPrivate()
	if err != nil {
		return Code{}, err
	}
	now := s.env.Now()
	made := &invite{id: vpn.NewID("c"), key: key.Public(), codeFor: codeFor, expires: now.Add(codeLife).UTC().Truncate(time.Second)}
	var local netip.Addr
	if s.host.LocalNetwork != nil {
		local, _ = netip.ParseAddr(s.host.LocalNetwork.Address)
	}
	text, err := codes.JoinCode{ServerName: vpn.CleanName(s.file.Name), ServerKey: s.file.PrivateKey.Public(), Address: *s.file.Address,
		Port: s.file.Port, LocalAddress: local, Key: key, IP: ip, Expires: made.expires}.Encode()
	if err != nil {
		return Code{}, err
	}
	if s.tunnel != nil {
		if err := s.tunnel.SetPeer(made.peer(ip)); err != nil {
			return Code{}, err
		}
	}
	s.invites[ip] = made
	s.lastCode = &issued{id: made.id, expires: made.expires}
	return Code{ID: made.id, Code: text, ExpiresAt: made.expires}, nil
}

// freeOneTimeLocked is an address for a new code; when all are taken, the oldest code ends.
func (s *Server) freeOneTimeLocked() netip.Addr {
	var oldest netip.Addr
	for ip := vpn.OneTime.Addr().Next(); vpn.OneTime.Contains(ip.Next()); ip = ip.Next() {
		each, used := s.invites[ip]
		if !used {
			return ip
		}
		if !oldest.IsValid() || each.expires.Before(s.invites[oldest].expires) {
			oldest = ip
		}
	}
	s.dropLocked(oldest)
	return oldest
}

func (s *Server) dropLocked(ip netip.Addr) {
	invited, ok := s.invites[ip]
	if !ok {
		return
	}
	delete(s.invites, ip)
	if s.tunnel != nil {
		if err := s.tunnel.RemovePeer(invited.key); err != nil {
			s.env.Logf("an ended code could not be removed: %v", err)
		}
	}
}

func (s *Server) dropExpiredLocked() {
	now := s.env.Now()
	for ip, each := range s.invites {
		if now.After(each.expires) {
			s.dropLocked(ip)
		}
	}
}

func (s *Server) serveJoin(conn *link.Conn, from netip.Addr) {
	for {
		message, err := conn.Receive(link.ServerWaits)
		if err != nil {
			return
		}
		join, ok := message.(link.Join)
		if !ok {
			return
		}
		answer := s.admit(from, join)
		if answer == nil || conn.Send(answer) != nil {
			return
		}
		if _, joined := answer.(link.Joined); joined {
			s.tell()
		}
	}
}

// admit makes the computer of a join code a device of the VPN.
func (s *Server) admit(from netip.Addr, join link.Join) link.Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	invited := s.invites[from]
	switch {
	case invited == nil || join.PublicKey.IsZero():
		return nil
	case !invited.usedBy.IsZero() && invited.usedBy != join.PublicKey:
		return link.Refused{Code: link.RefusedUsed}
	case s.env.Now().After(invited.expires):
		return link.Refused{Code: link.RefusedExpired}
	case !invited.usedBy.IsZero():
		// The same computer asks again: the first answer got lost.
		if device := s.device(invited.joined); device != nil {
			return link.Joined{ID: device.ID, IP: device.IP}
		}
		return nil
	}
	// One key, one row: a code made for a computer is not for one that has another row. It stays unused.
	if target := s.device(invited.codeFor); target != nil {
		if own := s.computerWith(join.PublicKey); own != nil && own != target {
			return link.Refused{Code: link.RefusedOtherDevice, Name: target.Name}
		}
	}
	device, err := s.enrolLocked(invited.codeFor, join)
	if err != nil {
		s.env.Logf("a computer could not join: %v", err)
		return nil
	}
	invited.usedBy, invited.joined = join.PublicKey, device.ID
	if s.lastCode != nil && s.lastCode.id == invited.id {
		s.lastCode.joined = device.ID
	}
	return link.Joined{ID: device.ID, IP: device.IP}
}

// computerWith is the row of the computer that has this key.
func (s *Server) computerWith(key wgkey.Key) *state.Device {
	for i := range s.file.Devices {
		if s.file.Devices[i].Kind == state.KindComputer && s.file.Devices[i].PublicKey == key {
			return &s.file.Devices[i]
		}
	}
	return nil
}

// enrolLocked gives a computer its row: the one the code was made for, or the one that has this key already, or a new
// one. A row keeps its id, name and address.
func (s *Server) enrolLocked(codeFor string, join link.Join) (*state.Device, error) {
	device := s.device(codeFor)
	if device == nil {
		device = s.computerWith(join.PublicKey)
	}
	if device == nil {
		name := vpn.CleanName(join.Name)
		if name == "" {
			name = "Computer"
		}
		ip, err := s.freeIP()
		if err != nil {
			return nil, err
		}
		s.file.Devices = append(s.file.Devices, state.Device{ID: vpn.NewID("dev"), Kind: state.KindComputer, Name: name, IP: ip})
		device = &s.file.Devices[len(s.file.Devices)-1]
	}
	if err := s.rekeyLocked(device, join.PublicKey); err != nil {
		return nil, err
	}
	return device, nil
}
