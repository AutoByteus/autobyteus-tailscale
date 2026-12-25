package server

import (
	"net/netip"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/tunnel"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

// watch notes where each device is and when it was last seen, once a second, so that a restart contacts it there.
func (s *Server) watch() {
	defer s.loops.Done()
	ticker := time.NewTicker(s.env.ObserveEvery)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
		s.mu.Lock()
		s.observeLocked()
		s.dropExpiredLocked()
		// After the handshakes are noted, so that a phone that has just connected is not taken for an unused one.
		s.dropEndedPhonesLocked()
		s.mu.Unlock()
	}
}

func (s *Server) observeLocked() {
	if s.tunnel == nil {
		return
	}
	peers, err := s.tunnel.Peers()
	if err != nil {
		s.env.Logf("the devices could not be read: %v", err)
		return
	}
	s.noteLocked(peers)
}

// savedSeen is how much later a device must be seen for that to be written again.
const savedSeen = time.Minute

func (s *Server) noteLocked(peers map[wgkey.Key]tunnel.PeerStatus) {
	changed, used := false, false
	for i := range s.file.Devices {
		device := &s.file.Devices[i]
		peer, ok := peers[device.PublicKey]
		if !ok {
			continue
		}
		if peer.Endpoint.IsValid() && (device.LastEndpoint == nil || *device.LastEndpoint != peer.Endpoint) {
			endpoint := peer.Endpoint
			device.LastEndpoint, changed = &endpoint, true
		}
		if !peer.LastHandshake.IsZero() {
			s.shook[device.ID] = peer.LastHandshake
			if device.CodeUntil != nil {
				device.CodeUntil, changed, used = nil, true, true
			}
			if peer.LastHandshake.After(s.seen[device.ID]) {
				s.seen[device.ID] = peer.LastHandshake
			}
			if peer.Endpoint.IsValid() && fromOutside(peer.Endpoint.Addr()) && s.reachedPortLocked(peer.LastHandshake) &&
				(s.file.OutsidePort == nil || *s.file.OutsidePort != s.file.Port) {
				port := s.file.Port
				s.file.OutsidePort, changed = &port, true
			}
		}
		if seen, ok := s.seen[device.ID]; ok && (device.LastSeenAt == nil || seen.Sub(*device.LastSeenAt) >= savedSeen) {
			at := seen.UTC().Truncate(time.Second)
			device.LastSeenAt, changed = &at, true
		}
	}
	if used {
		s.forgetChangeLocked()
	}
	if changed {
		s.saveLogged()
	}
}

// reachedPortLocked says whether a handshake reached the present port: not one made while the server still listened on
// another.
func (s *Server) reachedPortLocked(handshake time.Time) bool {
	return s.listensOn == s.file.Port && handshake.After(s.listensSince)
}

var carrierGrade = netip.MustParsePrefix("100.64.0.0/10")

// fromOutside says whether an address is one of the public internet: a device there got through the router.
func fromOutside(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !carrierGrade.Contains(ip)
}
