package server

import (
	"context"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/address"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
)

const (
	// movingShown is how long a computer that has not confirmed a change is shown as reconnecting.
	movingShown = 2 * time.Minute
	// tellWait is how long the computers have to confirm a new port before the server moves to it.
	tellWait = time.Second
)

// Domain is how the owner wants a domain name kept current. An empty password keeps the saved one.
type Domain struct {
	Provider      string `json:"provider"`
	UpdateAddress string `json:"updateAddress"`
	User          string `json:"user"`
	Password      string `json:"password"`
}

// presentLocked is where this computer is, as far as it is known: with the latest address looked up on this network,
// whether it counts yet or not.
func (s *Server) presentLocked() address.Present {
	if s.waiting.Public.IsValid() && s.waiting.NetworkID == s.host.NetworkID() {
		return s.waiting
	}
	return s.countedLocked()
}

// countedLocked is where this computer is with the address that counts: the one that may be saved and sent.
func (s *Server) countedLocked() address.Present {
	now := address.Present{NetworkID: s.host.NetworkID()}
	if s.public.NetworkID == now.NetworkID {
		now.Public = s.public.Public
	}
	return now
}

// setPublic sets the address the owner gave, or the one found, and makes the present network the home.
func (s *Server) setPublic(given string) {
	now := s.countedLocked()
	found := ""
	if now.Public.IsValid() {
		found = now.Public.String()
	}
	switch {
	case given == "" && found == "":
		s.file.Address, s.file.AddressSource = nil, state.AddressFound
	case given == "" || given == found:
		s.file.Address, s.file.AddressSource = &found, state.AddressFound
	default:
		s.file.Address, s.file.AddressSource = &given, state.AddressEntered
	}
	s.file.ChangedFrom, s.file.Home = nil, nil
	if now.NetworkID != "" {
		home := &state.Home{NetworkID: now.NetworkID}
		if found != "" {
			home.PublicAddress = &found
		}
		s.file.Home = home
	}
}

func (s *Server) currentLocked() string { return address.Current(s.file) }

// forgetChangeLocked ends "the address changed" once no device has an old one.
func (s *Server) forgetChangeLocked() {
	if !address.AnyOld(s.file) {
		s.file.ChangedFrom = nil
	}
}

// markMovingLocked notes the computers that are connected at a change: they are about to learn it.
func (s *Server) markMovingLocked() {
	until := s.env.Now().Add(movingShown)
	for id := range s.links {
		s.moving[id] = until
	}
}

// SetAddress is the owner's choice of address, UDP port and domain update. Nothing changes when it is refused.
func (s *Server) SetAddress(ctx context.Context, public string, port int, domain *Domain) error {
	if !address.Valid(public) {
		return vpn.Refuse("ADDRESS_INVALID")
	}
	if !ValidPort(port) {
		return vpn.Refuse("PORT_INVALID")
	}
	if domain != nil {
		complete, err := s.complete(public, *domain)
		if err != nil {
			return err
		}
		domain = &complete
	}
	found, looked := s.look(ctx)

	var lastSent string
	silent := false
	if domain != nil && looked {
		switch s.send(ctx, *domain, public, found.Public) {
		case address.Updated:
			lastSent = found.Public.String()
		case address.Refused:
			return vpn.Refuse("DOMAIN_REFUSED")
		default:
			silent = true
		}
	}

	s.mu.Lock()
	// The lookup made for a save counts at once, and ends the wait of an address found before it.
	s.waiting = address.Present{}
	if looked {
		s.public = found
	}
	before := s.currentLocked()
	moves := uint16(port) != s.file.Port
	taken := moves && s.tunnel != nil && !s.tunnel.CanListen(uint16(port))
	s.setPublic(public)
	s.file.Port, s.silent = uint16(port), silent
	s.file.DomainUpdate = nil
	if domain != nil {
		s.file.DomainUpdate = &state.DomainUpdate{Provider: domain.Provider, UpdateAddress: domain.UpdateAddress, User: domain.User,
			Password: domain.Password, LastSent: lastSent}
	}
	changed := before != s.currentLocked()
	if changed {
		s.markMovingLocked()
	}
	if taken {
		s.closeLocked()
	}
	err := s.save()
	listening := s.tunnel != nil
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if !listening {
		return s.Retry()
	}
	if changed {
		s.tell()
	}
	if moves {
		return s.move(uint16(port))
	}
	return nil
}

// move waits a moment for the computers to confirm the new port on the old one, then listens on the new one.
func (s *Server) move(port uint16) error {
	for deadline := time.Now().Add(tellWait); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		s.mu.Lock()
		waiting := false
		for id := range s.links {
			if device := s.device(id); device != nil && device.Knows != s.currentLocked() {
				waiting = true
			}
		}
		s.mu.Unlock()
		if !waiting {
			break
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tunnel == nil || s.file.Port != port {
		return nil
	}
	if err := s.tunnel.SetListenPort(port); err != nil {
		s.env.Logf("the VPN could not listen on UDP port %d: %v", port, err)
		s.closeLocked()
		return nil
	}
	s.listensOn, s.listensSince = port, time.Now()
	return nil
}

// complete checks the domain settings and fills in the saved password where none is given.
func (s *Server) complete(name string, domain Domain) (Domain, error) {
	if domain.Provider != address.ProviderOther {
		domain.UpdateAddress = ""
	}
	if _, ok := s.env.ProviderURL(domain.Provider, domain.UpdateAddress); !ok || !address.IsName(name) || domain.User == "" {
		return Domain{}, vpn.Refuse("FIELDS")
	}
	if domain.Password == "" {
		s.mu.Lock()
		defer s.mu.Unlock()
		saved := s.file.DomainUpdate
		if saved == nil || saved.Provider != domain.Provider || saved.UpdateAddress != domain.UpdateAddress || saved.User != domain.User {
			return Domain{}, vpn.Refuse("FIELDS")
		}
		domain.Password = saved.Password
	}
	return domain, nil
}

// Retry opens the UDP port again after it was taken.
func (s *Server) Retry() error {
	s.mu.Lock()
	err := s.openLocked()
	s.mu.Unlock()
	if err != nil {
		s.env.Logf("the VPN is still not listening: %v", err)
	}
	return nil
}
