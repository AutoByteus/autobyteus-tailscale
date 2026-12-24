package server

import (
	"context"
	"net/netip"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/address"
)

// The server has no clock of its own for the public address: the reports of the server part are its clock. A lookup
// means nothing without the local network it was made on, and only a report names that. An address that is not the
// saved one therefore waits for the next report to name the same network; the owner's own save counts at once.

// keep takes each report's turn: it looks at the public address when that is due and keeps the domain name pointing
// at it.
func (s *Server) keep() {
	defer s.loops.Done()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.reports:
		}
		s.check(s.ctx)
	}
}

// check looks at the public address when that is due, and updates the domain name.
func (s *Server) check(ctx context.Context) {
	s.mu.Lock()
	due := address.Due(s.file, s.host.NetworkID())
	s.mu.Unlock()
	if due {
		if found, ok := s.look(ctx); ok {
			s.answered(found)
		}
	}
	s.update(ctx)
}

// look asks for the public address. The answer belongs to the network of the latest report before the question.
func (s *Server) look(ctx context.Context) (address.Present, bool) {
	s.mu.Lock()
	network := s.host.NetworkID()
	s.mu.Unlock()
	found, err := s.env.Lookup(ctx)
	return address.Present{NetworkID: network, Public: found}, err == nil
}

// answered takes what a report's lookup found: the saved address, or the first one, counts at once.
func (s *Server) answered(found address.Present) {
	s.mu.Lock()
	changed := false
	if saved := address.Saved(s.file); saved != "" && saved != found.Public.String() {
		s.waiting = found
	} else {
		s.public, s.waiting = found, address.Present{}
		changed = s.countLocked(found)
	}
	s.mu.Unlock()
	if changed {
		s.tell()
	}
}

// confirmLocked decides on an address that waited. This report is the first since the answer: it names the network
// the address was asked for, or the address is dropped. It reports whether the address that codes carry changed.
func (s *Server) confirmLocked(networkID string) bool {
	waiting := s.waiting
	s.waiting = address.Present{}
	if !waiting.Public.IsValid() || waiting.NetworkID != networkID {
		return false
	}
	s.public = waiting
	return s.countLocked(waiting)
}

// countLocked takes an address that counts. It reports whether the address that codes carry changed.
func (s *Server) countLocked(found address.Present) bool {
	before := address.Saved(s.file)
	changed := address.Seen(s.file, found)
	if changed {
		s.markMovingLocked()
	}
	if changed || address.Saved(s.file) != before {
		s.saveLogged()
	}
	return changed
}

// update sends the domain name's update when one is due.
func (s *Server) update(ctx context.Context) {
	s.mu.Lock()
	now := s.countedLocked()
	if !address.UpdateDue(s.file, now) {
		s.mu.Unlock()
		return
	}
	domain := *s.file.DomainUpdate
	name := *s.file.Address
	s.mu.Unlock()

	result := s.send(ctx, Domain{Provider: domain.Provider, UpdateAddress: domain.UpdateAddress, User: domain.User, Password: domain.Password}, name, now.Public)

	s.mu.Lock()
	defer s.mu.Unlock()
	// The owner may have changed the settings meanwhile: the answer then is about something else.
	if s.file.DomainUpdate == nil || *s.file.DomainUpdate != domain {
		return
	}
	s.silent = result == address.Unreachable
	switch result {
	case address.Updated:
		s.file.DomainUpdate.LastSent = now.Public.String()
	case address.Refused:
		s.file.DomainUpdate.Refused = true
	default:
		return
	}
	s.saveLogged()
}

func (s *Server) send(ctx context.Context, domain Domain, name string, ip netip.Addr) address.Result {
	target, ok := s.env.ProviderURL(domain.Provider, domain.UpdateAddress)
	if !ok {
		return address.Refused
	}
	ctx, cancel := context.WithTimeout(ctx, address.Timeout)
	defer cancel()
	return address.Send(ctx, s.env.Updates, address.Update{URL: target, User: domain.User, Password: domain.Password, Name: name,
		IP: ip, UserAgent: s.env.UserAgent})
}
