package server

import (
	"context"
	"net/netip"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/address"
)

// keep looks at the public address and keeps the domain name pointing at it.
func (s *Server) keep(atOnce bool) {
	defer s.loops.Done()
	ticker := time.NewTicker(s.env.LookEvery)
	defer ticker.Stop()
	if atOnce {
		s.check(s.ctx)
	} else {
		s.update(s.ctx)
	}
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		case <-s.kick:
		}
		s.check(s.ctx)
	}
}

// check looks at the public address when that is due, takes what it shows, and updates the domain name.
func (s *Server) check(ctx context.Context) {
	s.mu.Lock()
	due := address.Due(s.file, s.host.NetworkID())
	s.mu.Unlock()
	if !due || !s.look(ctx) {
		return
	}
	s.mu.Lock()
	var homeBefore string
	if s.file.Home != nil && s.file.Home.PublicAddress != nil {
		homeBefore = *s.file.Home.PublicAddress
	}
	changed := address.Seen(s.file, s.presentLocked())
	if changed {
		s.markMovingLocked()
	}
	if changed || (s.file.Home != nil && s.file.Home.PublicAddress != nil && *s.file.Home.PublicAddress != homeBefore) {
		s.saveLogged()
	}
	s.mu.Unlock()
	if changed {
		s.tell()
	}
	s.update(ctx)
}

// update sends the domain name's update when one is due.
func (s *Server) update(ctx context.Context) {
	s.mu.Lock()
	now := s.presentLocked()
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
