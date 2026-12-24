package server

import (
	"net/netip"
	"runtime"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/address"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

// Why a server is not reachable as it should be, besides a taken port.
const (
	problemNoAddress         = "noAddress"
	problemAnotherNetwork    = "anotherNetwork"
	problemAddressChanged    = "addressChanged"
	problemDomainRefused     = "domainRefused"
	problemDomainUnreachable = "domainUnreachable"
)

// Page is what the page shows of a server.
type Page struct {
	State        string      `json:"state"` // "server"
	Address      *string     `json:"address"`
	AddressKind  string      `json:"addressKind"`
	Port         uint16      `json:"port"`
	DomainUpdate *PageDomain `json:"domainUpdate"`
	LocalAddress *string     `json:"localAddress"`
	Placement    string      `json:"placement"`
	// OnMac: the program runs on macOS itself, not in a container there; macOS may ask before it lets devices in.
	OnMac      bool         `json:"onMac"`
	PortProven bool         `json:"portProven"`
	Problem    *string      `json:"problem"`
	Devices    []PageDevice `json:"devices"`
	LastCode   *PageCode    `json:"lastCode"`
}

// PageDomain is the domain update as shown: never its password.
type PageDomain struct {
	Provider      string `json:"provider"`
	UpdateAddress string `json:"updateAddress"`
	User          string `json:"user"`
}

// PageDevice is one row of the page.
type PageDevice struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`
	Name       string     `json:"name"`
	State      string     `json:"state"`
	LastSeenAt *time.Time `json:"lastSeenAt"`
}

// PageCode is the newest join code.
type PageCode struct {
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expiresAt"`
	Joined    *string   `json:"joined"`
}

func (s *Server) problemLocked() string {
	switch {
	case s.tunnel == nil:
		return vpn.ProblemPortInUse
	case s.file.Address == nil:
		return problemNoAddress
	case address.Elsewhere(s.file.Home, s.presentLocked()):
		return problemAnotherNetwork
	case s.file.ChangedFrom != nil && address.AnyOld(s.file):
		return problemAddressChanged
	case s.file.DomainUpdate != nil && s.file.DomainUpdate.Refused:
		return problemDomainRefused
	case s.file.DomainUpdate != nil && s.silent:
		return problemDomainUnreachable
	}
	return ""
}

func optional(text string) *string {
	if text == "" {
		return nil
	}
	return &text
}

// lastSeenLocked is when a device last showed a sign of life; nil: never.
func (s *Server) lastSeenLocked(device state.Device) *time.Time {
	if seen, ok := s.seen[device.ID]; ok {
		at := seen.UTC().Truncate(time.Second)
		return &at
	}
	return device.LastSeenAt
}

// deviceStateLocked is a row's state; the first that fits.
func (s *Server) deviceStateLocked(device state.Device, now time.Time) string {
	current := s.currentLocked()
	until, moving := s.moving[device.ID]
	switch {
	case moving && now.Before(until):
		return "moving"
	case current != "" && device.Knows != current:
		return "old"
	case s.lastSeenLocked(device) == nil:
		return "new"
	case s.onlineLocked(device, now):
		return "connected"
	}
	return "away"
}

func (s *Server) placementLocked() string {
	if s.host.RunsInContainer {
		return "container"
	}
	public := s.presentLocked().Public
	if !public.IsValid() && s.file.Address != nil {
		public, _ = netip.ParseAddr(*s.file.Address)
	}
	if public.IsValid() {
		for _, own := range s.env.OwnAddresses() {
			if own == public {
				return "cloud"
			}
		}
	}
	return "home"
}

// Page is the server as the page shows it.
func (s *Server) Page() Page {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.observeLocked()
	now := s.env.Now()
	page := Page{State: "server", Address: s.file.Address, AddressKind: "ip", Port: s.file.Port, Placement: s.placementLocked(),
		OnMac: runtime.GOOS == "darwin", PortProven: s.file.OutsidePort != nil && *s.file.OutsidePort == s.file.Port, Problem: optional(s.problemLocked()), Devices: []PageDevice{}}
	if s.file.Address != nil && address.IsName(*s.file.Address) {
		page.AddressKind = "name"
	}
	if update := s.file.DomainUpdate; update != nil {
		page.DomainUpdate = &PageDomain{Provider: update.Provider, UpdateAddress: update.UpdateAddress, User: update.User}
	}
	if s.host.LocalNetwork != nil && !s.host.RunsInContainer {
		page.LocalAddress = optional(s.host.LocalNetwork.Address)
	}
	for _, device := range s.file.Devices {
		page.Devices = append(page.Devices, PageDevice{ID: device.ID, Kind: device.Kind, Name: device.Name,
			State: s.deviceStateLocked(device, now), LastSeenAt: s.lastSeenLocked(device)})
	}
	if code := s.lastCode; code != nil {
		page.LastCode = &PageCode{ID: code.id, ExpiresAt: code.expires}
		if device := s.device(code.joined); device != nil {
			page.LastCode.Joined = optional(device.Name)
		}
	}
	return page
}

// Status is the server's role status: whether this computer is on its VPN at its address. A server with a wrong
// public address still is.
func (s *Server) Status() vpn.RoleStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := vpn.RoleStatus{Range: vpn.Network.String(), Server: &vpn.ServerSummary{Name: s.file.Name, Here: true, Port: s.file.Port}}
	for _, device := range s.file.Devices {
		if s.lastSeenLocked(device) != nil {
			status.Server.Devices = append(status.Server.Devices, device.Name)
		}
	}
	if s.tunnel == nil {
		status.State, status.Problem = vpn.StateUnreachable, optional(vpn.ProblemPortInUse)
		return status
	}
	status.State = vpn.StateJoined
	status.Machine = &vpn.Self{Name: s.file.Name, IP: vpn.ServerIP.String(), ID: s.file.ID}
	return status
}

// Machines lists the other computers of the VPN.
func (s *Server) Machines() []vpn.RoleMachine {
	s.mu.Lock()
	defer s.mu.Unlock()
	machines := []vpn.RoleMachine{}
	now := s.env.Now()
	for _, device := range s.file.Devices {
		if device.Kind == state.KindComputer {
			machines = append(machines, vpn.RoleMachine{Name: device.Name, IP: device.IP.String(), ID: device.ID, Online: s.onlineLocked(device, now)})
		}
	}
	return machines
}

// Port is the UDP port the server uses or wants to use.
func (s *Server) Port() uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.file.Port
}

// PublicKey is what codes of this server name it by.
func (s *Server) PublicKey() wgkey.Key {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.file.PrivateKey.Public()
}
