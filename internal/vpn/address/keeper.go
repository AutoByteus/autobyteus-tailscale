package address

import (
	"net"
	"net/netip"
	"strconv"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
)

// Present is what is known of where the server is now.
type Present struct {
	// NetworkID names the local network this computer is on; empty when unknown.
	NetworkID string
	// Public is the public address last seen on this network; not valid when unknown.
	Public netip.Addr
}

// Elsewhere says whether the computer left the network its port was opened on. An unknown network or address never
// means that.
func Elsewhere(home *state.Home, now Present) bool {
	return home != nil && home.NetworkID != "" && now.NetworkID != "" && home.NetworkID != now.NetworkID &&
		now.Public.IsValid() && home.PublicAddress != nil && now.Public.String() != *home.PublicAddress
}

// OnHome says whether what was seen on a network may change what the server holds: it is the home network, or no home
// network is known.
func OnHome(home *state.Home, networkID string) bool {
	return home == nil || home.NetworkID == "" || home.NetworkID == networkID
}

// Saved is the public address the server holds for its home, the one a looked-up address is compared with: the home
// network's, or the found one when no home network is known. Empty while it holds none.
func Saved(server *state.Server) string {
	switch home := server.Home; {
	case home != nil && home.NetworkID != "":
		if home.PublicAddress != nil {
			return *home.PublicAddress
		}
	case server.AddressSource == state.AddressFound && server.Address != nil:
		return *server.Address
	}
	return ""
}

// Due says whether the public address is to be asked for: while the program keeps the address or a name current, and
// while the computer is on another local network than its home.
func Due(server *state.Server, networkID string) bool {
	return server.AddressSource == state.AddressFound || server.DomainUpdate != nil ||
		(server.Home != nil && server.Home.NetworkID != "" && networkID != "" && server.Home.NetworkID != networkID)
}

// Current is the address and port codes carry now; empty while no address is known.
func Current(server *state.Server) string {
	if server.Address == nil {
		return ""
	}
	return net.JoinHostPort(*server.Address, strconv.Itoa(int(server.Port)))
}

// AnyOld says whether a device was given another address or port than the present one.
func AnyOld(server *state.Server) bool {
	current := Current(server)
	for _, device := range server.Devices {
		if current != "" && device.Knows != current {
			return true
		}
	}
	return false
}

// Seen takes an address that counts. It renews the home network's address, and takes a changed address when the
// server's address is one it finds itself. Anywhere but home it changes nothing. It reports whether the address that
// codes carry changed.
func Seen(server *state.Server, now Present) bool {
	if !now.Public.IsValid() || !OnHome(server.Home, now.NetworkID) {
		return false
	}
	public := now.Public.String()
	if home := server.Home; home != nil && home.NetworkID != "" {
		home.PublicAddress = &public
	}
	if server.AddressSource != state.AddressFound || (server.Address != nil && *server.Address == public) {
		return false
	}
	previous := server.Address
	server.Address = &public
	switch {
	case !AnyOld(server):
		server.ChangedFrom = nil
	case server.ChangedFrom == nil:
		server.ChangedFrom = previous
	}
	return true
}

// UpdateDue says whether the domain provider is to be told the present address.
func UpdateDue(server *state.Server, now Present) bool {
	update := server.DomainUpdate
	return update != nil && !update.Refused && server.Address != nil && now.Public.IsValid() &&
		OnHome(server.Home, now.NetworkID) && update.LastSent != now.Public.String()
}
