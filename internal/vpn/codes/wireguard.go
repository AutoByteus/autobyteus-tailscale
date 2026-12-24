package codes

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

// DeviceConfig is what the WireGuard app of a phone or computer needs to use the VPN.
type DeviceConfig struct {
	PrivateKey wgkey.Key
	IP         netip.Addr
	ServerKey  wgkey.Key // public
	Address    string
	Port       uint16
}

// Text is the standard WireGuard configuration. Only the VPN's own addresses go through it.
func (c DeviceConfig) Text() string {
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/32\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = %d\n",
		c.PrivateKey.Base64(), c.IP, c.ServerKey.Base64(), net.JoinHostPort(c.Address, strconv.Itoa(int(c.Port))), vpn.Network, vpn.Keepalive)
}
