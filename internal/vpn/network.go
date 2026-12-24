// Package vpn holds what is the same for every VPN of this program: its addresses and ports. They are fixed, so that
// a phone app, which can't read the WireGuard app, knows where to ask for its node.
package vpn

import "net/netip"

// The network every VPN uses, the server's address in it, and the range kept for unused join codes.
var (
	Network  = netip.MustParsePrefix("10.94.0.0/24")
	ServerIP = netip.MustParseAddr("10.94.0.1")
	OneTime  = netip.MustParsePrefix("10.94.0.224/27")
)

const (
	// NodePort is the port of a computer's private address where its AutoByteus node answers.
	NodePort = 8000
	// LinkPort is the server's port that joined computers keep their one connection to.
	LinkPort = 8001
	// DefaultPort is the server's UDP port unless the owner chooses another.
	DefaultPort = 51820
	// Keepalive is how often, in seconds, a WireGuard peer is kept reachable behind a router.
	Keepalive = 25
)
