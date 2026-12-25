package vpnprogram

import (
	"net/netip"
	"testing"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/tunnel/tunneltest"
)

// The page's note to open the port stays until a device has connected from outside on the present port.
func TestAPortIsProvenOnlyByADeviceThatReachedIt(t *testing.T) {
	home, _ := startServerAt(t, outsideAt("203.0.113.7"), func(c *Config) {
		c.NewBind = tunneltest.NewBindShowing(netip.MustParseAddr("198.51.100.4"))
	})
	connect := func(config string) *phone {
		t.Helper()
		pocket := startPhone(t, config)
		eventually(t, 8*time.Second, func() error { _, err := pocket.get("10.94.0.1", time.Second); return err })
		return pocket
	}
	added := home.do("addPhone", nil)
	pocket := connect(added.config())
	untilPage(t, home, 5*time.Second, func(p fields) bool { return p.PortProven })
	pocket.tunnel.Close() // the phone is switched off: nothing can connect on the new port

	if page := home.do("setAddress", map[string]any{"address": "127.0.0.1", "port": freePort(t)}); page.PortProven {
		t.Fatalf("right after the change: %+v", page)
	}
	time.Sleep(2500 * time.Millisecond) // the server looks at its devices every second
	if page := home.do("page", nil); page.PortProven {
		t.Fatalf("no device reached the new port: %+v", page)
	}
	connect(home.do("addPhone", map[string]any{"device": added.Device}).config())
	untilPage(t, home, 5*time.Second, func(p fields) bool { return p.PortProven })
}
