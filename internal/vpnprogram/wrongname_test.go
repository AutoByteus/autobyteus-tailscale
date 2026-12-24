package vpnprogram

// A server name that a computer on the VPN can't resolve, behind a home router (data contract C1, AC-016).

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/tunnel/tunneltest"
)

const (
	wrongName = "vpn.example.com"
	rightName = "vpn.example.org"
)

// behindRouter is a computer behind a home router, on a network that knows no wrongName.
func behindRouter(c *Config) {
	c.NewBind = tunneltest.NewBindBehindRouter
	c.Resolve = func(_ context.Context, name string) (netip.Addr, error) {
		if name == wrongName {
			return netip.Addr{}, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}
		return netip.MustParseAddr("127.0.0.1"), nil
	}
}

func startBehindRouter(t *testing.T) (home, laptop *computer, outside *surroundings, port int) {
	t.Helper()
	outside = outsideAt("203.0.113.7")
	home, port = startServerAt(t, outside)
	laptop = startComputer(t, "Laptop", outside, behindRouter)
	joins(t, home, laptop)
	shows(t, home)
	return home, laptop, outside, port
}

// shows waits until the server's page shows the computer as connected: it has had a session and can be told things.
func shows(t *testing.T, home *computer) {
	t.Helper()
	eventually(t, 10*time.Second, func() error {
		if row := home.do("page", nil).row("Laptop"); row != "connected" {
			return fmt.Errorf("the computer's row is %q", row)
		}
		return nil
	})
}

// saves sets the server's address and port, as the page's address form does.
func saves(home *computer, address string, port int) {
	home.t.Helper()
	home.do("setAddress", map[string]any{"address": address, "port": port, "domainUpdate": nil})
}

// told waits until the computer has saved what the server told it.
func told(t *testing.T, laptop *computer, address string, port int) {
	t.Helper()
	eventually(t, 20*time.Second, func() error {
		_, saved, err := state.Load(laptop.dir)
		if err == nil && (saved == nil || saved.Server.Address != address || int(saved.Server.Port) != port) {
			err = fmt.Errorf("saved %+v, not %s:%d", saved.Server, address, port)
		}
		return err
	})
}

func answers(t *testing.T, laptop *computer, want bool, within time.Duration) {
	t.Helper()
	eventually(t, within, func() error {
		if page := laptop.do("page", nil); page.Answers != want {
			return fmt.Errorf("answers is not %v: %+v", want, page)
		}
		return nil
	})
}

// lostAndBack waits until the server has stopped answering the computer and answers it again.
func lostAndBack(t *testing.T, laptop *computer) {
	t.Helper()
	answers(t, laptop, false, 10*time.Second)
	answers(t, laptop, true, 20*time.Second)
}

// isRight: the right name arrives by itself over the old address, and the server sees the computer under it.
func isRight(t *testing.T, home, laptop *computer, port int) {
	t.Helper()
	saves(home, rightName, port)
	told(t, laptop, rightName, port)
	answers(t, laptop, true, 20*time.Second)
	shows(t, home)
}

func TestAWrongNameDoesNotCutAComputerOff(t *testing.T) {
	home, laptop, outside, port := startBehindRouter(t)

	saves(home, wrongName, port)
	lostAndBack(t, laptop)
	told(t, laptop, wrongName, port) // it holds the wrong name and is back over the old address

	// Also after a restart, from what it saved.
	laptop.stop()
	config := testConfig(t, laptop.dir, laptop.node.socket, outside)
	behindRouter(&config)
	laptop.running = startProgram(t, config)
	answers(t, laptop, true, 20*time.Second)

	// And after a new port, still under the wrong name.
	shows(t, home)
	next := freePort(t)
	saves(home, wrongName, next)
	lostAndBack(t, laptop)
	told(t, laptop, wrongName, next)

	isRight(t, home, laptop, next)
}

func TestAWrongNameAndANewPortInOneSave(t *testing.T) {
	home, laptop, _, _ := startBehindRouter(t)

	next := freePort(t)
	saves(home, wrongName, next)
	lostAndBack(t, laptop)
	told(t, laptop, wrongName, next)

	isRight(t, home, laptop, next)
}
