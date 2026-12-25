package vpnprogram

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Which look at the public address counts: the program has no clock of its own for it, and a look belongs to the network
// of the report that started it. Here: at home (gw_home, 203.0.113.7) and at a cafe (gw_cafe, 198.51.100.4).
const (
	homeAddress = "203.0.113.7"
	cafeAddress = "198.51.100.4"
	newAddress  = "203.0.113.99" // what the home connection gets when the provider changes it
)

func reportHome(c *computer) { atHome(c, "gw_home", "192.168.1.20") }
func reportCafe(c *computer) { atHome(c, "gw_cafe", "10.0.0.7") }

// looked sends a report and waits until the program has taken the answer of the look it started.
func looked(t *testing.T, c *computer, outside *surroundings, report func(*computer)) {
	t.Helper()
	before := outside.lookups()
	report(c)
	eventually(t, 5*time.Second, func() error {
		if outside.lookups() == before {
			return errNotAsked
		}
		return nil
	})
	time.Sleep(200 * time.Millisecond)
}

var errNotAsked = errors.New("the program did not ask for the public address")

// startedAtHome is a server set up at home, with the address it found there and a phone that was given it: one
// that used its code, since a code nobody used leaves no phone behind.
func startedAtHome(t *testing.T, outside *surroundings, change ...func(*Config)) *computer {
	t.Helper()
	home := startComputer(t, "Home Mac", outside, change...)
	reportHome(home)
	if page := home.do("start", map[string]any{"port": freePort(t)}); page.Address != homeAddress {
		t.Fatalf("%+v", page)
	}
	time.Sleep(300 * time.Millisecond) // the look that follows the start
	// The home address reaches nothing here, so the phone is handed the address that does.
	code := home.do("addPhone", nil).config()
	startPhone(t, strings.Replace(code, "Endpoint = "+homeAddress+":", "Endpoint = 127.0.0.1:", 1))
	untilRows(t, home, "Phone:connected")
	return home
}

// kept fails unless the server still has its home address: the one codes carry, and the one it compares with.
func kept(t *testing.T, home *computer, problem string) {
	t.Helper()
	page := home.do("page", nil)
	if page.Address != homeAddress || page.problem() != problem || page.row("Phone") != "connected" {
		t.Fatalf("want %q and the home address: %+v", problem, page)
	}
}

func TestAChangedAddressWaitsForTheNextReport(t *testing.T) {
	outside := outsideAt(homeAddress)
	home := startedAtHome(t, outside)
	outside.set(newAddress)
	looked(t, home, outside, reportHome)
	kept(t, home, "")
	reportHome(home)
	if page := home.do("page", nil); page.Address != newAddress || page.problem() != "addressChanged" {
		t.Fatalf("the second report of the same network: %+v", page)
	}
}

func TestAServerThatIsElsewhereKeepsItsHomeAddress(t *testing.T) {
	t.Run("the report is older than the network", func(t *testing.T) {
		outside := outsideAt(homeAddress)
		home := startedAtHome(t, outside)
		outside.set(cafeAddress)
		looked(t, home, outside, reportHome) // the node has not noticed yet
		kept(t, home, "")
		looked(t, home, outside, reportCafe)
		kept(t, home, "anotherNetwork")
		looked(t, home, outside, reportCafe)
		kept(t, home, "anotherNetwork")
	})
	t.Run("the report is newer than the answer", func(t *testing.T) {
		outside := outsideAt(homeAddress)
		home := startedAtHome(t, outside)
		looked(t, home, outside, reportCafe) // the look still went out through the home connection
		kept(t, home, "")
		outside.set(cafeAddress)
		looked(t, home, outside, reportCafe)
		kept(t, home, "anotherNetwork")
	})
	t.Run("a look that is slow across a report", func(t *testing.T) {
		outside := outsideAt(homeAddress)
		home := startedAtHome(t, outside)
		outside.set(cafeAddress)
		release := outside.hold()
		asked := outside.lookups()
		reportHome(home)
		eventually(t, 5*time.Second, func() error {
			if outside.lookups() == asked {
				return errNotAsked
			}
			return nil
		})
		reportHome(home) // came before the answer: it is not the next report
		release()
		time.Sleep(300 * time.Millisecond)
		kept(t, home, "")
		looked(t, home, outside, reportCafe)
		kept(t, home, "anotherNetwork")
	})
	t.Run("an address seen before is still not the saved one", func(t *testing.T) {
		outside := outsideAt(homeAddress)
		home := startedAtHome(t, outside)
		outside.set(cafeAddress)
		looked(t, home, outside, reportCafe)
		looked(t, home, outside, reportCafe)
		looked(t, home, outside, reportHome) // stale again: the computer is still at the cafe
		kept(t, home, "")
		looked(t, home, outside, reportCafe)
		kept(t, home, "anotherNetwork")
	})
	t.Run("started elsewhere", func(t *testing.T) {
		outside := outsideAt(homeAddress)
		home := startedAtHome(t, outside)
		home.stop()
		outside.set(cafeAddress)
		asked := outside.lookups()
		home.running = startProgram(t, testConfig(t, home.dir, home.node.socket, outside))
		time.Sleep(500 * time.Millisecond)
		if outside.lookups() != asked {
			t.Fatal("looked up before the first report")
		}
		looked(t, home, outside, reportCafe)
		kept(t, home, "anotherNetwork")
		outside.set(homeAddress)
		looked(t, home, outside, reportHome)
		kept(t, home, "")
	})
}

func TestASavedAddressEndsTheWait(t *testing.T) {
	save := func(home *computer) fields {
		page := home.do("page", nil)
		return home.do("setAddress", map[string]any{"address": homeAddress, "port": page.Port})
	}
	for name, atTheSave := range map[string]string{"the look for the save answers": homeAddress, "the look for the save fails": ""} {
		t.Run(name, func(t *testing.T) {
			outside := outsideAt(homeAddress)
			home := startedAtHome(t, outside)
			outside.set(newAddress)
			looked(t, home, outside, reportHome) // waits
			outside.set(atTheSave)
			save(home)
			looked(t, home, outside, reportHome)
			kept(t, home, "")
		})
	}
	t.Run("on another network", func(t *testing.T) {
		outside := outsideAt(homeAddress)
		home := startedAtHome(t, outside)
		outside.set(cafeAddress)
		looked(t, home, outside, reportCafe)
		kept(t, home, "anotherNetwork")
		page := home.do("page", nil)
		if saved := home.do("setAddress", map[string]any{"address": cafeAddress, "port": page.Port}); saved.Address != cafeAddress || saved.problem() != "" {
			t.Fatalf("the owner's save counts at once: %+v", saved)
		}
		// That network is the home now: a change there is taken as at home.
		outside.set(newAddress)
		looked(t, home, outside, reportCafe)
		reportCafe(home)
		if page := home.do("page", nil); page.Address != newAddress {
			t.Fatalf("%+v", page)
		}
	})
}

func TestOnlyAnAddressThatCountsIsSentToTheProvider(t *testing.T) {
	named := &provider{answer: "good"}
	server := httptest.NewTLSServer(named)
	defer server.Close()
	outside := outsideAt(homeAddress)
	home := startedAtHome(t, outside, func(c *Config) { c.Updates = server.Client() })
	page := home.do("page", nil)
	home.do("setAddress", map[string]any{"address": "home.example.com", "port": page.Port,
		"domainUpdate": map[string]any{"provider": "other", "updateAddress": server.URL, "user": "owner", "password": "word"}})
	sent := len(named.requests())

	outside.set(cafeAddress)
	looked(t, home, outside, reportHome) // stale
	looked(t, home, outside, reportCafe)
	looked(t, home, outside, reportCafe)
	if len(named.requests()) != sent {
		t.Fatalf("sent from elsewhere: %v", named.requests())
	}
	outside.set(newAddress)
	looked(t, home, outside, reportHome)
	if len(named.requests()) != sent {
		t.Fatalf("sent before the next report: %v", named.requests())
	}
	reportHome(home)
	eventually(t, 5*time.Second, func() error {
		if len(named.requests()) == sent {
			return errors.New("not sent")
		}
		return nil
	})
	if last := named.requests()[len(named.requests())-1]; last != "home.example.com "+newAddress+" word" {
		t.Fatal(last)
	}
}
