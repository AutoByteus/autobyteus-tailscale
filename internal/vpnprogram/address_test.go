package vpnprogram

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// untilPage waits for the page to show something while the server part reports, here every 100 ms instead of 60 s.
func untilPage(t *testing.T, c *computer, within time.Duration, check func(fields) bool) fields {
	t.Helper()
	var page fields
	eventually(t, within, func() error {
		c.report()
		if page = c.do("page", nil); !check(page) {
			return fmt.Errorf("%+v", page)
		}
		return nil
	})
	return page
}

// atHome reports that the computer is on this local network.
func atHome(c *computer, network, address string) {
	c.tell(map[string]any{"name": "Home Mac", "runsInContainer": false,
		"localNetwork": map[string]any{"id": network, "address": address}})
}

// reports sends the latest report a few times, a moment apart, so that each lookup is answered before the next one.
func reports(c *computer, times int) {
	for range times {
		c.report()
		time.Sleep(150 * time.Millisecond)
	}
}

func TestNoPublicAddressUntilOneIsFound(t *testing.T) {
	outside := outsideAt("")
	home := startComputer(t, "Home Mac", outside)
	page := home.do("start", map[string]any{"port": freePort(t)})
	if page.problem() != "noAddress" || page.Address != "" || page.AddressKind != "ip" {
		t.Fatalf("%+v", page)
	}
	if status := home.json("status", nil); !strings.Contains(status, `"state":"joined"`) || !strings.Contains(status, `"ip":"10.94.0.1"`) {
		t.Fatal(status)
	}
	expect(t, home.json("addComputer", nil), `{"refused":"NO_ADDRESS"}`)
	expect(t, home.json("addPhone", nil), `{"refused":"NO_ADDRESS"}`)
	expect(t, home.json("makeFile", map[string]any{"name": "Work laptop"}), `{"refused":"NO_ADDRESS"}`)
	outside.set("203.0.113.7")
	page = untilPage(t, home, 5*time.Second, func(p fields) bool { return p.Address == "203.0.113.7" })
	if page.problem() != "" || page.Placement != "home" || page.PortProven || page.OnMac != (runtime.GOOS == "darwin") {
		t.Fatalf("%+v", page)
	}
}

func TestAnAddressThatChangesByItself(t *testing.T) {
	outside := outsideAt("127.0.0.1")
	home := startComputer(t, "Home Mac", outside)
	atHome(home, "gw_1", "127.0.0.1")
	if page := home.do("start", map[string]any{"port": freePort(t)}); page.Address != "127.0.0.1" {
		t.Fatalf("%+v", page)
	}
	laptop := startComputer(t, "Laptop", outside)
	joins(t, home, laptop)
	added := home.do("addPhone", nil)
	pocket := startPhone(t, added.config())
	eventually(t, 8*time.Second, func() error { _, err := pocket.get("10.94.0.1", time.Second); return err })
	pocket.tunnel.Close()

	// 127.0.0.2 reaches nothing here: the computer learns the new address over the local one.
	outside.set("127.0.0.2")
	page := untilPage(t, home, 10*time.Second, func(p fields) bool { return p.Address == "127.0.0.2" })
	if page.problem() != "addressChanged" || page.row("Phone") != "old" {
		t.Fatalf("%+v", page)
	}
	eventually(t, 30*time.Second, func() error {
		if state := home.do("page", nil).row("Laptop"); state != "connected" {
			return fmt.Errorf("%s", state)
		}
		return nil
	})
	laptop.reaches("10.94.0.1", "Home Mac sees "+page.deviceID("Laptop")+" 10.94.0.2", 20*time.Second)

	// A new code for the phone: it has the old one until it reads this.
	renewed := home.do("addPhone", map[string]any{"device": added.Device})
	if page := home.do("page", nil); page.problem() != "addressChanged" || page.row("Phone") != "old" {
		t.Fatalf("%+v", page)
	}
	// The phone reads it. Here the new address reaches nothing, so the test hands it the server's true one.
	startPhone(t, strings.Replace(renewed.config(), "Endpoint = 127.0.0.2:", "Endpoint = 127.0.0.1:", 1))
	eventually(t, 10*time.Second, func() error {
		if page := home.do("page", nil); page.problem() != "" || page.row("Phone") != "connected" {
			return fmt.Errorf("%q %s", page.problem(), page.row("Phone"))
		}
		return nil
	})
}

func TestAnotherNetworkAndThePlacement(t *testing.T) {
	outside := outsideAt("203.0.113.7")
	var own []netip.Addr
	var mu sync.Mutex
	home := startComputer(t, "Home Mac", outside, func(c *Config) {
		c.OwnAddresses = func() []netip.Addr {
			mu.Lock()
			defer mu.Unlock()
			return own
		}
	})
	atHome(home, "gw_home", "192.168.1.20")
	home.do("start", map[string]any{"port": freePort(t)})
	if page := home.do("page", nil); page.Placement != "home" || page.Address != "203.0.113.7" {
		t.Fatalf("%+v", page)
	}

	outside.set("198.51.100.4")
	atHome(home, "gw_cafe", "10.0.0.7")
	page := untilPage(t, home, 5*time.Second, func(p fields) bool { return p.problem() == "anotherNetwork" })
	if page.Address != "203.0.113.7" {
		t.Fatalf("away from home the address is left alone: %+v", page)
	}
	// A look that fails there keeps the answer.
	outside.set("")
	reports(home, 3)
	if page := home.do("page", nil); page.problem() != "anotherNetwork" {
		t.Fatalf("%+v", page)
	}
	// An unknown network never means "another".
	home.tell(map[string]any{"name": "Home Mac", "localNetwork": nil})
	if page := home.do("page", nil); page.problem() != "" {
		t.Fatalf("%+v", page)
	}
	outside.set("198.51.100.4")
	atHome(home, "gw_cafe", "10.0.0.7")
	untilPage(t, home, 5*time.Second, func(p fields) bool { return p.problem() == "anotherNetwork" })
	// Saving an address there makes that network the home.
	if page := home.do("setAddress", map[string]any{"address": "198.51.100.4", "port": page.Port}); page.problem() != "" || page.Address != "198.51.100.4" {
		t.Fatalf("%+v", page)
	}

	mu.Lock()
	own = []netip.Addr{netip.MustParseAddr("198.51.100.4")}
	mu.Unlock()
	if page := home.do("page", nil); page.Placement != "cloud" {
		t.Fatalf("%+v", page)
	}
	home.tell(map[string]any{"name": "Home Mac", "runsInContainer": true, "localNetwork": nil})
	if page := home.do("page", nil); page.Placement != "container" {
		t.Fatalf("%+v", page)
	}
}

// provider is a stand-in domain provider.
type provider struct {
	mu     sync.Mutex
	answer string
	asked  []string
}

func (p *provider) say(answer string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answer = answer
}

func (p *provider) requests() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.asked...)
}

func (p *provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, password, _ := r.BasicAuth()
	p.asked = append(p.asked, r.URL.Query().Get("hostname")+" "+r.URL.Query().Get("myip")+" "+password)
	io.WriteString(w, p.answer)
}

func TestKeepingADomainNameCurrent(t *testing.T) {
	named := &provider{answer: "badauth"}
	server := httptest.NewTLSServer(named)
	defer server.Close()
	outside := outsideAt("127.0.0.1")
	home := startComputer(t, "Home Mac", outside, func(c *Config) { c.Updates = server.Client() })
	port := freePort(t)
	home.do("start", map[string]any{"port": port, "address": "127.0.0.1"})

	domain := map[string]any{"provider": "other", "updateAddress": server.URL + "/nic/update", "user": "owner", "password": "wrong-word"}
	set := func(address string, domain any) fields {
		t.Helper()
		return home.do("setAddress", map[string]any{"address": address, "port": port, "domainUpdate": domain})
	}
	for _, incomplete := range []map[string]any{
		{"provider": "other", "user": "owner", "password": "p"},
		{"provider": "nobody", "user": "owner", "password": "p"},
		{"provider": "strato", "user": "", "password": "p"},
		{"provider": "strato", "user": "owner", "password": ""},
	} {
		if page := set("home.example.com", incomplete); page.Refused != "FIELDS" {
			t.Fatalf("%v: %+v", incomplete, page)
		}
	}
	if page := set("203.0.113.7", domain); page.Refused != "FIELDS" {
		t.Fatalf("a domain update needs a name: %+v", page)
	}
	if page := set("home.example.com", domain); page.Refused != "DOMAIN_REFUSED" {
		t.Fatalf("%+v", page)
	}
	if page := home.do("page", nil); page.Address != "127.0.0.1" || page.DomainUpdate != nil {
		t.Fatalf("a refusal changes nothing: %+v", page)
	}

	named.say("good 127.0.0.1")
	domain["password"] = "right-word"
	page := set("home.example.com", domain)
	if page.Address != "home.example.com" || page.AddressKind != "name" || page.problem() != "" || page.DomainUpdate == nil ||
		page.DomainUpdate.User != "owner" || page.DomainUpdate.Password != "" {
		t.Fatalf("%+v", page)
	}
	if raw := home.json("page", nil); strings.Contains(raw, "right-word") {
		t.Fatal("the password is never given back")
	}
	sent := len(named.requests())
	if last := named.requests()[sent-1]; last != "home.example.com 127.0.0.1 right-word" {
		t.Fatal(last)
	}
	reports(home, 3)
	if len(named.requests()) != sent {
		t.Fatalf("an unchanged address is not sent again: %v", named.requests())
	}
	// The password is kept when none is given, and the name's update follows the address.
	domain["password"] = ""
	if page := set("home.example.com", domain); page.Refused != "" {
		t.Fatalf("%+v", page)
	}
	sent = len(named.requests())
	named.say("911")
	outside.set("127.0.0.3")
	untilPage(t, home, 5*time.Second, func(p fields) bool { return p.problem() == "domainUnreachable" })
	named.say("good 127.0.0.3")
	untilPage(t, home, 5*time.Second, func(p fields) bool { return p.problem() == "" })
	if last := named.requests()[len(named.requests())-1]; last != "home.example.com 127.0.0.3 right-word" || len(named.requests()) <= sent {
		t.Fatal(named.requests())
	}
	// A password refused later: said, and not sent again.
	named.say("badauth")
	outside.set("127.0.0.4")
	untilPage(t, home, 5*time.Second, func(p fields) bool { return p.problem() == "domainRefused" })
	sent = len(named.requests())
	outside.set("127.0.0.5")
	reports(home, 4)
	if len(named.requests()) != sent {
		t.Fatalf("%v", named.requests())
	}

	// A provider that does not answer when saving: saved, and said.
	named.say("dnserr")
	domain["password"] = "right-word"
	if page := set("home.example.com", domain); page.problem() != "domainUnreachable" || page.DomainUpdate == nil {
		t.Fatalf("%+v", page)
	}
	// Without the program's own update the name is simply entered.
	if page := set("home.example.com", nil); page.problem() != "" || page.DomainUpdate != nil {
		t.Fatalf("%+v", page)
	}
	var saved struct{ AddressSource string }
	body := readFile(t, home.dir+"/network.json")
	if err := json.Unmarshal(body, &saved); err != nil || saved.AddressSource != "entered" || strings.Contains(string(body), "right-word") {
		t.Fatalf("%s", body)
	}
}
