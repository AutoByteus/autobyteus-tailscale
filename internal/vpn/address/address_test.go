package address

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
)

func service(t *testing.T, status int, body string) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func TestTheSecondServiceAnswersWhenTheFirstDoesNot(t *testing.T) {
	ctx := context.Background()
	good := service(t, 200, "203.0.113.7\n")
	for _, first := range []string{service(t, 500, "203.0.113.9"), service(t, 200, "<html>"), service(t, 200, "192.168.1.20"),
		service(t, 200, "2001:db8::1"), "http://127.0.0.1:1"} {
		found, err := Ask(NewClient(), []string{first, good}, "test")(ctx)
		if err != nil || found.String() != "203.0.113.7" {
			t.Fatalf("after %s: %v %v", first, found, err)
		}
	}
	if _, err := Ask(NewClient(), []string{"http://127.0.0.1:1"}, "test")(ctx); err == nil {
		t.Fatal("no service")
	}
}

func TestWhatIsAnAddress(t *testing.T) {
	for _, text := range []string{"203.0.113.24", "2001:db8::7", "example.com", "home.example.com", "xn--bro-hoa.example"} {
		if !Valid(text) {
			t.Fatalf("%q", text)
		}
	}
	for _, text := range []string{"", "0.0.0.0", "203.0.113", "203.0.113.999", "home", "http://example.com", "example.com:51820",
		"exa mple.com", "-a.example", "a..b", "büro.example", "fe80::1%en0"} {
		if Valid(text) {
			t.Fatalf("%q was taken", text)
		}
	}
	if IsName("203.0.113.24") {
		t.Fatal("an IP address is no name")
	}
}

func TestDomainUpdateAnswers(t *testing.T) {
	var asked []string
	var answer string
	var status int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.RawQuery+" "+r.Header.Get("Authorization")+" "+r.UserAgent())
		if answer == "redirect" {
			http.Redirect(w, r, "https://example.com/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = NewClient().CheckRedirect
	update := Update{URL: server.URL + "/nic/update?kind=a", User: "me", Password: "p w&d", Name: "home.example.com",
		IP: netip.MustParseAddr("203.0.113.7"), UserAgent: "AutoByteus VPN/test"}
	for _, each := range []struct {
		status int
		answer string
		want   Result
	}{
		{200, "good 203.0.113.7", Updated}, {200, "nochg 203.0.113.7\n", Updated}, {200, "badauth", Refused}, {401, "", Refused},
		{200, "nohost", Refused}, {200, "abuse", Refused}, {200, "911", Unreachable}, {200, "dnserr", Unreachable},
		{500, "good 203.0.113.7", Unreachable}, {200, "<html>", Unreachable}, {429, "", Unreachable}, {200, "redirect", Unreachable},
	} {
		status, answer = each.status, each.answer
		if got := Send(context.Background(), client, update); got != each.want {
			t.Fatalf("%d %q: %v", each.status, each.answer, got)
		}
	}
	want := "hostname=home.example.com&kind=a&myip=203.0.113.7 Basic " + base64.StdEncoding.EncodeToString([]byte("me:p w&d")) + " AutoByteus VPN/test"
	if asked[0] != want {
		t.Fatalf("asked %q", asked[0])
	}
	update.URL = "http://127.0.0.1:1/nic/update"
	before := len(asked)
	if Send(context.Background(), client, update) != Refused || len(asked) != before {
		t.Fatal("a password never goes over http")
	}
}

func TestProviders(t *testing.T) {
	for _, provider := range []string{"strato", "noip", "dynu"} {
		if address, ok := UpdateURL(provider, "http://ignored"); !ok || address[:8] != "https://" {
			t.Fatalf("%s: %q", provider, address)
		}
	}
	if address, ok := UpdateURL("other", "https://example.com/nic/update"); !ok || address != "https://example.com/nic/update" {
		t.Fatal(address)
	}
	for _, wrong := range []string{"", "http://example.com/u", "https://", "https://me:pw@example.com/u", "example.com"} {
		if _, ok := UpdateURL("other", wrong); ok {
			t.Fatalf("%q was taken", wrong)
		}
	}
	if _, ok := UpdateURL("unknown", ""); ok {
		t.Fatal("unknown")
	}
}

func text(s string) *string { return &s }

func home(network, public string) *state.Home {
	h := &state.Home{NetworkID: network}
	if public != "" {
		h.PublicAddress = &public
	}
	return h
}

func at(network, public string) Present {
	now := Present{NetworkID: network}
	if public != "" {
		now.Public = netip.MustParseAddr(public)
	}
	return now
}

func TestElsewhereNeedsTwoKnownNetworksAndTwoKnownAddresses(t *testing.T) {
	if !Elsewhere(home("gw_1", "203.0.113.7"), at("gw_2", "198.51.100.4")) {
		t.Fatal("another network and another address")
	}
	for i, each := range []struct {
		home *state.Home
		now  Present
	}{
		{nil, at("gw_2", "198.51.100.4")}, {home("", "203.0.113.7"), at("gw_2", "198.51.100.4")},
		{home("gw_1", "203.0.113.7"), at("", "198.51.100.4")}, {home("gw_1", "203.0.113.7"), at("gw_2", "")},
		{home("gw_1", ""), at("gw_2", "198.51.100.4")}, {home("gw_1", "203.0.113.7"), at("gw_2", "203.0.113.7")},
		{home("gw_1", "203.0.113.7"), at("gw_1", "198.51.100.4")},
	} {
		if Elsewhere(each.home, each.now) {
			t.Fatalf("case %d", i)
		}
	}
}

func server(source string, knows ...string) *state.Server {
	s := &state.Server{Port: 51820, Address: text("203.0.113.7"), AddressSource: source, Home: home("gw_1", "203.0.113.7")}
	for i, k := range knows {
		s.Devices = append(s.Devices, state.Device{ID: fmt.Sprint(i), Knows: k})
	}
	return s
}

func TestAChangedAddressIsTakenAtHomeOnly(t *testing.T) {
	// With a device: taken, and remembered as changed.
	s := server(state.AddressFound, "203.0.113.7:51820")
	if !Seen(s, at("gw_1", "203.0.113.99")) || *s.Address != "203.0.113.99" || *s.ChangedFrom != "203.0.113.7" || *s.Home.PublicAddress != "203.0.113.99" {
		t.Fatalf("%+v", s)
	}
	// It changes again: still changed from the address the devices have.
	if !Seen(s, at("gw_1", "203.0.113.100")) || *s.ChangedFrom != "203.0.113.7" {
		t.Fatalf("%+v", s)
	}
	// It comes back: no device has an old one any more.
	if !Seen(s, at("gw_1", "203.0.113.7")) || s.ChangedFrom != nil || AnyOld(s) {
		t.Fatalf("%+v", s)
	}
	// Without devices the new address is taken silently.
	s = server(state.AddressFound)
	if !Seen(s, at("gw_1", "203.0.113.99")) || s.ChangedFrom != nil {
		t.Fatalf("%+v", s)
	}
	// Away from home nothing changes.
	s = server(state.AddressFound, "203.0.113.7:51820")
	if Seen(s, at("gw_2", "198.51.100.4")) || *s.Address != "203.0.113.7" || *s.Home.PublicAddress != "203.0.113.7" {
		t.Fatalf("%+v", s)
	}
	// Nor while the network is unknown, when a home network is known.
	if Seen(s, at("", "198.51.100.4")) || *s.Address != "203.0.113.7" || *s.Home.PublicAddress != "203.0.113.7" {
		t.Fatalf("%+v", s)
	}
	// An entered address stays; the home's address is still renewed.
	s = server(state.AddressEntered)
	s.Address = text("home.example.com")
	if Seen(s, at("gw_1", "203.0.113.99")) || *s.Address != "home.example.com" || *s.Home.PublicAddress != "203.0.113.99" {
		t.Fatalf("%+v", s)
	}
	// A first address for a server that had none.
	s = server(state.AddressFound)
	s.Address, s.Home = nil, nil
	if !Seen(s, at("", "203.0.113.7")) || *s.Address != "203.0.113.7" {
		t.Fatalf("%+v", s)
	}
	// A failed look changes nothing.
	if Seen(s, at("gw_1", "")) {
		t.Fatal("nothing seen")
	}
}

func TestWhenToAskAndWhenToTellTheProvider(t *testing.T) {
	s := server(state.AddressEntered)
	if Due(s, "gw_1") || !Due(s, "gw_2") || Due(s, "") || !Due(server(state.AddressFound), "gw_1") {
		t.Fatal("Due")
	}
	s.DomainUpdate = &state.DomainUpdate{Provider: "strato"}
	if !Due(s, "gw_1") || !UpdateDue(s, at("gw_1", "203.0.113.7")) {
		t.Fatal("a name that was never sent")
	}
	s.DomainUpdate.LastSent = "203.0.113.7"
	if UpdateDue(s, at("gw_1", "203.0.113.7")) || !UpdateDue(s, at("gw_1", "203.0.113.99")) {
		t.Fatal("only a changed address is sent")
	}
	if UpdateDue(s, at("gw_2", "198.51.100.4")) || UpdateDue(s, at("", "198.51.100.4")) || UpdateDue(s, at("gw_1", "")) {
		t.Fatal("not from away, and not an unknown address")
	}
	s.DomainUpdate.Refused = true
	if UpdateDue(s, at("gw_1", "203.0.113.99")) {
		t.Fatal("a refused update is not sent again")
	}
}

func TestTheSavedAddressIsTheHomeNetworksOrElseTheFoundOne(t *testing.T) {
	found := server(state.AddressFound)
	found.Home = home("gw_1", "203.0.113.50")
	entered := server(state.AddressEntered)
	entered.Address = text("home.example.com")
	noHome := server(state.AddressFound)
	noHome.Home = nil
	unnamed := server(state.AddressEntered)
	unnamed.Home = home("", "203.0.113.50")
	never := server(state.AddressFound)
	never.Home = home("gw_1", "")
	for i, each := range []struct {
		server *state.Server
		want   string
	}{{found, "203.0.113.50"}, {entered, "203.0.113.7"}, {noHome, "203.0.113.7"}, {unnamed, ""}, {never, ""}} {
		if got := Saved(each.server); got != each.want {
			t.Fatalf("case %d: %q, not %q", i, got, each.want)
		}
	}
}
