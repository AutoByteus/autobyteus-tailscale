package member

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/link"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

func member(dir string, info state.ServerInfo) *Member {
	return &Member{env: Env{Dir: dir}, file: state.Member{PrivateKey: wgkey.Key{1}, Server: info}}
}

func TestWhereTheServerIsLookedFor(t *testing.T) {
	local := netip.MustParseAddr("192.168.1.20")
	old := &state.Answered{Address: "203.0.113.7", Port: 51820}
	at := func(host string, port uint16, public bool) candidate { return candidate{host, port, public} }
	for _, each := range []struct {
		name string
		info state.ServerInfo
		want []candidate
	}{
		{"no answer yet", state.ServerInfo{Address: "203.0.113.7", Port: 51820, LocalAddress: &local},
			[]candidate{at("203.0.113.7", 51820, true), at("192.168.1.20", 51820, false)}},
		{"answered where it says it is", state.ServerInfo{Address: "203.0.113.7", Port: 51820, LocalAddress: &local, LastAnswered: old},
			[]candidate{at("203.0.113.7", 51820, true), at("192.168.1.20", 51820, false)}},
		{"a new name and a new port", state.ServerInfo{Address: "vpn.example.com", Port: 51999, LocalAddress: &local, LastAnswered: old},
			[]candidate{at("vpn.example.com", 51999, true), at("192.168.1.20", 51999, false), at("203.0.113.7", 51999, true), at("203.0.113.7", 51820, true)}},
		{"a new port only", state.ServerInfo{Address: "203.0.113.7", Port: 51999, LastAnswered: old},
			[]candidate{at("203.0.113.7", 51999, true), at("203.0.113.7", 51820, true)}},
	} {
		if got := member("", each.info).candidates(); !slices.Equal(got, each.want) {
			t.Errorf("%s: %v, want %v", each.name, got, each.want)
		}
	}
}

func TestOnlyAnAnswerOverAPublicAddressIsKept(t *testing.T) {
	dir := t.TempDir()
	m := member(dir, state.ServerInfo{Address: "203.0.113.7", Port: 51820})
	says := func(address string, port uint16, over candidate) state.ServerInfo {
		t.Helper()
		if _, err := m.take(link.Network{Address: address, Port: port}, over); err != nil {
			t.Fatal(err)
		}
		return m.file.Server
	}

	// Over its own network nothing is kept, and nothing is saved.
	if got := says("203.0.113.7", 51820, candidate{host: "192.168.1.20", port: 51820}); got.LastAnswered != nil {
		t.Fatalf("%+v", got.LastAnswered)
	}
	// The place that answered is kept, not the new address it told.
	got := says("vpn.example.com", 51999, candidate{host: "203.0.113.7", port: 51820, public: true})
	if got.Address != "vpn.example.com" || got.LastAnswered == nil || *got.LastAnswered != (state.Answered{Address: "203.0.113.7", Port: 51820}) {
		t.Fatalf("%+v %+v", got, got.LastAnswered)
	}
	_, saved, err := state.Load(dir)
	if err != nil || saved == nil || saved.Server.LastAnswered == nil || *saved.Server.LastAnswered != *got.LastAnswered {
		t.Fatalf("saved %+v %v", saved, err)
	}
}

// A session that was answered and lost is taken up at the same place, also when the list has become shorter since.
func TestALostSessionIsTakenUpAtTheSamePlace(t *testing.T) {
	a, b, c, d := candidate{host: "a"}, candidate{host: "b"}, candidate{host: "c"}, candidate{host: "d"}
	before := []candidate{a, b, c, d}
	turn := 6 // the third one, on the second round
	if before[turn%len(before)] != c {
		t.Fatal("the turn does not point at the third place")
	}
	now := []candidate{a, b, c}
	if next := following(turn, true, c, now); now[next%len(now)] != c {
		t.Fatalf("turn %d", next)
	}
	if next := following(turn, false, c, before); before[next%len(before)] != d {
		t.Fatalf("turn %d", next)
	}
}
