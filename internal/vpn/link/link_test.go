package link

import (
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

func TestEveryMessageReadsBack(t *testing.T) {
	key, err := wgkey.NewPrivate()
	if err != nil {
		t.Fatal(err)
	}
	messages := []Message{
		Join{PublicKey: key.Public(), Name: "Laptop"}, Joined{ID: "dev_1", IP: netip.MustParseAddr("10.94.0.2")},
		Refused{Code: RefusedUsed}, Hello{}, Ping{}, Pong{}, Ack{Port: 51820},
		Network{Address: "203.0.113.7", Port: 51820, Machines: []Machine{{ID: "dev_0", Name: "Home Mac", IP: netip.MustParseAddr("10.94.0.1"), Kind: KindServer, Online: true}}},
	}
	for _, message := range messages {
		line, err := Encode(message)
		if err != nil {
			t.Fatal(err)
		}
		if line[len(line)-1] != '\n' {
			t.Fatalf("a line: %q", line)
		}
		back, err := Decode(line[:len(line)-1])
		if err != nil || !reflect.DeepEqual(back, message) {
			t.Fatalf("%s: %+v %v", line, back, err)
		}
	}
	if line, _ := Encode(Ping{}); string(line) != "{\"type\":\"ping\"}\n" {
		t.Fatalf("%q", line)
	}
	for _, wrong := range []string{"", "x", `{"type":"other"}`, `{"type":"ack","port":"x"}`} {
		if _, err := Decode([]byte(wrong)); err == nil {
			t.Fatalf("%q was taken", wrong)
		}
	}
}

func TestSilenceAndTheEndAreErrors(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	receiver := New(a)
	if _, err := receiver.Receive(50 * time.Millisecond); err == nil {
		t.Fatal("silence")
	}
	b.Close()
	fresh, other := net.Pipe()
	other.Close()
	if _, err := New(fresh).Receive(time.Second); err == nil {
		t.Fatal("the end")
	}
}
