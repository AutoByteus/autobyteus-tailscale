package state

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

func key(t *testing.T) wgkey.Key {
	t.Helper()
	k, err := wgkey.NewPrivate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestNothingSetUp(t *testing.T) {
	server, member, err := Load(t.TempDir())
	if server != nil || member != nil || err != nil {
		t.Fatalf("no file: %v %v %v", server, member, err)
	}
}

func TestServerAndMemberAreReadBackAsWritten(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	address, endpoint, seen := "203.0.113.7", netip.MustParseAddrPort("198.51.100.4:61022"), time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	written := &Server{ID: "dev_1", Name: "Home Mac", PrivateKey: key(t), Port: 51820, Address: &address, AddressSource: AddressFound,
		Home: &Home{NetworkID: "gw_1", PublicAddress: &address},
		Devices: []Device{{ID: "dev_2", Kind: KindComputer, Name: "Laptop", PublicKey: key(t).Public(), IP: netip.MustParseAddr("10.94.0.2"),
			Knows: "203.0.113.7:51820", LastEndpoint: &endpoint, LastSeenAt: &seen}}}
	if err := SaveServer(dir, written); err != nil {
		t.Fatal(err)
	}
	server, member, err := Load(dir)
	if err != nil || member != nil || !reflect.DeepEqual(server, written) {
		t.Fatalf("server: %+v %v", server, err)
	}
	info, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("the file holds a key: %v", info.Mode())
	}

	local := netip.MustParseAddr("192.168.1.20")
	joined := &Member{ID: "dev_2", Name: "Laptop", PrivateKey: key(t), IP: netip.MustParseAddr("10.94.0.2"),
		Server: ServerInfo{Name: "Home Mac", PublicKey: key(t).Public(), Address: "example.com", Port: 51820, LocalAddress: &local}}
	if err := SaveMember(dir, joined); err != nil {
		t.Fatal(err)
	}
	server, member, err = Load(dir)
	if err != nil || server != nil || !reflect.DeepEqual(member, joined) {
		t.Fatalf("member: %+v %v", member, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("no temporary file is left: %v", entries)
	}
	if err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := Remove(dir); err != nil {
		t.Fatalf("removing what is not there: %v", err)
	}
	if server, member, err = Load(dir); server != nil || member != nil || err != nil {
		t.Fatal("removed")
	}
}

func TestADamagedFileIsAnErrorAndStays(t *testing.T) {
	for _, body := range []string{"{", `{"role":"other"}`, `{"role":"server"}`, `{"role":"member","privateKey":"x"}`} {
		dir := t.TempDir()
		path := filepath.Join(dir, FileName)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Load(dir); err == nil {
			t.Fatalf("%q is not readable", body)
		}
		if kept, _ := os.ReadFile(path); string(kept) != body {
			t.Fatal("it stays as it is")
		}
	}
}
