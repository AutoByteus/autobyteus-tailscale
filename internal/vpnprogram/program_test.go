package vpnprogram

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/codes"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/link"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/tunnel"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/tunnel/tunneltest"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

func outsideAt(public string) *surroundings {
	s := &surroundings{}
	s.set(public)
	return s
}

// once makes an interface with a join code's one-time key, as anyone who has the code could.
func once(t *testing.T, text string) *tunnel.Tunnel {
	t.Helper()
	code, err := codes.ParseJoinCode(text)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := tunnel.Open(tunnel.Config{PrivateKey: code.Key, Address: code.IP, NewBind: tunneltest.NewBind, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(opened.Close)
	if err := opened.SetPeer(tunnel.Peer{Key: code.ServerKey, Allowed: vpn.Network,
		Endpoint: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), code.Port), Keepalive: 25}); err != nil {
		t.Fatal(err)
	}
	return opened
}

func dial(through *tunnel.Tunnel, address string, wait time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return through.Dial(ctx, "tcp", address)
}

func expect(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestAComputerThatIsNotSetUp(t *testing.T) {
	c := startComputer(t, "Laptop", outsideAt("203.0.113.7"))
	expect(t, c.json("page", nil), `{"state":"new","canStart":true}`)
	expect(t, c.json("status", nil), `{"state":"notJoined","message":"","machine":null,"range":"10.94.0.0/24","problem":null}`)
	expect(t, c.json("machines", nil), `[]`)
	expect(t, c.json("phones", nil), `[]`)
	expect(t, c.json("version", nil), `{"version":"test"}`)
	for _, action := range []string{"addComputer", "makeFile", "remove", "setAddress", "retry", "namePhone"} {
		expect(t, c.json(action, map[string]any{"name": "x"}), `{"refused":"NOT_SERVER"}`)
	}
	expect(t, c.json("addPhone", nil), `{"refused":"NOT_SERVER"}`)
	expect(t, c.json("leave", nil), `{"refused":"NOT_MEMBER"}`)
	expect(t, c.json("join", map[string]any{"code": "hello"}), `{"refused":"CODE_WRONG"}`)
	expect(t, c.json("start", map[string]any{"port": 80}), `{"refused":"PORT_INVALID"}`)
	expect(t, c.json("start", map[string]any{"address": "my house"}), `{"refused":"ADDRESS_INVALID"}`)
	if answer := c.call("other", nil); answer.OK || answer.Error.Code != "UNKNOWN_ACTION" {
		t.Fatalf("%+v", answer)
	}
	if answer := c.call("join", "not an object"); answer.OK || answer.Error.Code != "BAD_INPUT" {
		t.Fatalf("%+v", answer)
	}
	if _, err := c.relayed("10.94.0.1", time.Second); err == nil {
		t.Fatal("there is no VPN to reach into")
	}
}

// The Windows app's node runs in WSL, where other devices usually cannot reach it: it joins a VPN and starts none.
func TestAComputerInTheWindowsApp(t *testing.T) {
	outside := outsideAt("203.0.113.7")
	home, _ := startServerAt(t, outside)
	pc := startComputer(t, "Windows PC", outside)
	pc.tell(map[string]any{"name": "Windows PC", "runsInContainer": false, "inWindowsApp": true, "localNetwork": nil})
	expect(t, pc.json("page", nil), `{"state":"new","canStart":false}`)
	expect(t, pc.json("start", nil), `{"refused":"CANNOT_START"}`)
	expect(t, pc.json("page", nil), `{"state":"new","canStart":false}`)
	joins(t, home, pc)
	var self struct{ Machine struct{ ID string } }
	if err := json.Unmarshal([]byte(home.json("status", nil)), &self); err != nil {
		t.Fatal(err)
	}
	home.reaches("10.94.0.2", "Windows PC sees "+self.Machine.ID+" 10.94.0.1", 5*time.Second)
	// Out of the VPN again, it still offers none.
	expect(t, pc.json("leave", nil), `{"state":"new","canStart":false}`)
}

func TestJoiningAndReachingEachOther(t *testing.T) {
	outside := outsideAt("203.0.113.7")
	home, port := startServerAt(t, outside)
	office := startComputer(t, "Office PC", outside)
	laptop := startComputer(t, "Laptop", outside)
	joins(t, home, office)

	// An unused code reaches the join port, and neither the node nor another device.
	code := home.do("addComputer", nil)
	if page := home.do("page", nil); page.LastCode == nil || page.LastCode.ID != code.ID || page.LastCode.Joined != nil ||
		time.Until(code.ExpiresAt) > 30*time.Minute || time.Until(code.ExpiresAt) < 29*time.Minute {
		t.Fatalf("the newest code: %+v", page.LastCode)
	}
	stranger := once(t, code.Code)
	if connection, err := dial(stranger, "10.94.0.1:8001", 5*time.Second); err != nil {
		t.Fatalf("the join port: %v", err)
	} else {
		connection.Close()
	}
	for _, address := range []string{"10.94.0.1:8000", "10.94.0.2:8000"} {
		if connection, err := dial(stranger, address, time.Second); err == nil {
			connection.Close()
			t.Fatalf("an unused code reaches %s", address)
		}
	}
	stranger.Close()

	if page := laptop.do("join", map[string]any{"code": " " + code.Code + "\n"}); page.State != "member" || page.Server != "Home Mac" ||
		page.IP != "10.94.0.3" || page.Port != port || !page.Answers {
		t.Fatalf("join: %+v", page)
	}
	var page fields
	eventually(t, 5*time.Second, func() error {
		page = home.do("page", nil)
		if page.LastCode.Joined == nil || *page.LastCode.Joined != "Laptop" || page.row("Laptop") != "connected" || page.row("Office PC") != "connected" {
			return fmt.Errorf("%+v", page)
		}
		return nil
	})
	homeID, officeID, laptopID := "", page.deviceID("Office PC"), page.deviceID("Laptop")

	// The code works once.
	third := startComputer(t, "Third", outside)
	expect(t, third.json("join", map[string]any{"code": code.Code}), `{"refused":"CODE_USED"}`)
	// An expired code is refused by the joining computer itself.
	expired, err := codes.ParseJoinCode(home.do("addComputer", nil).Code)
	if err != nil {
		t.Fatal(err)
	}
	expired.Expires = time.Now().Add(-time.Minute)
	text, err := expired.Encode()
	if err != nil {
		t.Fatal(err)
	}
	expect(t, third.json("join", map[string]any{"code": text}), `{"refused":"CODE_EXPIRED"}`)
	expect(t, home.json("join", map[string]any{"code": code.Code}), `{"refused":"CODE_OWN"}`)
	expect(t, home.json("start", nil), `{"refused":"ALREADY_SET_UP"}`)
	expect(t, laptop.json("start", nil), `{"refused":"ALREADY_SET_UP"}`)
	expect(t, laptop.json("addComputer", nil), `{"refused":"NOT_SERVER"}`)
	expect(t, home.json("leave", nil), `{"refused":"NOT_MEMBER"}`)

	// Each computer's node learns who calls it, by the device's id.
	var self struct{ Machine struct{ ID string } }
	if err := json.Unmarshal([]byte(home.json("status", nil)), &self); err != nil {
		t.Fatal(err)
	}
	homeID = self.Machine.ID
	laptop.reaches("10.94.0.1", "Home Mac sees "+laptopID+" 10.94.0.3", 5*time.Second)
	office.reaches("10.94.0.3", "Laptop sees "+officeID+" 10.94.0.2", 8*time.Second)
	home.reaches("10.94.0.3", "Laptop sees "+homeID+" 10.94.0.1", 5*time.Second)

	expect(t, home.json("machines", nil), fmt.Sprintf(`[{"name":"Office PC","ip":"10.94.0.2","id":%q,"account":null,"sharedBy":null,"online":true},{"name":"Laptop","ip":"10.94.0.3","id":%q,"account":null,"sharedBy":null,"online":true}]`, officeID, laptopID))
	eventually(t, 5*time.Second, func() error {
		want := fmt.Sprintf(`[{"name":"Home Mac","ip":"10.94.0.1","id":%q,"account":null,"sharedBy":null,"online":true},{"name":"Office PC","ip":"10.94.0.2","id":%q,"account":null,"sharedBy":null,"online":true}]`, homeID, officeID)
		if got := laptop.json("machines", nil); got != want {
			return fmt.Errorf("%s", got)
		}
		return nil
	})
	expect(t, home.json("status", nil), fmt.Sprintf(`{"state":"joined","message":"","machine":{"name":"Home Mac","ip":"10.94.0.1","id":%q,"account":null},"range":"10.94.0.0/24","server":{"name":"Home Mac","here":true,"port":%d,"devices":["Office PC","Laptop"]},"problem":null}`, homeID, port))
	expect(t, laptop.json("status", nil), fmt.Sprintf(`{"state":"joined","message":"","machine":{"name":"Laptop","ip":"10.94.0.3","id":%q,"account":null},"range":"10.94.0.0/24","server":{"name":"Home Mac","here":false,"port":%d},"problem":null}`, laptopID, port))
	expect(t, laptop.json("page", nil), fmt.Sprintf(`{"state":"member","server":"Home Mac","port":%d,"ip":"10.94.0.3","answers":true}`, port))

	// The page is reported as changed when it changes, and only then: connected computers' pings are not a change.
	eventually(t, 3*time.Second, func() error {
		if home.changes() == 0 || laptop.changes() == 0 {
			return fmt.Errorf("no change was reported")
		}
		return nil
	})
	time.Sleep(1500 * time.Millisecond)
	quiet := home.changes()
	time.Sleep(4 * time.Second)
	if now := home.changes(); now != quiet {
		t.Fatalf("%d changes while nothing changed", now-quiet)
	}

	// A new code for a computer keeps its row; the same server gets the same key.
	renew := home.do("addComputer", map[string]any{"device": laptopID})
	if page := laptop.do("join", map[string]any{"code": renew.Code}); page.State != "member" || page.IP != "10.94.0.3" {
		t.Fatalf("renewed: %+v", page)
	}
	if page := home.do("page", nil); len(page.Devices) != 2 || page.deviceID("Laptop") != laptopID {
		t.Fatalf("the row stays: %+v", page.Devices)
	}
	// An ordinary new code, too: the computer keeps the key it has for this server.
	if page := laptop.do("join", map[string]any{"code": home.do("addComputer", nil).Code}); page.IP != "10.94.0.3" {
		t.Fatalf("%+v", page)
	}
	if page := home.do("page", nil); len(page.Devices) != 2 {
		t.Fatalf("no second row: %+v", page.Devices)
	}
	expect(t, home.json("addComputer", map[string]any{"device": "dev_none"}), `{"refused":"NO_DEVICE"}`)

	// Leaving forgets the VPN; the server keeps the row until it is removed.
	expect(t, laptop.json("leave", nil), `{"state":"new","canStart":true}`)
	eventually(t, 5*time.Second, func() error {
		if state := home.do("page", nil).row("Laptop"); state != "away" {
			return fmt.Errorf("%s", state)
		}
		return nil
	})
	if page := home.do("remove", map[string]any{"device": laptopID}); page.row("Laptop") != "(none)" {
		t.Fatalf("%+v", page.Devices)
	}
	expect(t, home.json("remove", map[string]any{"device": laptopID}), `{"refused":"NO_DEVICE"}`)
}

func TestTheSameComputerMayAskAgain(t *testing.T) {
	home, _ := startServerAt(t, outsideAt("203.0.113.7"))
	code := home.do("addComputer", nil)
	parsed, err := codes.ParseJoinCode(code.Code)
	if err != nil {
		t.Fatal(err)
	}
	through := once(t, code.Code)
	key, _ := wgkey.NewPrivate()
	other, _ := wgkey.NewPrivate()
	ask := func(join link.Join) link.Message {
		t.Helper()
		connection, err := dial(through, "10.94.0.1:8001", 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		speaking := link.New(connection)
		if err := speaking.Send(join); err != nil {
			t.Fatal(err)
		}
		answer, err := speaking.Receive(5 * time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return answer
	}
	first := ask(link.Join{PublicKey: key.Public(), Name: "Laptop\n\x00"})
	joined, ok := first.(link.Joined)
	if !ok || joined.IP.String() != "10.94.0.2" || !parsed.IP.IsValid() {
		t.Fatalf("%+v", first)
	}
	if again := ask(link.Join{PublicKey: key.Public(), Name: "Laptop"}); again != first {
		t.Fatalf("the answer got lost, it asks again: %+v", again)
	}
	if refused, ok := ask(link.Join{PublicKey: other.Public(), Name: "Intruder"}).(link.Refused); !ok || refused.Code != "used" {
		t.Fatalf("another key: %+v", refused)
	}
	if page := home.do("page", nil); len(page.Devices) != 1 || page.Devices[0].Name != "Laptop" || page.Devices[0].State != "new" {
		t.Fatalf("one row, its name without control characters: %+v", page.Devices)
	}
	// A join code's address has no session: hello is only for computers that joined.
	connection, err := dial(through, "10.94.0.1:8001", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	speaking := link.New(connection)
	_ = speaking.Send(link.Hello{})
	if answer, err := speaking.Receive(2 * time.Second); err == nil {
		t.Fatalf("%+v", answer)
	}
}

func TestPhonesAndFiles(t *testing.T) {
	outside := outsideAt("203.0.113.7")
	home, port := startServerAt(t, outside)
	laptop := startComputer(t, "Laptop", outside)
	joins(t, home, laptop)

	added := home.do("addPhone", nil)
	if !strings.Contains(added.config(), fmt.Sprintf("Endpoint = 127.0.0.1:%d\nAllowedIPs = 10.94.0.0/24\nPersistentKeepalive = 25\n", port)) {
		t.Fatal("the code names another endpoint")
	}
	// A phone that never connected is not listed for the node, and is new on the page.
	expect(t, home.json("phones", nil), `[]`)
	if page := home.do("page", nil); page.row("Phone") != "new" {
		t.Fatalf("%+v", page.Devices)
	}
	// The next new phone takes its place, with a new key.
	again := home.do("addPhone", nil)
	if page := home.do("page", nil); again.Device == added.Device || page.deviceID("Phone") != again.Device || len(page.Devices) != 2 {
		t.Fatalf("%s %s %+v", added.Device, again.Device, page.Devices)
	}
	if outdated := startPhone(t, added.config()); outdated != nil {
		if body, err := outdated.get("10.94.0.1", time.Second); err == nil {
			t.Fatalf("the replaced code still works: %q", body)
		}
		outdated.tunnel.Close()
	}

	pocket := startPhone(t, again.config())
	want := "Home Mac sees " + again.Device + " " + pocket.ip.String()
	eventually(t, 8*time.Second, func() error {
		body, err := pocket.get("10.94.0.1", time.Second)
		if err == nil && body != want {
			err = fmt.Errorf("%q", body)
		}
		return err
	})
	// The other computer learns of the phone and names it as the server does.
	eventually(t, 5*time.Second, func() error {
		body, err := pocket.get("10.94.0.2", time.Second)
		if err == nil && body != "Laptop sees "+again.Device+" 10.94.0.3" {
			err = fmt.Errorf("%q", body)
		}
		return err
	})
	eventually(t, 5*time.Second, func() error {
		if got := home.json("phones", nil); got != fmt.Sprintf(`[{"device":%q,"name":"Phone","state":"connected"}]`, again.Device) {
			return fmt.Errorf("%s", got)
		}
		return nil
	})
	home.do("namePhone", map[string]any{"device": again.Device, "name": "Pixel 9"})
	if page := home.do("page", nil); page.row("Pixel 9") != "connected" {
		t.Fatalf("%+v", page.Devices)
	}

	file := home.do("makeFile", map[string]any{"name": "Work laptop"})
	if file.FileName != "Home-Mac.conf" {
		t.Fatal(file.FileName)
	}
	work := startPhone(t, file.Content)
	eventually(t, 8*time.Second, func() error { _, err := work.get("10.94.0.1", time.Second); return err })
	expect(t, home.json("makeFile", map[string]any{}), `{"refused":"NAME_MISSING"}`)
	expect(t, home.json("makeFile", map[string]any{"device": again.Device}), `{"refused":"NO_DEVICE"}`)
	expect(t, home.json("addPhone", map[string]any{"device": added.Device}), `{"refused":"NO_DEVICE"}`)

	// No private key of a phone or file is kept, and the file is the owner's alone.
	saved, err := os.ReadFile(filepath.Join(home.dir, "network.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, config := range []string{again.config(), file.Content} {
		private, _, _ := strings.Cut(strings.SplitAfter(config, "PrivateKey = ")[1], "\n")
		if strings.Contains(string(saved), private) {
			t.Fatal("a private key was saved")
		}
	}
	if info, _ := os.Stat(filepath.Join(home.dir, "network.json")); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("%v", info.Mode())
	}

	// A device that takes a phone's address without its key gets nothing.
	forger, _ := wgkey.NewPrivate()
	forged := strings.Replace(again.config(), strings.Split(strings.SplitAfter(again.config(), "PrivateKey = ")[1], "\n")[0], forger.Base64(), 1)
	if body, err := startPhone(t, forged).get("10.94.0.1", time.Second); err == nil {
		t.Fatalf("%q", body)
	}

	// Removed: cut off at once, and gone.
	if page := home.do("remove", map[string]any{"device": again.Device}); page.row("Pixel 9") != "(none)" {
		t.Fatalf("%+v", page.Devices)
	}
	if body, err := pocket.get("10.94.0.1", time.Second); err == nil {
		t.Fatalf("a removed phone still gets %q", body)
	}
	// A new phone takes the freed place; a connected one is not taken over.
	next := home.do("addPhone", nil)
	if next.Device == again.Device {
		t.Fatal("a new device")
	}
}

func TestANewPort(t *testing.T) {
	outside := outsideAt("203.0.113.7")
	home, port := startServerAt(t, outside)
	laptop := startComputer(t, "Laptop", outside)
	joins(t, home, laptop)
	added := home.do("addPhone", nil)
	pocket := startPhone(t, added.config())
	eventually(t, 8*time.Second, func() error { _, err := pocket.get("10.94.0.1", time.Second); return err })

	next := freePort(t)
	page := home.do("setAddress", map[string]any{"address": "127.0.0.1", "port": next, "domainUpdate": nil})
	if page.Port != next || page.row("Laptop") != "moving" || page.row("Phone") != "old" || page.problem() != "" {
		t.Fatalf("right after: %+v", page)
	}
	started := time.Now()
	eventually(t, 20*time.Second, func() error {
		if state := home.do("page", nil).row("Laptop"); state != "connected" {
			return fmt.Errorf("%s", state)
		}
		_, err := laptop.relayed("10.94.0.1", time.Second)
		return err
	})
	t.Logf("the connected computer was back after %s", time.Since(started))
	if member := laptop.do("page", nil); member.Port != next || !member.Answers {
		t.Fatalf("%+v", member)
	}
	if body, err := pocket.get("10.94.0.1", time.Second); err == nil {
		t.Fatalf("the phone still uses the old port %d and got %q", port, body)
	}
	// A new code for that phone brings it back with the same row.
	renewed := home.do("addPhone", map[string]any{"device": added.Device})
	if renewed.Device != added.Device {
		t.Fatal("the same device")
	}
	// Until the phone has read the new code, it still has the old one.
	if state := home.do("page", nil).row("Phone"); state != "old" {
		t.Fatalf("before the new code is used: %s", state)
	}
	expect(t, home.json("phones", nil), fmt.Sprintf(`[{"device":%q,"name":"Phone","state":"old"}]`, added.Device))
	pocket.tunnel.Close()
	back := startPhone(t, renewed.config())
	eventually(t, 8*time.Second, func() error { _, err := back.get("10.94.0.1", time.Second); return err })
	eventually(t, 5*time.Second, func() error {
		if state := home.do("page", nil).row("Phone"); state != "connected" {
			return fmt.Errorf("%s", state)
		}
		return nil
	})
}

func TestATakenPort(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	taken := socket.LocalAddr().(*net.UDPAddr).Port
	outside := outsideAt("203.0.113.7")
	home := startComputer(t, "Home Mac", outside)
	page := home.do("start", map[string]any{"port": taken, "address": "127.0.0.1"})
	if page.State != "server" || page.problem() != "portInUse" || page.Port != taken {
		t.Fatalf("%+v", page)
	}
	if status := home.json("status", nil); !strings.Contains(status, `"state":"unreachable","message":"","machine":null`) || !strings.Contains(status, `"problem":"portInUse"`) {
		t.Fatal(status)
	}
	if page := home.do("retry", nil); page.problem() != "portInUse" {
		t.Fatalf("still taken: %+v", page)
	}
	socket.Close()
	if page := home.do("retry", nil); page.problem() != "" {
		t.Fatalf("freed: %+v", page)
	}

	// Another port that is taken: saved and said, and the computers are not sent there.
	laptop := startComputer(t, "Laptop", outside)
	joins(t, home, laptop)
	second, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	busy := second.LocalAddr().(*net.UDPAddr).Port
	if page := home.do("setAddress", map[string]any{"address": "127.0.0.1", "port": busy}); page.problem() != "portInUse" || page.Port != busy {
		t.Fatalf("%+v", page)
	}
	if member := laptop.do("page", nil); member.Port != taken {
		t.Fatalf("the computer keeps the old port: %+v", member)
	}
	if page := home.do("setAddress", map[string]any{"address": "127.0.0.1", "port": taken}); page.problem() != "" {
		t.Fatalf("back: %+v", page)
	}
	laptop.reaches("10.94.0.1", "Home Mac sees "+home.do("page", nil).deviceID("Laptop")+" 10.94.0.2", 25*time.Second)
}

func TestARestartOfEitherSide(t *testing.T) {
	outside := outsideAt("203.0.113.7")
	home, _ := startServerAt(t, outside)
	laptop := startComputer(t, "Laptop", outside)
	joins(t, home, laptop)
	laptopID := home.do("page", nil).deviceID("Laptop")
	seen := "Home Mac sees " + laptopID + " 10.94.0.2"

	home.stop()
	eventually(t, 15*time.Second, func() error {
		page := laptop.do("page", nil)
		if page.Answers {
			return fmt.Errorf("still answering")
		}
		return nil
	})
	if status := laptop.json("status", nil); !strings.Contains(status, `"state":"unreachable"`) || !strings.Contains(status, `"problem":"noAnswer"`) {
		t.Fatal(status)
	}
	home.running = startProgram(t, testConfig(t, home.dir, home.node.socket, outside))
	started := time.Now()
	laptop.reaches("10.94.0.1", seen, 25*time.Second)
	t.Logf("the computer was back %s after the server", time.Since(started))

	laptop.stop()
	laptop.running = startProgram(t, testConfig(t, laptop.dir, laptop.node.socket, outside))
	laptop.reaches("10.94.0.1", seen, 15*time.Second)
}

func TestTheProgramDoesNotContainTheOtherNetwork(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "../../cmd/autobyteus-vpn").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, imported := range strings.Fields(string(out)) {
		if strings.HasPrefix(imported, "tailscale.com/") || strings.HasSuffix(imported, "/internal/membership") {
			t.Fatalf("the VPN program imports %s", imported)
		}
	}
}
