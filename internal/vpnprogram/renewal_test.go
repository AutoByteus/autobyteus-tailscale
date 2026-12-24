package vpnprogram

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// savedKeys is each device and its key, as the server's file has them.
func savedKeys(t *testing.T, server *computer) string {
	t.Helper()
	var saved struct {
		Devices []struct{ Name, IP, PublicKey string }
	}
	if err := json.Unmarshal(readFile(t, server.dir+"/network.json"), &saved); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%+v", saved.Devices)
}

// Two computers need new codes and the codes are pasted the wrong way round: each is refused by the name of the computer
// it is for, nothing changes, and both codes still work where they belong.
func TestACodeMadeForAnotherComputerIsRefused(t *testing.T) {
	outside := outsideAt("203.0.113.7")
	home, _ := startServerAt(t, outside)
	desktop := startComputer(t, "Desktop", outside)
	laptop := startComputer(t, "Laptop", outside)
	joins(t, home, desktop)
	joins(t, home, laptop)
	page := home.do("page", nil)
	forDesktop := home.do("addComputer", map[string]any{"device": page.deviceID("Desktop")}).Code
	forLaptop := home.do("addComputer", map[string]any{"device": page.deviceID("Laptop")}).Code
	before := savedKeys(t, home)

	expect(t, desktop.json("join", map[string]any{"code": forLaptop}), `{"refused":"CODE_OTHER","name":"Laptop"}`)
	expect(t, laptop.json("join", map[string]any{"code": forDesktop}), `{"refused":"CODE_OTHER","name":"Desktop"}`)
	if after := savedKeys(t, home); after != before {
		t.Fatalf("%s\nbecame\n%s", before, after)
	}

	// Also after a restart of the server both are on the VPN as they were.
	home.stop()
	home.running = startProgram(t, testConfig(t, home.dir, home.node.socket, outside))
	desktop.reaches("10.94.0.1", "Home Mac sees "+page.deviceID("Desktop")+" 10.94.0.2", 30*time.Second)
	laptop.reaches("10.94.0.1", "Home Mac sees "+page.deviceID("Laptop")+" 10.94.0.3", 30*time.Second)

	// The restart ended the codes; new ones work, each on its own computer.
	for _, each := range []struct {
		on   *computer
		name string
	}{{desktop, "Desktop"}, {laptop, "Laptop"}} {
		code := home.do("addComputer", map[string]any{"device": page.deviceID(each.name)}).Code
		if joined := each.on.do("join", map[string]any{"code": code}); joined.State != "member" || !joined.Answers {
			t.Fatalf("%s: %+v", each.name, joined)
		}
	}
	if after := home.do("page", nil); len(after.Devices) != 2 {
		t.Fatalf("%+v", after.Devices)
	}
}

// A refused code is not used up: it works on the computer it is for, and a computer the server does not know may take
// the row, as when that computer was set up again.
func TestARefusedCodeStaysForItsComputer(t *testing.T) {
	outside := outsideAt("203.0.113.7")
	home, _ := startServerAt(t, outside)
	desktop := startComputer(t, "Desktop", outside)
	laptop := startComputer(t, "Laptop", outside)
	joins(t, home, desktop)
	joins(t, home, laptop)
	page := home.do("page", nil)
	forLaptop := home.do("addComputer", map[string]any{"device": page.deviceID("Laptop")}).Code
	expect(t, desktop.json("join", map[string]any{"code": forLaptop}), `{"refused":"CODE_OTHER","name":"Laptop"}`)
	if joined := laptop.do("join", map[string]any{"code": forLaptop}); joined.State != "member" || !joined.Answers {
		t.Fatalf("%+v", joined)
	}

	again := startComputer(t, "Laptop again", outside)
	code := home.do("addComputer", map[string]any{"device": page.deviceID("Laptop")}).Code
	if joined := again.do("join", map[string]any{"code": code}); joined.State != "member" || !joined.Answers {
		t.Fatalf("%+v", joined)
	}
	if after := home.do("page", nil); len(after.Devices) != 2 || after.deviceID("Laptop") != page.deviceID("Laptop") {
		t.Fatalf("%+v", after.Devices)
	}
}
