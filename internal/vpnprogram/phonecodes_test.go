package vpnprogram

// A phone's code: how long it waits, when the phone it was made for leaves the list again, and what phones are called
// (data contract K1 and K2, AC-007).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
)

// phoneRows is the page's devices as "name:state", in the page's order.
func phoneRows(home *computer) string {
	var rows []string
	for _, device := range home.do("page", nil).Devices {
		rows = append(rows, device.Name+":"+device.State)
	}
	return strings.Join(rows, ",")
}

func untilRows(t *testing.T, home *computer, want string) {
	t.Helper()
	eventually(t, 10*time.Second, func() error {
		if got := phoneRows(home); got != want {
			return fmt.Errorf("%q, not %q", got, want)
		}
		return nil
	})
}

// scans is a phone that reads a code and gets onto the VPN.
func scans(t *testing.T, code fields) *phone {
	t.Helper()
	pocket := startPhone(t, code.config())
	eventually(t, 8*time.Second, func() error { _, err := pocket.get("10.94.0.1", time.Second); return err })
	return pocket
}

func TestACodeThatNobodyUsesLeavesNoPhone(t *testing.T) {
	var passed atomic.Int64
	home, _ := startServerAt(t, outsideAt("203.0.113.7"), func(c *Config) {
		c.Now = func() time.Time { return time.Now().Add(time.Duration(passed.Load())) }
	})

	// Replaced: three codes, none used, leave one phone.
	home.do("addPhone", nil)
	home.do("addPhone", nil)
	third := home.do("addPhone", nil)
	if until := time.Until(third.ExpiresAt); until < 29*time.Minute || until > 30*time.Minute {
		t.Fatalf("the code waits %s", until)
	}
	if got := phoneRows(home); got != "Phone:new" {
		t.Fatal(got)
	}
	scans(t, third)
	untilRows(t, home, "Phone:connected")

	// Ended: the code is refused, and its phone is gone. The one that connected stays.
	unused := home.do("addPhone", nil)
	if got := phoneRows(home); got != "Phone:connected,Phone (2):new" {
		t.Fatal(got)
	}
	passed.Store(int64(31 * time.Minute))
	eventually(t, 5*time.Second, func() error {
		if rows := home.do("page", nil).Devices; len(rows) != 1 || rows[0].ID != third.Device {
			return fmt.Errorf("%+v", rows)
		}
		return nil
	})
	passed.Store(0)
	if body, err := startPhone(t, unused.config()).get("10.94.0.1", 2*time.Second); err == nil {
		t.Fatalf("a code that ended still works: %q", body)
	}

	// An old port: an unused code can no longer connect its phone.
	home.do("addPhone", nil)
	home.do("setAddress", map[string]any{"address": "127.0.0.1", "port": freePort(t), "domainUpdate": nil})
	eventually(t, 5*time.Second, func() error {
		if rows := home.do("page", nil).Devices; len(rows) != 1 || rows[0].ID != third.Device || rows[0].State != "old" {
			return fmt.Errorf("%+v", rows)
		}
		return nil
	})
}

func TestTwoPhonesNeverHaveOneName(t *testing.T) {
	home, _ := startServerAt(t, outsideAt("203.0.113.7"))
	first := home.do("addPhone", nil)
	scans(t, first)
	second := home.do("addPhone", nil)
	scans(t, second)
	untilRows(t, home, "Phone:connected,Phone (2):connected")

	// Both say they are a Pixel 9, and one says it again.
	for _, id := range []string{first.Device, second.Device, second.Device} {
		home.do("namePhone", map[string]any{"device": id, "name": "Pixel 9"})
	}
	if got := phoneRows(home); got != "Pixel 9:connected,Pixel 9 (2):connected" {
		t.Fatal(got)
	}
}

// A file saved by 0.1.0: it has no codeUntil, two phones may have one name, and an unused phone stayed in it.
func TestAFileOfTheFirstVersion(t *testing.T) {
	outside := outsideAt("203.0.113.7")
	home, _ := startServerAt(t, outside)
	first := home.do("addPhone", nil)
	scans(t, first)
	second := home.do("addPhone", nil)
	scans(t, second)
	home.do("addPhone", nil)
	home.stop()

	path := filepath.Join(home.dir, state.FileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	for _, each := range saved["devices"].([]any) {
		device := each.(map[string]any)
		delete(device, "codeUntil")
		device["name"] = "Phone"
	}
	if raw, err = json.Marshal(saved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	home.running = startProgram(t, testConfig(t, home.dir, home.node.socket, outside))
	// The phones that connected are up to date and have two names; the one that never did is dropped.
	eventually(t, 10*time.Second, func() error {
		rows := home.do("page", nil).Devices
		if len(rows) != 2 || rows[0].ID != first.Device || rows[0].Name != "Phone" || rows[1].ID != second.Device || rows[1].Name != "Phone (2)" {
			return fmt.Errorf("%+v", rows)
		}
		if rows[0].State == "old" || rows[1].State == "old" {
			return fmt.Errorf("%+v", rows)
		}
		return nil
	})
}
