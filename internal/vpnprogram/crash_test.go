package vpnprogram

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func readFile(t testing.TB, path string) []byte {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

const helperSetting = "AUTOBYTEUS_VPN_TEST_PROGRAM"

// TestMain also serves as the program in a process of its own, which a test can kill.
func TestMain(m *testing.M) {
	if setting := os.Getenv(helperSetting); setting != "" {
		dir, socket, _ := strings.Cut(setting, "|")
		config := testConfig(nil, dir, socket, outsideAt("203.0.113.7"))
		config.Logf = log.New(os.Stderr, "server: ", log.Lmicroseconds).Printf
		if err := Run(context.Background(), config, os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type process struct {
	*running
	command *exec.Cmd
}

func startProcess(t *testing.T, dir, socket string) *process {
	t.Helper()
	command := exec.Command(os.Args[0])
	command.Env = append(os.Environ(), helperSetting+"="+dir+"|"+socket)
	in, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	p := &process{running: speak(t, in, out), command: command}
	t.Cleanup(p.kill)
	return p
}

// kill ends the process as a power cut does: nothing is said and nothing more is saved.
func (p *process) kill() {
	_ = p.command.Process.Kill()
	_, _ = p.command.Process.Wait()
}

// AC-005: after the server comes back from a crash, joined computers and plain WireGuard devices that only wait reach
// it again within seconds. 20 rounds.
func TestDevicesComeBackAfterTheServerCrashes(t *testing.T) {
	if testing.Short() {
		t.Skip("kills the server 20 times")
	}
	dir := t.TempDir()
	homeNode := startNode(t, "Home Mac")
	server := startProcess(t, dir, homeNode.socket)
	server.do("localHost", map[string]any{"name": "Home Mac"})
	server.do("start", map[string]any{"port": freePort(t), "address": "127.0.0.1"})

	laptop := startComputer(t, "Laptop", outsideAt("203.0.113.7"))
	if page := laptop.do("join", map[string]any{"code": server.do("addComputer", nil).Code}); page.State != "member" {
		t.Fatalf("%+v", page)
	}
	added := server.do("addPhone", nil)
	pocket := startPhone(t, added.config())
	phoneSees := "Home Mac sees " + added.Device + " " + pocket.ip.String()
	phoneReaches := func() error {
		body, err := pocket.get("10.94.0.1", time.Second)
		if err == nil && body != phoneSees {
			err = fmt.Errorf("%q", body)
		}
		return err
	}
	eventually(t, 8*time.Second, phoneReaches)
	laptopSees := "Home Mac sees " + server.do("page", nil).deviceID("Laptop") + " 10.94.0.2"
	laptop.reaches("10.94.0.1", laptopSees, 5*time.Second)
	// The server writes where each device is once a second.
	eventually(t, 5*time.Second, func() error {
		if saved := string(readFile(t, dir+"/network.json")); strings.Count(saved, `"lastEndpoint": "127.0.0.1:`) != 2 {
			return fmt.Errorf("%s", saved)
		}
		return nil
	})

	var slowestComputer, slowestPhone time.Duration
	for round := 1; round <= 20; round++ {
		server.kill()
		server = startProcess(t, dir, homeNode.socket)
		back := time.Now()
		eventually(t, 15*time.Second, phoneReaches)
		slowestPhone = max(slowestPhone, time.Since(back))
		laptop.reaches("10.94.0.1", laptopSees, 15*time.Second)
		slowestComputer = max(slowestComputer, time.Since(back))
	}
	t.Logf("20 crashes: a plain device was back after at most %s, a joined computer after at most %s", slowestPhone, slowestComputer)
}
