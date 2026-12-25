package vpnprogram

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/tunnel"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/tunnel/tunneltest"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

// node is a stand-in AutoByteus node: it takes what the program hands over at its caller socket and answers HTTP,
// saying who the program said the caller is.
type node struct {
	socket string
}

func startNode(t *testing.T, name string) *node {
	t.Helper()
	path, listener := listenCaller(t)
	n := &node{socket: path}
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				reader := bufio.NewReader(connection)
				preamble, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				var caller struct{ Machine, IP string }
				if json.Unmarshal([]byte(strings.TrimPrefix(preamble, "AUTOBYTEUS-CALLER ")), &caller) != nil {
					return
				}
				if _, err := http.ReadRequest(reader); err != nil {
					return
				}
				body := fmt.Sprintf("%s sees %s %s", name, caller.Machine, caller.IP)
				fmt.Fprintf(connection, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}()
		}
	}()
	return n
}

// surroundings are what a test gives the program in place of the outside world.
type surroundings struct {
	mu     sync.Mutex
	public netip.Addr
	failed bool
	asked  int
	held   chan struct{}
}

// lookups is how often the program has asked for the public address.
func (s *surroundings) lookups() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asked
}

// hold makes the lookups asked from now on wait until release is called. Their answer is the address set when they are
// asked.
func (s *surroundings) hold() (release func()) {
	held := make(chan struct{})
	s.mu.Lock()
	defer s.mu.Unlock()
	s.held = held
	return func() {
		s.mu.Lock()
		s.held = nil
		s.mu.Unlock()
		close(held)
	}
}

func (s *surroundings) set(public string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failed = public == ""
	if public != "" {
		s.public = netip.MustParseAddr(public)
	}
}

func (s *surroundings) lookup(ctx context.Context) (netip.Addr, error) {
	s.mu.Lock()
	s.asked++
	public, failed, held := s.public, s.failed, s.held
	s.mu.Unlock()
	if held != nil {
		select {
		case <-held:
		case <-ctx.Done():
			return netip.Addr{}, ctx.Err()
		}
	}
	if failed || !public.IsValid() {
		return netip.Addr{}, fmt.Errorf("no service")
	}
	return public, nil
}

func testConfig(t testing.TB, dir, socket string, outside *surroundings) Config {
	logf := func(string, ...any) {}
	if t != nil {
		logf = t.Logf
	}
	return Config{StateDir: dir, CallerSocket: socket, Version: "test", Logf: logf, NewBind: tunneltest.NewBind,
		Lookup:  outside.lookup,
		Resolve: func(context.Context, string) (netip.Addr, error) { return netip.MustParseAddr("127.0.0.1"), nil },
		// The computer's real interfaces must not decide a test.
		OwnAddresses: func() []netip.Addr { return nil },
		// A phone's code is "drawn" as its text, so that a test can use it as a phone's camera would.
		DrawQR: func(text string) ([]string, error) { return []string{text}, nil }}
}

// running is one program, spoken to as its server part does.
type running struct {
	t       testing.TB
	in      io.WriteCloser
	mu      sync.Mutex
	next    int
	waiting map[string]chan reply
	events  int
	ended   chan error
	stopped bool
}

type reply struct {
	ID     string          `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Event  string          `json:"event"`
	Error  *struct {
		Code, Message string
	} `json:"error"`
}

// speak reads the program's lines and lets the test ask it things.
func speak(t testing.TB, in io.WriteCloser, out io.Reader) *running {
	r := &running{t: t, in: in, waiting: map[string]chan reply{}, ended: make(chan error, 1)}
	ready := make(chan struct{})
	go func() {
		scanner := bufio.NewScanner(out)
		scanner.Buffer(make([]byte, 64*1024), 1<<20)
		for scanner.Scan() {
			var line reply
			if json.Unmarshal(scanner.Bytes(), &line) != nil {
				continue // a test helper process prints its own lines too
			}
			switch line.Event {
			case "ready":
				close(ready)
				continue
			case "changed":
				r.mu.Lock()
				r.events++
				r.mu.Unlock()
				continue
			}
			r.mu.Lock()
			waiting := r.waiting[line.ID]
			delete(r.waiting, line.ID)
			r.mu.Unlock()
			if waiting != nil {
				waiting <- line
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(15 * time.Second):
		t.Fatal("the program did not get ready")
	}
	return r
}

func startProgram(t *testing.T, config Config) *running {
	t.Helper()
	stdin, in := io.Pipe()
	out, stdout := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() {
		err := Run(ctx, config, stdin, stdout)
		stdout.Close()
		ended <- err
	}()
	r := speak(t, in, out)
	r.ended = ended
	t.Cleanup(func() {
		r.stop()
		cancel()
	})
	return r
}

// changes is how often the program has reported that the page changed.
func (r *running) changes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.events
}

// stop closes stdin, as the server part does, and waits for the program to end.
func (r *running) stop() {
	if r.stopped {
		return
	}
	r.stopped = true
	r.in.Close()
	select {
	case <-r.ended:
	case <-time.After(20 * time.Second):
		r.t.Error("the program did not end")
	}
}

func (r *running) call(action string, input any) reply {
	r.t.Helper()
	r.mu.Lock()
	r.next++
	id := fmt.Sprint(r.next)
	waiting := make(chan reply, 1)
	r.waiting[id] = waiting
	r.mu.Unlock()
	line, err := json.Marshal(map[string]any{"id": id, "action": action, "input": input})
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.in.Write(append(line, '\n')); err != nil {
		r.t.Fatal(err)
	}
	select {
	case answer := <-waiting:
		return answer
	case <-time.After(40 * time.Second):
		r.t.Fatalf("%s: no answer", action)
		return reply{}
	}
}

// fields is what the tests read of an answer.
type fields struct {
	Refused, State, Server, IP, Address, AddressKind, Placement, Code, ID, Content, FileName, Device string
	QR                                                                                               []string
	Port                                                                                             int
	Problem                                                                                          *string
	Answers, PortProven, OnMac                                                                       bool
	ExpiresAt                                                                                        time.Time
	Devices                                                                                          []struct {
		ID, Kind, Name, State string
		LastSeenAt            *time.Time
	}
	LastCode *struct {
		ID     string
		Joined *string
	}
	DomainUpdate *struct{ Provider, UpdateAddress, User, Password string }
}

// do calls an action that must answer; a refusal is in Refused.
func (r *running) do(action string, input any) fields {
	r.t.Helper()
	answer := r.call(action, input)
	if !answer.OK {
		r.t.Fatalf("%s: %+v", action, answer.Error)
	}
	var out fields
	raw := answer.Result
	// The role status names its server as an object, the member's page as a text.
	if err := json.Unmarshal(raw, &out); err != nil {
		r.t.Fatalf("%s: %s: %v", action, raw, err)
	}
	return out
}

func (r *running) json(action string, input any) string {
	r.t.Helper()
	answer := r.call(action, input)
	if !answer.OK {
		r.t.Fatalf("%s: %+v", action, answer.Error)
	}
	return string(answer.Result)
}

// config is what a phone reads from its code: testConfig draws a code as its text.
func (f fields) config() string {
	if len(f.QR) != 1 {
		return ""
	}
	return f.QR[0]
}

func (f fields) problem() string {
	if f.Problem == nil {
		return ""
	}
	return *f.Problem
}

// row is a device's state by its name.
func (f fields) row(name string) string {
	for _, device := range f.Devices {
		if device.Name == name {
			return device.State
		}
	}
	return "(none)"
}

func (f fields) deviceID(name string) string {
	for _, device := range f.Devices {
		if device.Name == name {
			return device.ID
		}
	}
	return ""
}

// relayed asks a machine of the VPN for a page through the program's relay, as the node and the desktop do.
func (r *running) relayed(to string, wait time.Duration) (string, error) {
	r.t.Helper()
	var through struct {
		Port       int
		Credential string
	}
	if err := json.Unmarshal([]byte(r.json("relay", nil)), &through); err != nil {
		r.t.Fatal(err)
	}
	proxy := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", through.Port), User: url.UserPassword("autobyteus", through.Credential)}
	client := &http.Client{Timeout: wait, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	response, err := client.Get("http://" + to + ":8000/")
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 {
		return "", fmt.Errorf("%d %s %v", response.StatusCode, body, err)
	}
	return string(body), nil
}

// reaches waits until a machine answers through the relay.
func (r *running) reaches(to, want string, within time.Duration) {
	r.t.Helper()
	eventually(r.t, within, func() error {
		body, err := r.relayed(to, time.Second)
		if err == nil && body != want {
			err = fmt.Errorf("%q, not %q", body, want)
		}
		return err
	})
}

func eventually(t testing.TB, within time.Duration, check func() error) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after %s: %v", within, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// phone is a WireGuard app: an interface made from the configuration text alone.
type phone struct {
	tunnel *tunnel.Tunnel
	ip     netip.Addr
}

func startPhone(t *testing.T, config string) *phone {
	t.Helper()
	value := func(name string) string {
		for _, line := range strings.Split(config, "\n") {
			if rest, found := strings.CutPrefix(line, name+" = "); found {
				return rest
			}
		}
		t.Fatalf("the configuration has no %s", name)
		return ""
	}
	key := func(name string) wgkey.Key {
		var k wgkey.Key
		if _, err := base64.StdEncoding.Decode(k[:], []byte(value(name))); err != nil {
			t.Fatal(err)
		}
		return k
	}
	address := netip.MustParsePrefix(value("Address")).Addr()
	opened, err := tunnel.Open(tunnel.Config{PrivateKey: key("PrivateKey"), Address: address, NewBind: tunneltest.NewBind, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(opened.Close)
	if err := opened.SetPeer(tunnel.Peer{Key: key("PublicKey"), Allowed: netip.MustParsePrefix(value("AllowedIPs")),
		Endpoint: netip.MustParseAddrPort(value("Endpoint")), Keepalive: 25}); err != nil {
		t.Fatal(err)
	}
	return &phone{tunnel: opened, ip: address}
}

func (p *phone) get(to string, wait time.Duration) (string, error) {
	client := &http.Client{Timeout: wait, Transport: &http.Transport{DialContext: p.tunnel.Dial, DisableKeepAlives: true}}
	response, err := client.Get("http://" + to + ":8000/")
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return string(body), err
}

func freePort(t testing.TB) int {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	return socket.LocalAddr().(*net.UDPAddr).Port
}

// computer is a program with its node, named as the node names its computer.
type computer struct {
	*running
	dir  string
	node *node
	told map[string]any // the latest report of its server part
}

// tell sends a report as the server part does: it is also what starts the program's look at the public address.
func (c *computer) tell(report map[string]any) {
	c.t.Helper()
	c.told = report
	c.report()
}

// report sends the latest report again, as the server part does every 60 s.
func (c *computer) report() {
	c.t.Helper()
	c.do("localHost", c.told)
}

func startComputer(t *testing.T, name string, outside *surroundings, change ...func(*Config)) *computer {
	t.Helper()
	c := &computer{dir: t.TempDir(), node: startNode(t, name)}
	config := testConfig(t, c.dir, c.node.socket, outside)
	for _, each := range change {
		each(&config)
	}
	c.running = startProgram(t, config)
	c.tell(map[string]any{"name": name, "runsInContainer": false, "localNetwork": nil})
	return c
}

// startServerAt starts a server that devices on this computer reach.
func startServerAt(t *testing.T, outside *surroundings, change ...func(*Config)) (*computer, int) {
	t.Helper()
	home := startComputer(t, "Home Mac", outside, change...)
	port := freePort(t)
	if page := home.do("start", map[string]any{"port": port, "address": "127.0.0.1"}); page.State != "server" || page.problem() != "" {
		t.Fatalf("start: %+v", page)
	}
	return home, port
}

// joins makes a computer a member of the server's VPN and waits until it is on it.
func joins(t *testing.T, server, member *computer) {
	t.Helper()
	code := server.do("addComputer", nil)
	if page := member.do("join", map[string]any{"code": code.Code}); page.State != "member" || !page.Answers {
		t.Fatalf("join: %+v", page)
	}
}
