package member

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/link"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/tunnel"
)

// Member is a running membership.
type Member struct {
	env    Env
	tunnel *tunnel.Tunnel
	ctx    context.Context
	stop   context.CancelFunc
	done   chan struct{}

	mu       sync.Mutex
	file     state.Member
	machines []link.Machine
	answers  bool // the server answers now
	tried    bool // the first try to reach it is over
}

// Open runs a membership. justJoined says that the server answered a moment ago, when the computer joined.
func Open(env Env, file state.Member, justJoined bool) (*Member, error) {
	env.defaults()
	opened, err := tunnel.Open(tunnel.Config{PrivateKey: file.PrivateKey, Address: file.IP, NewBind: env.NewBind, Logf: env.Logf})
	if err != nil {
		return nil, err
	}
	node, err := opened.Listen(vpn.NodePort)
	if err != nil {
		opened.Close()
		return nil, err
	}
	ctx, stop := context.WithCancel(context.Background())
	m := &Member{env: env, tunnel: opened, ctx: ctx, stop: stop, done: make(chan struct{}), file: file, answers: justJoined, tried: justJoined}
	if env.ServeNode != nil {
		go env.ServeNode(ctx, node, m.machineAt)
	}
	go m.run()
	return m, nil
}

// farewell is how long the end of the connection gets to reach the server, so that it shows this computer as gone at
// once and not only after it has waited for a ping.
const farewell = 200 * time.Millisecond

// Stop ends the membership's connections; its file stays.
func (m *Member) Stop() {
	m.stop()
	<-m.done
	time.Sleep(farewell)
	m.tunnel.Close()
}

// errMoved ends a session because the server said it is elsewhere now.
var errMoved = errors.New("the server moved")

// settle is how long a confirmation gets to reach the server before the connection is made anew.
const settle = 500 * time.Millisecond

// candidate is an address and port to look for the server at; public: not its address inside its own network.
type candidate struct {
	host   string
	port   uint16
	public bool
}

// candidates is where the server is looked for, in the order to try, each once (data contract C1): the address it last
// told, its address inside its own network and the address that last answered, all at the present port; then that
// address at the port it answered on. So a name that can't be resolved here does not cut this computer off, and it
// hears the correction.
func (m *Member) candidates() []candidate {
	m.mu.Lock()
	defer m.mu.Unlock()
	server := m.file.Server
	var at []candidate
	add := func(host string, port uint16, public bool) {
		if !slices.ContainsFunc(at, func(c candidate) bool { return c.host == host && c.port == port }) {
			at = append(at, candidate{host, port, public})
		}
	}
	add(server.Address, server.Port, true)
	if server.LocalAddress != nil {
		add(server.LocalAddress.String(), server.Port, false)
	}
	if last := server.LastAnswered; last != nil {
		add(last.Address, server.Port, true)
		add(last.Address, last.Port, true)
	}
	return at
}

// following is the turn after a session at `tried`: a session that was answered and then lost is taken up at the same
// place first, wherever it stands now; else the next one is tried.
func following(turn int, answered bool, tried candidate, now []candidate) int {
	if answered {
		return max(0, slices.Index(now, tried))
	}
	return turn + 1
}

// run keeps a session with the server, at the places it may be in turn.
func (m *Member) run() {
	defer close(m.done)
	for turn, failed := 0, 0; m.ctx.Err() == nil; {
		at := m.candidates()
		here := at[turn%len(at)]
		started, answered := time.Now(), false
		err := m.session(here, func() { answered, failed = true, 0 })
		if m.ctx.Err() != nil {
			return
		}
		if errors.Is(err, errMoved) {
			turn = 0
			continue
		}
		turn = following(turn, answered, here, m.candidates())
		failed++
		m.mu.Lock()
		m.answers = false
		if failed >= len(at) {
			m.tried = true
		}
		m.mu.Unlock()
		m.env.Logf("the server of the VPN does not answer: %v", err)
		// A failure that took no time must not spin.
		if time.Since(started) < time.Second {
			select {
			case <-m.ctx.Done():
			case <-time.After(link.PingEvery):
			}
		}
	}
}

// session speaks with the server until it falls silent or moves.
func (m *Member) session(here candidate, answered func()) error {
	connection, err := m.env.reach(m.ctx, m.tunnel, m.file.Server.PublicKey, here.host, here.port, sessionDial)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(m.ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		connection.Close()
	}()
	if err := connection.Send(link.Hello{}); err != nil {
		return err
	}
	for first := true; ; {
		message, err := connection.Receive(link.MemberWaits)
		if err != nil {
			return err
		}
		network, ok := message.(link.Network)
		if !ok {
			continue // a pong
		}
		moved, err := m.take(network, here)
		if err != nil {
			m.env.Logf("the VPN's state could not be saved: %v", err)
		}
		// Confirming every session's first message also repairs a confirmation that got lost.
		if moved || first {
			if err := connection.Send(link.Ack{Port: network.Port}); err != nil {
				return err
			}
		}
		if moved {
			select {
			case <-ctx.Done():
			case <-time.After(settle):
			}
			return errMoved
		}
		if first {
			first = false
			answered()
			go ping(ctx, connection)
		}
	}
}

func ping(ctx context.Context, connection *link.Conn) {
	ticker := time.NewTicker(link.PingEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if connection.Send(link.Ping{}) != nil {
				connection.Close()
				return
			}
		}
	}
}

// take notes what the server says over `here`: the machines, its name and where it is. It reports whether it moved.
func (m *Member) take(network link.Network, here candidate) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.machines, m.answers, m.tried = network.Machines, true, true
	moved := network.Address != "" && network.Port != 0 && (network.Address != m.file.Server.Address || network.Port != m.file.Server.Port)
	changed := moved
	// Where this answer came from is kept before a new address in it is taken: the new one has not answered yet.
	answeredAt := state.Answered{Address: here.host, Port: here.port}
	if last := m.file.Server.LastAnswered; here.public && (last == nil || *last != answeredAt) {
		m.file.Server.LastAnswered, changed = &answeredAt, true
	}
	if moved {
		m.file.Server.Address, m.file.Server.Port = network.Address, network.Port
	}
	for _, machine := range network.Machines {
		if machine.Kind == link.KindServer && machine.Name != "" && machine.Name != m.file.Server.Name {
			m.file.Server.Name, changed = machine.Name, true
		}
	}
	if !changed {
		return false, nil
	}
	return moved, state.SaveMember(m.env.Dir, &m.file)
}

// machineAt names the machine at an address of the VPN, as the server lists them. The server is trusted to say who
// is who: it decides which key may send from which address.
func (m *Member) machineAt(ip netip.Addr) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, machine := range m.machines {
		if machine.IP == ip {
			return machine.ID, true
		}
	}
	return "", false
}

// Dial connects to a machine of the VPN.
func (m *Member) Dial(ctx context.Context, network, to string) (net.Conn, error) {
	return m.tunnel.Dial(ctx, network, to)
}

// Saved is the membership as it is now.
func (m *Member) Saved() state.Member {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.file
}

// Page is what the page shows of a member.
type Page struct {
	State   string `json:"state"` // "member", or "starting" until the first try is over
	Server  string `json:"server,omitempty"`
	Port    uint16 `json:"port,omitempty"`
	IP      string `json:"ip,omitempty"`
	Answers *bool  `json:"answers,omitempty"`
}

// Page is the membership as the page shows it.
func (m *Member) Page() Page {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.tried {
		return Page{State: "starting"}
	}
	answers := m.answers
	return Page{State: "member", Server: m.file.Server.Name, Port: m.file.Server.Port, IP: m.file.IP.String(), Answers: &answers}
}

// Status is the member's role status: on the VPN while the server answers.
func (m *Member) Status() vpn.RoleStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	status := vpn.RoleStatus{State: vpn.StateUnreachable, Range: vpn.Network.String(),
		Server: &vpn.ServerSummary{Name: m.file.Server.Name, Port: m.file.Server.Port}}
	switch {
	case m.answers:
		status.State = vpn.StateJoined
		status.Machine = &vpn.Self{Name: m.file.Name, IP: m.file.IP.String(), ID: m.file.ID}
	case m.tried:
		problem := vpn.ProblemNoAnswer
		status.Problem = &problem
	}
	return status
}

// Machines lists the other computers of the VPN, as the server last said.
func (m *Member) Machines() []vpn.RoleMachine {
	m.mu.Lock()
	defer m.mu.Unlock()
	machines := []vpn.RoleMachine{}
	for _, each := range m.machines {
		if each.ID == m.file.ID || (each.Kind != link.KindServer && each.Kind != state.KindComputer) {
			continue
		}
		machines = append(machines, vpn.RoleMachine{Name: each.Name, IP: each.IP.String(), ID: each.ID, Online: m.answers && each.Online})
	}
	return machines
}
