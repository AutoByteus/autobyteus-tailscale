// Package link is what a server and its joined computers say to each other inside the tunnel, on 10.94.0.1:8001
// (data contract C4): one connection per computer, JSON lines. It carries joining, the machine list and address
// changes, and shows within seconds that the other side is gone.
package link

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

// The times of the connection: a member pings, and each side gives up when the other has been silent too long.
const (
	PingEvery    = 3 * time.Second
	MemberWaits  = 8 * time.Second
	ServerWaits  = 20 * time.Second
	WriteTimeout = 5 * time.Second
)

// MaxLineBytes bounds one message.
const MaxLineBytes = 256 * 1024

// Message is one line of the connection.
type Message interface{ messageType() string }

// Join asks, with a join code's one-time key, to become a device with this key.
type Join struct {
	PublicKey wgkey.Key `json:"publicKey"`
	Name      string    `json:"name"`
}

// Joined answers Join: the computer's row and address.
type Joined struct {
	ID string     `json:"id"`
	IP netip.Addr `json:"ip"`
}

// Why a join is refused.
const (
	RefusedUsed    = "used"
	RefusedExpired = "expired"
	// RefusedOtherDevice: the code renews another computer than the one that asks. It stays unused.
	RefusedOtherDevice = "otherDevice"
)

// Refused answers Join for a code that this computer cannot use.
type Refused struct {
	Code string `json:"code"`
	Name string `json:"name,omitempty"` // with RefusedOtherDevice: the computer the code is for
}

// Hello opens a joined computer's session.
type Hello struct{}

// Ping asks whether the server still answers.
type Ping struct{}

// Pong answers Ping.
type Pong struct{}

// Ack says that the computer has taken the address and port it was told.
type Ack struct {
	Port uint16 `json:"port"`
}

// Machine is one computer, phone or file of the VPN.
type Machine struct {
	ID     string     `json:"id"`
	Name   string     `json:"name"`
	IP     netip.Addr `json:"ip"`
	Kind   string     `json:"kind"` // "server", "computer", "phone" or "file"
	Online bool       `json:"online"`
}

// KindServer is the kind of the server among the machines.
const KindServer = "server"

// Network is what the server tells each computer at Hello and at every change.
type Network struct {
	Address  string    `json:"address"`
	Port     uint16    `json:"port"`
	Machines []Machine `json:"machines"`
}

func (Join) messageType() string    { return "join" }
func (Joined) messageType() string  { return "joined" }
func (Refused) messageType() string { return "refused" }
func (Hello) messageType() string   { return "hello" }
func (Ping) messageType() string    { return "ping" }
func (Pong) messageType() string    { return "pong" }
func (Ack) messageType() string     { return "ack" }
func (Network) messageType() string { return "network" }

// Encode writes one message as a line: its fields and its type.
func Encode(message Message) ([]byte, error) {
	body, err := json.Marshal(message)
	if err != nil {
		return nil, err
	}
	head := `{"type":"` + message.messageType() + `"`
	if len(body) > len("{}") {
		head += ","
	}
	return append(append([]byte(head), body[1:]...), '\n'), nil
}

var errUnknown = errors.New("not a message of this connection")

// Decode reads one line.
func Decode(line []byte) (Message, error) {
	var head struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(line, &head); err != nil {
		return nil, errUnknown
	}
	switch head.Type {
	case "join":
		return decodeAs[Join](line)
	case "joined":
		return decodeAs[Joined](line)
	case "refused":
		return decodeAs[Refused](line)
	case "hello":
		return Hello{}, nil
	case "ping":
		return Ping{}, nil
	case "pong":
		return Pong{}, nil
	case "ack":
		return decodeAs[Ack](line)
	case "network":
		return decodeAs[Network](line)
	default:
		return nil, errUnknown
	}
}

func decodeAs[T Message](line []byte) (Message, error) {
	var message T
	if err := json.Unmarshal(line, &message); err != nil {
		return nil, errUnknown
	}
	return message, nil
}

// Conn sends and receives messages. Any number of goroutines may send; one receives.
type Conn struct {
	conn    net.Conn
	lines   *bufio.Scanner
	sending sync.Mutex
}

// New speaks over conn.
func New(conn net.Conn) *Conn {
	lines := bufio.NewScanner(conn)
	lines.Buffer(make([]byte, 0, 4096), MaxLineBytes)
	return &Conn{conn: conn, lines: lines}
}

// Send writes one message.
func (c *Conn) Send(message Message) error {
	line, err := Encode(message)
	if err != nil {
		return err
	}
	c.sending.Lock()
	defer c.sending.Unlock()
	if err := c.conn.SetWriteDeadline(time.Now().Add(WriteTimeout)); err != nil {
		return err
	}
	_, err = c.conn.Write(line)
	return err
}

// Receive waits for one message, at most wait.
func (c *Conn) Receive(wait time.Duration) (Message, error) {
	if err := c.conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return nil, err
	}
	if !c.lines.Scan() {
		if err := c.lines.Err(); err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	}
	return Decode(c.lines.Bytes())
}

// RemoteIP is the VPN address of the other side.
func (c *Conn) RemoteIP() (netip.Addr, error) {
	address, err := netip.ParseAddrPort(c.conn.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}, err
	}
	return address.Addr().Unmap(), nil
}

// Close ends the connection.
func (c *Conn) Close() error { return c.conn.Close() }
