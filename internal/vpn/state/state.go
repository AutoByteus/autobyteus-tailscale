// Package state is what a computer keeps of its VPN, in one file of the program's state folder (network.json,
// mode 0600): a server's network and devices, or a member's membership. No file means not set up. Only the program
// reads and writes it, and each write replaces the file as a whole.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

// FileName is the file in the state folder.
const FileName = "network.json"

// The roles a computer can have.
const (
	RoleServer = "server"
	RoleMember = "member"
)

// Where a server's public address comes from.
const (
	AddressFound   = "found"   // asked from an outside service, and kept current
	AddressEntered = "entered" // given by the owner
)

// The kinds of a device.
const (
	KindComputer = "computer"
	KindPhone    = "phone"
	KindFile     = "file"
)

// Home is the network the port was opened on.
type Home struct {
	NetworkID     string  `json:"networkId"`
	PublicAddress *string `json:"publicAddress"`
}

// DomainUpdate is how the program keeps a domain name pointing at this computer.
type DomainUpdate struct {
	Provider      string `json:"provider"`
	UpdateAddress string `json:"updateAddress"`
	User          string `json:"user"`
	Password      string `json:"password"`
	LastSent      string `json:"lastSent"`
	Refused       bool   `json:"refused"`
}

// Device is a computer, phone or file that may use the server's VPN.
type Device struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	Name      string     `json:"name"`
	PublicKey wgkey.Key  `json:"publicKey"`
	IP        netip.Addr `json:"ip"`
	// Knows is the address:port the device was last given.
	Knows string `json:"knows"`
	// LastEndpoint is where the device was last seen with its present key; null until it connects.
	LastEndpoint *netip.AddrPort `json:"lastEndpoint"`
	// LastSeenAt is null until the device connects for the first time.
	LastSeenAt *time.Time `json:"lastSeenAt"`
	// CodeUntil is until when a phone's latest code waits for it; missing once the phone connected with it.
	CodeUntil *time.Time `json:"codeUntil,omitempty"`
}

// Unused says whether the device is a phone that never connected.
func (d Device) Unused() bool { return d.Kind == KindPhone && d.LastSeenAt == nil }

// Old says whether the device still has something older than what the server would give it now: another address or
// port than current, or, for a phone, a code before the one that waits for it. An unused phone has nothing yet.
func (d Device) Old(current string) bool {
	return !d.Unused() && (d.CodeUntil != nil || (current != "" && d.Knows != current))
}

// Server is the file of a computer that runs its own VPN.
type Server struct {
	Role          string        `json:"role"`
	ID            string        `json:"id"`
	Name          string        `json:"name"`
	PrivateKey    wgkey.Key     `json:"privateKey"`
	Port          uint16        `json:"port"`
	Address       *string       `json:"address"`
	AddressSource string        `json:"addressSource"`
	ChangedFrom   *string       `json:"changedFrom"`
	Home          *Home         `json:"home"`
	OutsidePort   *uint16       `json:"outsidePort"`
	DomainUpdate  *DomainUpdate `json:"domainUpdate"`
	Devices       []Device      `json:"devices"`
}

// ServerInfo is what a member knows of its server.
type ServerInfo struct {
	Name         string      `json:"name"`
	PublicKey    wgkey.Key   `json:"publicKey"`
	Address      string      `json:"address"`
	Port         uint16      `json:"port"`
	LocalAddress *netip.Addr `json:"localAddress"`
	// LastAnswered is the public address and port at which the server answered last; null until it has.
	LastAnswered *Answered `json:"lastAnswered"`
}

// Answered is an address, or a domain name, and the port there.
type Answered struct {
	Address string `json:"address"`
	Port    uint16 `json:"port"`
}

// Member is the file of a computer that joined a server's VPN.
type Member struct {
	Role       string     `json:"role"`
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	PrivateKey wgkey.Key  `json:"privateKey"`
	IP         netip.Addr `json:"ip"`
	Server     ServerInfo `json:"server"`
}

// Load reads the file. At most one of the two is returned; both are nil when nothing is set up. A file that cannot be
// read is an error, and it is left as it is.
func Load(dir string) (*Server, *Member, error) {
	body, err := os.ReadFile(filepath.Join(dir, FileName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var header struct {
		Role string `json:"role"`
	}
	if err := json.Unmarshal(body, &header); err != nil {
		return nil, nil, fmt.Errorf("%s is damaged", FileName)
	}
	switch header.Role {
	case RoleServer:
		var server Server
		if err := json.Unmarshal(body, &server); err != nil || server.PrivateKey.IsZero() {
			return nil, nil, fmt.Errorf("%s is damaged", FileName)
		}
		return &server, nil, nil
	case RoleMember:
		var member Member
		if err := json.Unmarshal(body, &member); err != nil || member.PrivateKey.IsZero() {
			return nil, nil, fmt.Errorf("%s is damaged", FileName)
		}
		return nil, &member, nil
	default:
		return nil, nil, fmt.Errorf("%s has no known role", FileName)
	}
}

// SaveServer writes a server's file.
func SaveServer(dir string, server *Server) error {
	server.Role = RoleServer
	if server.Devices == nil {
		server.Devices = []Device{}
	}
	return save(dir, server)
}

// SaveMember writes a member's file.
func SaveMember(dir string, member *Member) error {
	member.Role = RoleMember
	return save(dir, member)
}

// Remove deletes the file: nothing is set up any more.
func Remove(dir string) error {
	if err := os.Remove(filepath.Join(dir, FileName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	syncDir(dir)
	return nil
}

// save writes a temporary file and renames it over the old one, so a crash leaves one whole file or the other.
func save(dir string, value any) error {
	body, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(dir, FileName+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	_, err = temporary.Write(body)
	if err == nil {
		err = temporary.Sync()
	}
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(temporary.Name(), filepath.Join(dir, FileName)); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

// syncDir makes a rename or removal durable where the system can do that for a folder.
func syncDir(dir string) {
	folder, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = folder.Sync()
	_ = folder.Close()
}
