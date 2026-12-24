package vpn

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Host is what the AutoByteus node knows of its computer and tells the program (the action localHost).
type Host struct {
	Name            string `json:"name"`
	RunsInContainer bool   `json:"runsInContainer"`
	// InWindowsApp: the node runs in the Windows app, that is in WSL.
	InWindowsApp bool          `json:"inWindowsApp"`
	LocalNetwork *LocalNetwork `json:"localNetwork"`
}

// CanStart says whether this computer can be a VPN's server. In the Windows app it cannot, as other devices usually do
// not reach into WSL: it joins a VPN.
func (h Host) CanStart() bool { return !h.InWindowsApp }

// LocalNetwork names the local network the computer is on, and its address there.
type LocalNetwork struct {
	ID      string `json:"id"`
	Address string `json:"address"`
}

// NetworkID is the local network's name; empty when unknown.
func (h Host) NetworkID() string {
	if h.LocalNetwork == nil {
		return ""
	}
	return h.LocalNetwork.ID
}

// Refusal answers an action that cannot be done and changed nothing. It is data: the page holds the words.
type Refusal struct {
	Code   string `json:"refused"`
	Server string `json:"server,omitempty"`
	Port   uint16 `json:"port,omitempty"`
	Name   string `json:"name,omitempty"`
}

func (r Refusal) Error() string { return "refused: " + r.Code }

// Refuse is a refusal with only its code.
func Refuse(code string) error { return Refusal{Code: code} }

// The role states the program reports.
const (
	StateNotJoined   = "notJoined"
	StateJoined      = "joined"
	StateUnreachable = "unreachable"
)

// Why a computer's state is unreachable.
const (
	ProblemPortInUse = "portInUse"
	ProblemNoAnswer  = "noAnswer"
)

// RoleStatus is the answer of the role action status.
type RoleStatus struct {
	State   string         `json:"state"`
	Message string         `json:"message"` // empty: the server part writes the texts
	Machine *Self          `json:"machine"`
	Range   string         `json:"range"`
	Server  *ServerSummary `json:"server,omitempty"`
	Problem *string        `json:"problem"`
}

// Self is this computer on the VPN.
type Self struct {
	Name    string  `json:"name"`
	IP      string  `json:"ip"`
	ID      string  `json:"id"`
	Account *string `json:"account"`
}

// ServerSummary is the VPN's server, as a computer of it knows it.
type ServerSummary struct {
	Name string `json:"name"`
	Here bool   `json:"here"`
	Port uint16 `json:"port"`
	// Devices names those that have connected before; only on the server itself.
	Devices []string `json:"devices,omitempty"`
}

// RoleMachine is one other computer of the VPN, in the answer of the role action machines.
type RoleMachine struct {
	Name     string  `json:"name"`
	IP       string  `json:"ip"`
	ID       string  `json:"id"`
	Account  *string `json:"account"`
	SharedBy *string `json:"sharedBy"`
	Online   bool    `json:"online"`
}

// CleanName makes a name fit to be shown and carried in a code: no control characters, at most 63 bytes.
func CleanName(name string) string {
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, name))
	for len(name) > 63 {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	return strings.TrimSpace(name)
}

// NewID makes a new identifier, unique within a VPN.
func NewID(prefix string) string {
	var random [8]byte
	_, _ = rand.Read(random[:])
	return prefix + "_" + hex.EncodeToString(random[:])
}
