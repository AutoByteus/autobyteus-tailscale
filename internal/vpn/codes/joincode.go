// Package codes reads and writes what a device is given to get onto a VPN: the join code of a computer and the
// WireGuard configuration of a phone or a file (data contract C2 and C3).
package codes

import (
	"encoding/base32"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

// Prefix starts every join code.
const Prefix = "abvpn_"

// The longest server name and public address a code carries, in bytes.
const (
	MaxNameBytes = 63
	MaxHostBytes = 253
)

// ErrNotACode says that a text is not a join code, or not a whole one.
var ErrNotACode = errors.New("not a join code")

// JoinCode lets one computer join once, until it expires. It gives no control of any node: its one-time key and
// address reach the server's join port only.
type JoinCode struct {
	ServerName string
	ServerKey  wgkey.Key // public
	Address    string    // the server's public address: an IP address or a domain name
	Port       uint16
	// LocalAddress is the server's IPv4 address on its own local network; not valid when unknown.
	LocalAddress netip.Addr
	Key          wgkey.Key  // the one-time private key
	IP           netip.Addr // the one-time address in the VPN
	Expires      time.Time
}

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// Encode writes the code: the fields packed, a checksum, and base32, which survives being read, copied and typed.
func (c JoinCode) Encode() (string, error) {
	name, address := c.ServerName, c.Address
	if len(name) > MaxNameBytes || address == "" || len(address) > MaxHostBytes || !vpn.OneTime.Contains(c.IP) {
		return "", errors.New("these values do not fit a join code")
	}
	body := make([]byte, 0, 128)
	body = append(body, byte(len(name)))
	body = append(body, name...)
	body = append(body, c.ServerKey[:]...)
	body = append(body, byte(len(address)))
	body = append(body, address...)
	body = binary.BigEndian.AppendUint16(body, c.Port)
	var local [4]byte
	if c.LocalAddress.Is4() {
		local = c.LocalAddress.As4()
	}
	body = append(body, local[:]...)
	body = append(body, c.Key[:]...)
	ip := c.IP.As4()
	body = append(body, ip[3])
	body = binary.BigEndian.AppendUint32(body, uint32(c.Expires.Unix()))
	body = binary.BigEndian.AppendUint32(body, crc32.ChecksumIEEE(body))
	return Prefix + encoding.EncodeToString(body), nil
}

// ParseJoinCode reads a pasted code. Spaces and line breaks of the paste are ignored, and so is the case of letters.
func ParseJoinCode(text string) (JoinCode, error) {
	text = strings.Join(strings.Fields(text), "")
	if len(text) <= len(Prefix) || !strings.EqualFold(text[:len(Prefix)], Prefix) || len(text) > 1024 {
		return JoinCode{}, ErrNotACode
	}
	body, err := encoding.DecodeString(strings.ToUpper(text[len(Prefix):]))
	if err != nil || len(body) < 4 {
		return JoinCode{}, ErrNotACode
	}
	body, sum := body[:len(body)-4], binary.BigEndian.Uint32(body[len(body)-4:])
	if crc32.ChecksumIEEE(body) != sum {
		return JoinCode{}, ErrNotACode
	}
	r := reader{body: body}
	var code JoinCode
	code.ServerName = string(r.take(int(r.one())))
	copy(code.ServerKey[:], r.take(wgkey.Size))
	code.Address = string(r.take(int(r.one())))
	if port := r.take(2); port != nil {
		code.Port = binary.BigEndian.Uint16(port)
	}
	if local := r.take(4); local != nil {
		if address := netip.AddrFrom4([4]byte(local)); !address.IsUnspecified() {
			code.LocalAddress = address
		}
	}
	copy(code.Key[:], r.take(wgkey.Size))
	ip := vpn.Network.Addr().As4()
	ip[3] = r.one()
	code.IP = netip.AddrFrom4(ip)
	if expires := r.take(4); expires != nil {
		code.Expires = time.Unix(int64(binary.BigEndian.Uint32(expires)), 0).UTC()
	}
	if r.short || len(r.body) != 0 || !utf8.ValidString(code.ServerName) || code.Address == "" || code.Port == 0 ||
		code.ServerKey.IsZero() || code.Key.IsZero() || !vpn.OneTime.Contains(code.IP) {
		return JoinCode{}, ErrNotACode
	}
	return code, nil
}

// reader takes fields off the front of a code and remembers whether one was missing.
type reader struct {
	body  []byte
	short bool
}

func (r *reader) take(n int) []byte {
	if n > len(r.body) {
		r.short, r.body = true, nil
		return nil
	}
	field := r.body[:n]
	r.body = r.body[n:]
	return field
}

func (r *reader) one() byte {
	if field := r.take(1); field != nil {
		return field[0]
	}
	return 0
}
