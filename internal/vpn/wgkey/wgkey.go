// Package wgkey is a WireGuard key: 32 bytes, private or public (Curve25519).
package wgkey

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

// Size is the length of a key in bytes.
const Size = 32

// Key is a private or a public key.
type Key [Size]byte

var errBad = errors.New("not a WireGuard key")

// NewPrivate makes a new private key.
func NewPrivate() (Key, error) {
	var key Key
	if _, err := rand.Read(key[:]); err != nil {
		return Key{}, err
	}
	key[0] &= 248
	key[31] = key[31]&127 | 64
	return key, nil
}

// Public is the public key of a private key.
func (k Key) Public() Key {
	private, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		// Every 32 bytes are an X25519 private key.
		panic(err)
	}
	var public Key
	copy(public[:], private.PublicKey().Bytes())
	return public
}

// IsZero says whether there is no key.
func (k Key) IsZero() bool { return k == Key{} }

// Hex is the form of WireGuard's configuration protocol.
func (k Key) Hex() string { return hex.EncodeToString(k[:]) }

// ParseHex reads the form of WireGuard's configuration protocol.
func ParseHex(text string) (Key, error) {
	var key Key
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != Size {
		return Key{}, errBad
	}
	copy(key[:], raw)
	return key, nil
}

// Base64 is the form of WireGuard's configuration files.
func (k Key) Base64() string { return base64.StdEncoding.EncodeToString(k[:]) }

// String keeps a key out of logs: it never prints the bytes.
func (k Key) String() string { return "(key)" }

// MarshalText writes the key as in WireGuard's configuration files.
func (k Key) MarshalText() ([]byte, error) { return []byte(k.Base64()), nil }

// UnmarshalText reads that form.
func (k *Key) UnmarshalText(text []byte) error {
	raw, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil || len(raw) != Size {
		return errBad
	}
	copy(k[:], raw)
	return nil
}
