package server

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/codes"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

// freeIP is the next address for a device. The server's own address and the codes' range are never given.
func (s *Server) freeIP() (netip.Addr, error) {
	taken := map[netip.Addr]bool{}
	for _, device := range s.file.Devices {
		taken[device.IP] = true
	}
	for ip := vpn.ServerIP.Next(); !vpn.OneTime.Contains(ip); ip = ip.Next() {
		if !taken[ip] {
			return ip, nil
		}
	}
	return netip.Addr{}, errors.New("the VPN has no free address")
}

// deviceConfigLocked gives a phone or file a new key and returns its WireGuard configuration. The private key is
// kept nowhere: it exists only in what is returned.
func (s *Server) deviceConfigLocked(device *state.Device) (string, error) {
	key, err := wgkey.NewPrivate()
	if err != nil {
		return "", err
	}
	if err := s.rekeyLocked(device, key.Public()); err != nil {
		return "", err
	}
	return codes.DeviceConfig{PrivateKey: key, IP: device.IP, ServerKey: s.file.PrivateKey.Public(), Address: *s.file.Address, Port: s.file.Port}.Text(), nil
}

func (s *Server) addLocked(kind, name string) (*state.Device, error) {
	ip, err := s.freeIP()
	if err != nil {
		return nil, err
	}
	s.file.Devices = append(s.file.Devices, state.Device{ID: vpn.NewID("dev"), Kind: kind, Name: name, IP: ip})
	return &s.file.Devices[len(s.file.Devices)-1], nil
}

// File is a WireGuard file for a computer without AutoByteus.
type File struct {
	FileName string `json:"fileName"`
	Content  string `json:"content"`
}

// MakeFile makes the file of a new computer with this name, or a new one for the device with this id.
func (s *Server) MakeFile(name, id string) (File, error) {
	made, err := s.makeFile(name, id)
	if err == nil {
		s.tell()
	}
	return made, err
}

func (s *Server) makeFile(name, id string) (File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name = vpn.CleanName(name)
	if id == "" && name == "" {
		return File{}, vpn.Refuse("NAME_MISSING")
	}
	if s.file.Address == nil {
		return File{}, vpn.Refuse("NO_ADDRESS")
	}
	var device *state.Device
	if id != "" {
		if device = s.device(id); device == nil || device.Kind != state.KindFile {
			return File{}, vpn.Refuse("NO_DEVICE")
		}
	} else {
		var err error
		if device, err = s.addLocked(state.KindFile, name); err != nil {
			return File{}, err
		}
	}
	content, err := s.deviceConfigLocked(device)
	if err != nil {
		return File{}, err
	}
	return File{FileName: fileName(s.file.Name), Content: content}, nil
}

// fileName is the server's name as the WireGuard apps take a tunnel's name: 15 characters of a small set.
func fileName(server string) string {
	name := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("_=+.-", r):
			return r
		case r == ' ':
			return '-'
		}
		return -1
	}, server)
	if len(name) > 15 {
		name = name[:15]
	}
	name = strings.Trim(name, "-.")
	if name == "" {
		name = "vpn"
	}
	return name + ".conf"
}

// Phone is a phone's new WireGuard configuration.
type Phone struct {
	Device string `json:"device"`
	QRText string `json:"qrText"`
}

// phoneName is a phone's name until it pairs and says its own.
const phoneName = "Phone"

// AddPhone makes the code of a new phone, or a new one for the phone with this id. A phone that never connected is
// taken over by the next new phone.
func (s *Server) AddPhone(id string) (Phone, error) {
	added, err := s.addPhone(id)
	if err == nil {
		s.tell()
	}
	return added, err
}

func (s *Server) addPhone(id string) (Phone, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file.Address == nil {
		return Phone{}, vpn.Refuse("noAddress")
	}
	s.observeLocked()
	var device *state.Device
	if id != "" {
		if device = s.device(id); device == nil || device.Kind != state.KindPhone {
			return Phone{}, errors.New("there is no phone with this id")
		}
	}
	for i := range s.file.Devices {
		each := &s.file.Devices[i]
		if device == nil && each.Kind == state.KindPhone && each.LastSeenAt == nil {
			device = each
		}
	}
	if device == nil {
		var err error
		if device, err = s.addLocked(state.KindPhone, phoneName); err != nil {
			return Phone{}, err
		}
	}
	text, err := s.deviceConfigLocked(device)
	if err != nil {
		return Phone{}, err
	}
	return Phone{Device: device.ID, QRText: text}, nil
}

// PhoneState says whether a phone has connected with its latest code.
type PhoneState struct {
	Device    string `json:"device"`
	Name      string `json:"name"`
	OnNetwork bool   `json:"onNetwork"`
}

// Phones lists the phones.
func (s *Server) Phones() []PhoneState {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.observeLocked()
	phones := []PhoneState{}
	for _, device := range s.file.Devices {
		if device.Kind == state.KindPhone {
			// Where a device was seen is forgotten with each new key, so it says: seen with this one.
			phones = append(phones, PhoneState{Device: device.ID, Name: device.Name, OnNetwork: device.LastEndpoint != nil})
		}
	}
	return phones
}

// NamePhone gives a phone the name it says it has.
func (s *Server) NamePhone(id, name string) error {
	s.mu.Lock()
	device := s.device(id)
	if device == nil || device.Kind != state.KindPhone {
		s.mu.Unlock()
		return errors.New("there is no phone with this id")
	}
	var err error
	if name = vpn.CleanName(name); name != "" && name != device.Name {
		device.Name = name
		err = s.save()
	}
	s.mu.Unlock()
	s.tell()
	return err
}

// Remove cuts a device off at once and forgets it.
func (s *Server) Remove(id string) error {
	if err := s.remove(id); err != nil {
		return err
	}
	s.tell()
	return nil
}

func (s *Server) remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	device := s.device(id)
	if device == nil {
		return vpn.Refuse("NO_DEVICE")
	}
	// The key leaves the tunnel first: from here on nothing of the device is taken.
	if s.tunnel != nil {
		if err := s.tunnel.RemovePeer(device.PublicKey); err != nil {
			return err
		}
	}
	for ip, each := range s.invites {
		if each.codeFor == id || each.joined == id {
			s.dropLocked(ip)
		}
	}
	if open := s.links[id]; open != nil {
		open.conn.Close()
		delete(s.links, id)
	}
	delete(s.moving, id)
	delete(s.seen, id)
	delete(s.shook, id)
	for i := range s.file.Devices {
		if s.file.Devices[i].ID == id {
			s.file.Devices = append(s.file.Devices[:i], s.file.Devices[i+1:]...)
			break
		}
	}
	s.forgetChangeLocked()
	return s.save()
}
