package tunnel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/tunnel/tunneltest"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

var serverIP = netip.MustParseAddr("10.94.0.1")

func private(t *testing.T) wgkey.Key {
	t.Helper()
	key, err := wgkey.NewPrivate()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func open(t *testing.T, config Config) *Tunnel {
	t.Helper()
	config.NewBind, config.Logf = tunneltest.NewBind, t.Logf
	tunnel, err := Open(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tunnel.Close)
	return tunnel
}

func freePort(t *testing.T) uint16 {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	return uint16(socket.LocalAddr().(*net.UDPAddr).Port)
}

// greet listens at the tunnel's address and answers each connection with a name and the caller's address.
func greet(t *testing.T, tunnel *Tunnel, port int, name string) {
	t.Helper()
	listener, err := tunnel.Listen(port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
			fmt.Fprintf(conn, "%s sees %s\n", name, host)
			conn.Close()
		}
	}()
}

func hear(tunnel *Tunnel, address string, wait time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	conn, err := tunnel.Dial(ctx, "tcp", address)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(wait))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return line, nil
}

type trio struct {
	server, a, b *Tunnel
	serverKey    wgkey.Key
	aKey, bKey   wgkey.Key
	port         uint16
}

func startTrio(t *testing.T, allow func(Packet) bool) *trio {
	t.Helper()
	n := &trio{serverKey: private(t), aKey: private(t), bKey: private(t), port: freePort(t)}
	n.server = open(t, Config{PrivateKey: n.serverKey, Address: serverIP, ListenPort: n.port, Forward: true, Allow: allow})
	for ip, key := range map[string]wgkey.Key{"10.94.0.2/32": n.aKey, "10.94.0.3/32": n.bKey} {
		if err := n.server.SetPeer(Peer{Key: key.Public(), Allowed: netip.MustParsePrefix(ip)}); err != nil {
			t.Fatal(err)
		}
	}
	member := func(ip string, key wgkey.Key) *Tunnel {
		tunnel := open(t, Config{PrivateKey: key, Address: netip.MustParseAddr(ip)})
		peer := Peer{Key: n.serverKey.Public(), Allowed: netip.MustParsePrefix("10.94.0.0/24"),
			Endpoint: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.port), Keepalive: 25}
		if err := tunnel.SetPeer(peer); err != nil {
			t.Fatal(err)
		}
		return tunnel
	}
	n.a, n.b = member("10.94.0.2", n.aKey), member("10.94.0.3", n.bKey)
	return n
}

func TestDevicesReachTheServerAndEachOther(t *testing.T) {
	n := startTrio(t, nil)
	greet(t, n.server, 8000, "server")
	greet(t, n.a, 8000, "a")
	greet(t, n.b, 8000, "b")
	if line, err := hear(n.a, "10.94.0.1:8000", 5*time.Second); err != nil || line != "server sees 10.94.0.2\n" {
		t.Fatalf("a to server: %q %v", line, err)
	}
	if line, err := hear(n.b, "10.94.0.1:8000", 5*time.Second); err != nil || line != "server sees 10.94.0.3\n" {
		t.Fatalf("b to server: %q %v", line, err)
	}
	if line, err := hear(n.a, "10.94.0.3:8000", 5*time.Second); err != nil || line != "b sees 10.94.0.2\n" {
		t.Fatalf("a to b, through the server: %q %v", line, err)
	}
	if line, err := hear(n.server, "10.94.0.2:8000", 5*time.Second); err != nil || line != "a sees 10.94.0.1\n" {
		t.Fatalf("server to a: %q %v", line, err)
	}
	peers, err := n.server.Peers()
	if err != nil {
		t.Fatal(err)
	}
	seen := peers[n.aKey.Public()]
	if len(peers) != 2 || seen.Endpoint.Addr().String() != "127.0.0.1" || time.Since(seen.LastHandshake) > time.Minute {
		t.Fatalf("peers: %+v", peers)
	}

	// Removing a peer cuts it off at once, in both directions.
	if err := n.server.RemovePeer(n.bKey.Public()); err != nil {
		t.Fatal(err)
	}
	if line, err := hear(n.b, "10.94.0.1:8000", time.Second); err == nil {
		t.Fatalf("a removed device still reaches the server: %q", line)
	}
	if line, err := hear(n.a, "10.94.0.3:8000", time.Second); err == nil {
		t.Fatalf("a removed device is still reached: %q", line)
	}
}

func TestWhatIsNotAllowedReachesNeitherTheServerNorAnotherDevice(t *testing.T) {
	restricted := netip.MustParseAddr("10.94.0.2")
	n := startTrio(t, func(p Packet) bool {
		if p.Source != restricted {
			return true
		}
		return p.Destination == serverIP && p.Protocol == 6 && p.DestinationPort == 8001 && !p.Fragment
	})
	greet(t, n.server, 8000, "node")
	greet(t, n.server, 8001, "join")
	greet(t, n.b, 8000, "b")
	if line, err := hear(n.a, "10.94.0.1:8001", 5*time.Second); err != nil || line != "join sees 10.94.0.2\n" {
		t.Fatalf("the allowed port: %q %v", line, err)
	}
	for _, address := range []string{"10.94.0.1:8000", "10.94.0.3:8000"} {
		if line, err := hear(n.a, address, time.Second); err == nil {
			t.Fatalf("%s was reached: %q", address, line)
		}
	}
}

func TestATakenPortAndAPortThatMoves(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	taken := uint16(socket.LocalAddr().(*net.UDPAddr).Port)
	_, err = Open(Config{PrivateKey: private(t), Address: serverIP, ListenPort: taken, NewBind: tunneltest.NewBind, Logf: t.Logf})
	if !errors.Is(err, ErrPortInUse) {
		t.Fatalf("a taken port: %v", err)
	}
	if CanListen(tunneltest.NewBind, taken) || !CanListen(tunneltest.NewBind, freePort(t)) {
		t.Fatal("CanListen")
	}

	n := startTrio(t, nil)
	greet(t, n.server, 8000, "server")
	if _, err := hear(n.a, "10.94.0.1:8000", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	next := freePort(t)
	if err := n.server.SetListenPort(next); err != nil {
		t.Fatal(err)
	}
	if err := n.a.RemovePeer(n.serverKey.Public()); err != nil {
		t.Fatal(err)
	}
	if err := n.a.SetPeer(Peer{Key: n.serverKey.Public(), Allowed: netip.MustParsePrefix("10.94.0.0/24"),
		Endpoint: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), next), Keepalive: 25}); err != nil {
		t.Fatal(err)
	}
	if _, err := hear(n.a, "10.94.0.1:8000", 8*time.Second); err != nil {
		t.Fatalf("on the new port: %v", err)
	}
}

func TestReadingAPacketsHeader(t *testing.T) {
	packet := make([]byte, 28)
	packet[0], packet[9] = 0x45, 6
	copy(packet[12:16], []byte{10, 94, 0, 225})
	copy(packet[16:20], []byte{10, 94, 0, 1})
	packet[22], packet[23] = 0x1f, 0x41
	read, ok := readPacket(packet)
	if !ok || read.Source.String() != "10.94.0.225" || read.Destination != serverIP || read.DestinationPort != 8001 || read.Fragment {
		t.Fatalf("%+v %v", read, ok)
	}
	packet[6] = 0x20 // more fragments
	if read, _ = readPacket(packet); !read.Fragment {
		t.Fatal("a first fragment")
	}
	packet[6], packet[7] = 0, 9 // a later fragment
	if read, _ = readPacket(packet); !read.Fragment {
		t.Fatal("a later fragment")
	}
	for _, bad := range [][]byte{nil, packet[:19], {0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}} {
		if _, ok := readPacket(bad); ok {
			t.Fatal("not an IPv4 packet")
		}
	}
}
