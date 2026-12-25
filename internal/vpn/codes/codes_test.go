package codes

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

func key(t *testing.T) wgkey.Key {
	t.Helper()
	k, err := wgkey.NewPrivate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func example(t *testing.T) JoinCode {
	return JoinCode{ServerName: "Home Mac", ServerKey: key(t).Public(), Address: "203.0.113.7", Port: 51820,
		LocalAddress: netip.MustParseAddr("192.168.1.20"), Key: key(t), IP: netip.MustParseAddr("10.94.0.225"),
		Expires: time.Date(2026, 12, 24, 10, 30, 0, 0, time.UTC)}
}

func TestJoinCodeIsShortAndReadsBack(t *testing.T) {
	code := example(t)
	text, err := code.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(text, "abvpn_") || len(text) > 180 {
		t.Fatalf("%d characters", len(text))
	}
	for _, pasted := range []string{text, " " + text + "\n", strings.ToLower(text), text[:40] + "\n" + text[40:], strings.ToUpper(text)} {
		back, err := ParseJoinCode(pasted)
		if err != nil || back != code {
			t.Fatalf("%q: %+v %v", pasted[:12], back, err)
		}
	}
}

func TestAnUnknownLocalAddressAndADomainName(t *testing.T) {
	code := example(t)
	code.LocalAddress, code.Address, code.ServerName = netip.Addr{}, "home.example.com", "Büro"
	text, err := code.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if back, err := ParseJoinCode(text); err != nil || back != code || back.LocalAddress.IsValid() {
		t.Fatalf("%+v %v", back, err)
	}
}

func TestATextThatIsNotAWholeCode(t *testing.T) {
	text, err := example(t).Encode()
	if err != nil {
		t.Fatal(err)
	}
	changed := []byte(text)
	changed[20] = map[bool]byte{true: 'B', false: 'A'}[changed[20] == 'A']
	for _, wrong := range []string{"", "abvpn_", "hello", text[:len(text)-9], text + "AAAAAAAA", string(changed), "tskey-auth-abc", strings.Repeat("abvpn_", 400)} {
		if _, err := ParseJoinCode(wrong); err == nil {
			t.Fatalf("%q was taken", wrong)
		}
	}
}

func TestWireGuardText(t *testing.T) {
	config := DeviceConfig{PrivateKey: key(t), IP: netip.MustParseAddr("10.94.0.3"), ServerKey: key(t).Public(), Address: "203.0.113.7", Port: 51820}
	want := "[Interface]\nPrivateKey = " + config.PrivateKey.Base64() + "\nAddress = 10.94.0.3/32\n\n[Peer]\nPublicKey = " +
		config.ServerKey.Base64() + "\nEndpoint = 203.0.113.7:51820\nAllowedIPs = 10.94.0.0/24\nPersistentKeepalive = 25\n"
	if config.Text() != want {
		t.Fatalf("%q", config.Text())
	}
	config.Address = "2001:db8::7"
	if !strings.Contains(config.Text(), "Endpoint = [2001:db8::7]:51820\n") {
		t.Fatal("an IPv6 endpoint is bracketed")
	}
}

func TestAQRCodeIsDrawnAsSquareRows(t *testing.T) {
	rows, err := DrawQR("[Interface]\nAddress = 10.94.0.2/32\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 21 {
		t.Fatalf("%d rows", len(rows))
	}
	for _, row := range rows {
		if len(row) != len(rows) || strings.Trim(row, "01") != "" {
			t.Fatalf("a row of %d modules in %d rows", len(row), len(rows))
		}
	}
	// The three finder patterns a camera looks for: no margin is part of the drawing.
	side := len(rows)
	for _, corner := range [][2]int{{0, 0}, {side - 7, 0}, {0, side - 7}} {
		x, y := corner[0], corner[1]
		if rows[y][x:x+7] != "1111111" || rows[y+6][x:x+7] != "1111111" || rows[y+1][x:x+7] != "1000001" {
			t.Fatalf("no finder pattern at %d,%d", x, y)
		}
	}
}
