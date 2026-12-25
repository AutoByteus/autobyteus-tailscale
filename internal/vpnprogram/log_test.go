package vpnprogram

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/codes"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

// logbook keeps what the programs write to their own log.
type logbook struct {
	mu    sync.Mutex
	lines []string
}

func (l *logbook) printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logbook) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

// No join code and no private key reaches a log: not when a device is added, refused or never answered.
func TestNoCodeOrKeyReachesTheLog(t *testing.T) {
	var book logbook
	record := func(c *Config) { c.Logf = book.printf }
	outside := outsideAt("203.0.113.7")
	home, _ := startServerAt(t, outside, record)
	office := startComputer(t, "Office PC", outside, record)
	third := startComputer(t, "Third", outside, record)

	var secrets []string
	secretKey := func(key wgkey.Key) { secrets = append(secrets, key.Base64(), key.Hex()) }
	parsed := func(text string) codes.JoinCode {
		code, err := codes.ParseJoinCode(text)
		if err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, strings.TrimPrefix(text, codes.Prefix))
		secretKey(code.Key)
		return code
	}

	used := home.do("addComputer", nil).Code
	parsed(used)
	if page := office.do("join", map[string]any{"code": used}); page.State != "member" {
		t.Fatalf("join: %+v", page)
	}
	expect(t, third.json("join", map[string]any{"code": used}), `{"refused":"CODE_USED"}`)

	// A code whose server nobody answers for: the program says so in its log.
	unanswered := parsed(home.do("addComputer", nil).Code)
	unanswered.Port = uint16(freePort(t))
	unanswered.Expires = time.Now().Add(time.Minute)
	text, err := unanswered.Encode()
	if err != nil {
		t.Fatal(err)
	}
	parsed(text)
	if answer := third.json("join", map[string]any{"code": text}); !strings.HasPrefix(answer, `{"refused":"NO_ANSWER"`) {
		t.Fatalf("join: %s", answer)
	}

	for _, config := range []string{home.do("addPhone", nil).config(), home.do("makeFile", map[string]any{"name": "Work laptop"}).Content} {
		found := regexp.MustCompile(`PrivateKey = (\S+)`).FindStringSubmatch(config)
		if found == nil {
			t.Fatal("no private key in the WireGuard text")
		}
		secrets = append(secrets, found[1])
	}
	for _, computer := range []*computer{home, office} {
		raw, err := os.ReadFile(filepath.Join(computer.dir, state.FileName))
		if err != nil {
			t.Fatal(err)
		}
		var saved struct{ PrivateKey wgkey.Key }
		if err := json.Unmarshal(raw, &saved); err != nil || saved.PrivateKey.IsZero() {
			t.Fatalf("the saved key: %v", err)
		}
		secretKey(saved.PrivateKey)
	}

	lines := book.all()
	if len(lines) == 0 {
		t.Fatal("nothing was logged, so the log was not looked at")
	}
	for _, line := range lines {
		for _, secret := range secrets {
			if strings.Contains(line, secret) {
				t.Fatalf("a code or a key is in the log: %.60q…", line)
			}
		}
	}
	t.Logf("%d log lines hold none of %d codes and keys", len(lines), len(secrets))
}
