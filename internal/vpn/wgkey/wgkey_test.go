package wgkey

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestKeyForms(t *testing.T) {
	private, err := NewPrivate()
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewPrivate()
	if err != nil {
		t.Fatal(err)
	}
	if private == other || private.IsZero() || private.Public() == private || private.Public() != private.Public() {
		t.Fatal("keys")
	}
	body, err := json.Marshal(map[string]Key{"k": private})
	if err != nil || !strings.Contains(string(body), private.Base64()) {
		t.Fatalf("saved as base64: %v", err)
	}
	var back map[string]Key
	if err := json.Unmarshal(body, &back); err != nil || back["k"] != private {
		t.Fatalf("read back: %v", err)
	}
	if fromHex, err := ParseHex(private.Hex()); err != nil || fromHex != private {
		t.Fatalf("hex: %v", err)
	}
	if _, err := ParseHex("abc"); err == nil {
		t.Fatal("a short key is refused")
	}
	if printed := fmt.Sprintf("%v %s", private, private); strings.Contains(printed, private.Base64()) || strings.Contains(printed, private.Hex()) {
		t.Fatalf("a key is never printed: %s", printed)
	}
}
